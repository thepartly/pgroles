use std::collections::{BTreeMap, BTreeSet};

use pgroles_core::manifest::{Ensure, ObjectType};
use pgroles_core::sql::{qualified_function_name, routine_base_name};
use sqlx::PgPool;

use crate::{InspectConfig, InspectError, RoutineResolutionFailure};

const SQLSTATE_SYNTAX_ERROR: &str = "42601";
const SQLSTATE_UNDEFINED_OBJECT: &str = "42704";

#[derive(Default)]
pub(crate) struct RoutineCatalog {
    pub aliases: BTreeMap<(String, String), String>,
    unresolved: BTreeMap<(String, String), UnresolvedRoutine>,
    targets: BTreeSet<(String, String)>,
}

struct UnresolvedRoutine {
    failure: RoutineResolutionFailure,
    candidates: Vec<String>,
}

impl RoutineCatalog {
    pub async fn read(pool: &PgPool, config: &InspectConfig) -> Result<Self, InspectError> {
        let targets = Self::targets(config);
        if targets.is_empty() {
            return Ok(Self::default());
        }
        let schemas: BTreeSet<&str> = targets.iter().map(|(schema, _)| schema.as_str()).collect();
        let rows: Vec<(String, String, String, String)> = sqlx::query_as(
            r#"
            SELECT n.nspname::text,
                   p.proname::text,
                   p.proname || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')',
                   p.proname || '(' || pg_catalog.oidvectortypes(p.proargtypes) || ')'
            FROM pg_catalog.pg_proc p
            JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = ANY($1)
            "#,
        )
        .bind(schemas.into_iter().collect::<Vec<_>>())
        .fetch_all(pool)
        .await?;

        let mut aliases = BTreeMap::new();
        let mut signatures: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
        for (schema, routine, legacy, canonical) in rows {
            // Older generated policies contain argument names and modes.
            aliases.insert((schema.clone(), legacy), canonical.clone());
            aliases.insert((schema.clone(), canonical.clone()), canonical.clone());
            signatures
                .entry((schema, routine))
                .or_default()
                .insert(canonical);
        }
        let mut unresolved = BTreeMap::new();
        for (schema, name) in &targets {
            let key = (schema.clone(), name.clone());
            if aliases.contains_key(&key) {
                continue;
            }
            let resolved: Result<Option<String>, sqlx::Error> = sqlx::query_scalar(
                r#"
                SELECT p.proname || '(' || pg_catalog.oidvectortypes(p.proargtypes) || ')'
                FROM pg_catalog.pg_proc p
                WHERE p.oid = CASE WHEN $2 THEN pg_catalog.to_regprocedure($1)::oid
                                   ELSE pg_catalog.to_regproc($1)::oid END
                "#,
            )
            .bind(qualified_function_name(schema, name))
            .bind(name.ends_with(')'))
            .fetch_optional(pool)
            .await;
            let candidates: Vec<String> = signatures
                .get(&(schema.clone(), routine_base_name(name).to_string()))
                .map(|found| found.iter().cloned().collect())
                .unwrap_or_default();
            // A signature the pinned lookup cannot resolve is retried with
            // `public` on the path. PostgreSQL 16 reports that as a NULL result
            // (`Ok(None)`); 15 instead raises undefined_object (42704) when a
            // bare `public` argument type cannot be resolved under the pinned
            // path. Both route into the same retry.
            let retry = matches!(&resolved, Ok(None))
                || matches!(&resolved, Err(error) if is_undefined_object(error));
            let failure = match resolved {
                Ok(Some(canonical)) => {
                    aliases.insert(key, canonical);
                    continue;
                }
                _ if retry => {
                    // A routine signature generated before the operator pinned
                    // search_path renders a `public` argument type without its
                    // schema (`area(rvshape, integer)`), uses a built-in alias
                    // such as `int`, or names an overload by its bare public type;
                    // the pinned catalog renders the same type qualified, so the
                    // first lookup cannot resolve the stored form. Retry the
                    // lookup once with `public` on the path for that single
                    // statement (see resolve_with_public_on_path). An error from
                    // the retry itself (for example a genuinely undefined type)
                    // surfaces below.
                    match resolve_with_public_on_path(pool, schema, name).await {
                        Ok(Some(canonical)) => {
                            aliases.insert(key, canonical);
                            continue;
                        }
                        Ok(None) if !name.ends_with(')') && !candidates.is_empty() => {
                            RoutineResolutionFailure::Ambiguous
                        }
                        Ok(None) => RoutineResolutionFailure::Missing,
                        Err(error) if is_syntax_error(&error) => {
                            RoutineResolutionFailure::Unparseable
                        }
                        Err(source) => {
                            return Err(InspectError::RoutineTarget {
                                schema: schema.clone(),
                                name: name.clone(),
                                source,
                            });
                        }
                    }
                }
                Err(error) if is_syntax_error(&error) => RoutineResolutionFailure::Unparseable,
                Err(source) => {
                    return Err(InspectError::RoutineTarget {
                        schema: schema.clone(),
                        name: name.clone(),
                        source,
                    });
                }
                Ok(None) => unreachable!("Ok(None) routes into the retry above"),
            };
            unresolved.insert(
                key,
                UnresolvedRoutine {
                    failure,
                    candidates,
                },
            );
        }
        Ok(Self {
            aliases,
            unresolved,
            targets,
        })
    }

    pub fn missing_target(&self, config: &InspectConfig) -> Option<(String, String)> {
        Self::targets(config)
            .difference(&self.targets)
            .next()
            .cloned()
    }

    fn targets(config: &InspectConfig) -> BTreeSet<(String, String)> {
        config
            .routine_grants
            .iter()
            .filter_map(|grant| {
                let schema = grant.object.schema.as_ref()?;
                let name = grant.object.name.as_ref()?;
                (name != "*").then(|| (schema.clone(), name.clone()))
            })
            .collect()
    }

    pub fn canonical_name(&self, schema: &str, name: &str) -> String {
        self.aliases
            .get(&(schema.to_string(), name.to_string()))
            .cloned()
            .unwrap_or_else(|| name.to_string())
    }

    pub fn resolve_public_scopes(&self, config: &InspectConfig) -> InspectConfig {
        let mut resolved = config.clone();
        for scope in &mut resolved.public_object_scopes {
            if scope.object_type == ObjectType::Function
                && let (Some(schema), Some(name)) = (&scope.schema, &scope.name)
            {
                scope.name = Some(self.canonical_name(schema, name));
            }
        }
        resolved
    }

    pub fn validate(&self, config: &InspectConfig) -> Result<(), InspectError> {
        let mut assertions = BTreeMap::new();
        for grant in &config.routine_grants {
            let (Some(schema), Some(name)) = (&grant.object.schema, &grant.object.name) else {
                continue;
            };
            if let Some(unresolved) = self.unresolved.get(&(schema.clone(), name.clone()))
                && (unresolved.failure != RoutineResolutionFailure::Missing
                    || grant.ensure == Ensure::Present)
            {
                return Err(InspectError::UnresolvedRoutine {
                    schema: schema.clone(),
                    name: name.clone(),
                    failure: unresolved.failure,
                    candidates: unresolved.candidates.clone(),
                });
            }
            let name = self.canonical_name(schema, name);
            for privilege in &grant.privileges {
                let key = (grant.role.clone(), schema.clone(), name.clone(), *privilege);
                if let Some(previous) = assertions.insert(key, grant.ensure)
                    && previous != grant.ensure
                {
                    return Err(InspectError::ConflictingRoutineRules {
                        role: grant.role.clone(),
                        schema: schema.clone(),
                        name,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Resolve a routine signature the pinned search_path cannot, by retrying the
/// lookup with `public` on the path for a single statement.
///
/// This recovers a signature generated before the path was pinned, where a
/// `public` argument type was written without its schema (`area(rvshape, integer)`),
/// a built-in alias such as `int` was used, or an overload was named by its bare
/// public type. The retry runs in a transaction: `SET LOCAL search_path TO
/// pg_catalog, public, pg_temp` keeps the change to that transaction, and only
/// `pg_catalog.to_regprocedure` on a bound literal runs under it — no user-defined
/// operators, and pg_catalog is first — so a planted look-alike has nothing to
/// hook into. The canonical name for the resolved routine is then read back under
/// the pinned path, so it matches the aliases built above. A database whose own
/// default path adds another schema (for example `extensions`) is not consulted;
/// a type from such a schema must still be named with its schema.
async fn resolve_with_public_on_path(
    pool: &PgPool,
    schema: &str,
    name: &str,
) -> Result<Option<String>, sqlx::Error> {
    // Only a full signature (ending in `)`) has argument types to re-resolve.
    // A bare name is handled by the caller as missing-or-ambiguous. Skipping it
    // here also avoids PostgreSQL 15, where `to_regprocedure` on a name with no
    // argument list raises a syntax error instead of returning NULL as 16 does.
    if !name.ends_with(')') {
        return Ok(None);
    }
    let qualified = qualified_function_name(schema, name);
    let mut transaction = pool.begin().await?;
    sqlx::query("SET LOCAL search_path TO pg_catalog, public, pg_temp")
        .execute(&mut *transaction)
        .await?;
    let oid: Option<i64> = sqlx::query_scalar("SELECT pg_catalog.to_regprocedure($1)::oid::bigint")
        .bind(&qualified)
        .fetch_one(&mut *transaction)
        .await?;
    transaction.rollback().await?;
    let Some(oid) = oid else {
        return Ok(None);
    };
    sqlx::query_scalar(
        r#"
        SELECT p.proname || '(' || pg_catalog.oidvectortypes(p.proargtypes) || ')'
        FROM pg_catalog.pg_proc p
        WHERE p.oid = $1
        "#,
    )
    .bind(oid)
    .fetch_optional(pool)
    .await
}

fn is_syntax_error(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .as_deref()
        == Some(SQLSTATE_SYNTAX_ERROR)
}

fn is_undefined_object(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .as_deref()
        == Some(SQLSTATE_UNDEFINED_OBJECT)
}

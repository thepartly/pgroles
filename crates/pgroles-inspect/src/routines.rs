use std::collections::{BTreeMap, BTreeSet};

use pgroles_core::manifest::{Ensure, ObjectType};
use pgroles_core::sql::{qualified_function_name, routine_base_name};
use sqlx::PgPool;

use crate::{InspectConfig, InspectError, RoutineResolutionFailure};

const SQLSTATE_SYNTAX_ERROR: &str = "42601";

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
            let failure = match resolved {
                Ok(Some(canonical)) => {
                    aliases.insert(key, canonical);
                    continue;
                }
                Ok(None) => {
                    // A routine signature generated before the operator pinned
                    // search_path renders a `public` argument type with no schema
                    // (`area(rvshape, integer)`), but the pinned catalog renders the
                    // same type qualified (`area(public.rvshape, integer)`), so
                    // to_regprocedure above cannot resolve the stored form. Recover by
                    // matching the stored bare signature to a live routine on argument
                    // types with any schema qualifier removed, resolving only on a
                    // unique match so a grant is never silently applied to — or skipped
                    // for — the wrong overload.
                    match unique_bare_match(name, &candidates) {
                        BareMatch::Unique(canonical) => {
                            aliases.insert(key, canonical);
                            continue;
                        }
                        BareMatch::Ambiguous => RoutineResolutionFailure::Ambiguous,
                        BareMatch::None if !name.ends_with(')') && !candidates.is_empty() => {
                            RoutineResolutionFailure::Ambiguous
                        }
                        BareMatch::None => RoutineResolutionFailure::Missing,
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

enum BareMatch {
    Unique(String),
    Ambiguous,
    None,
}

/// Match a stored routine signature to live `candidates` by comparing argument
/// types with any schema qualifier stripped. This recovers signatures generated
/// before search_path was pinned, where a `public` type was rendered without its
/// schema. It applies only when the stored form carries no explicit schema on any
/// argument type — an explicitly qualified type that failed to resolve is treated
/// as genuinely missing — and resolves only when exactly one candidate matches.
fn unique_bare_match(name: &str, candidates: &[String]) -> BareMatch {
    let Some((base, args)) = signature_components(name) else {
        return BareMatch::None;
    };
    if args.iter().any(|arg| has_unquoted_dot(arg)) {
        return BareMatch::None;
    }
    let mut matched: Option<&String> = None;
    for candidate in candidates {
        let Some((candidate_base, candidate_args)) = signature_components(candidate) else {
            continue;
        };
        if candidate_base != base || candidate_args.len() != args.len() {
            continue;
        }
        let same = candidate_args
            .iter()
            .zip(&args)
            .all(|(candidate_arg, arg)| {
                type_without_schema(candidate_arg) == type_without_schema(arg)
            });
        if same {
            if matched.is_some() {
                return BareMatch::Ambiguous;
            }
            matched = Some(candidate);
        }
    }
    match matched {
        Some(canonical) => BareMatch::Unique(canonical.clone()),
        None => BareMatch::None,
    }
}

/// Split an oidvectortypes-style signature `name(type, type)` into its base name
/// and trimmed argument types. Returns `None` when there is no argument list.
fn signature_components(signature: &str) -> Option<(&str, Vec<&str>)> {
    let base = routine_base_name(signature);
    let args = signature.get(base.len()..)?;
    let inner = args.strip_prefix('(')?.strip_suffix(')')?;
    if inner.trim().is_empty() {
        return Some((base, Vec::new()));
    }
    Some((
        base,
        split_top_level(inner).into_iter().map(str::trim).collect(),
    ))
}

/// Remove a leading `schema.` qualifier from a type name, honoring double quotes.
fn type_without_schema(type_name: &str) -> &str {
    match unquoted_dot_index(type_name) {
        Some(dot) => &type_name[dot + '.'.len_utf8()..],
        None => type_name,
    }
}

fn has_unquoted_dot(value: &str) -> bool {
    unquoted_dot_index(value).is_some()
}

fn unquoted_dot_index(value: &str) -> Option<usize> {
    let mut quoted = false;
    for (index, character) in value.char_indices() {
        match character {
            '"' => quoted = !quoted,
            '.' if !quoted => return Some(index),
            _ => {}
        }
    }
    None
}

/// Split a type-argument list on top-level commas, honoring parentheses and
/// double quotes so a modifier such as `numeric(10, 2)` stays intact.
fn split_top_level(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth: usize = 0;
    let mut quoted = false;
    let mut start = 0;
    for (index, character) in inner.char_indices() {
        match character {
            '"' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth = depth.saturating_sub(1),
            ',' if !quoted && depth == 0 => {
                parts.push(&inner[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    parts
}

fn is_syntax_error(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .as_deref()
        == Some(SQLSTATE_SYNTAX_ERROR)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique(name: &str, candidates: &[&str]) -> Option<String> {
        let candidates: Vec<String> = candidates.iter().map(|c| c.to_string()).collect();
        match unique_bare_match(name, &candidates) {
            BareMatch::Unique(canonical) => Some(canonical),
            _ => None,
        }
    }

    #[test]
    fn bare_public_type_resolves_to_the_qualified_live_signature() {
        // A manifest generated before search_path was pinned stores the public
        // type without its schema; the pinned catalog renders it qualified.
        assert_eq!(
            unique("area(rvshape, integer)", &["area(public.rvshape, integer)"]),
            Some("area(public.rvshape, integer)".to_string())
        );
    }

    #[test]
    fn builtin_only_signature_still_matches() {
        assert_eq!(
            unique("f(integer, text)", &["f(integer, text)"]),
            Some("f(integer, text)".to_string())
        );
    }

    #[test]
    fn two_overloads_differing_only_by_type_schema_are_ambiguous() {
        let candidates = vec![
            "area(public.rvshape, integer)".to_string(),
            "area(geo.rvshape, integer)".to_string(),
        ];
        assert!(matches!(
            unique_bare_match("area(rvshape, integer)", &candidates),
            BareMatch::Ambiguous
        ));
    }

    #[test]
    fn distinct_overloads_resolve_each_to_their_own_signature() {
        let candidates = [
            "area(public.rvshape, integer)",
            "area(public.rvshape, text)",
        ];
        assert_eq!(
            unique("area(rvshape, integer)", &candidates),
            Some("area(public.rvshape, integer)".to_string())
        );
        assert_eq!(
            unique("area(rvshape, text)", &candidates),
            Some("area(public.rvshape, text)".to_string())
        );
    }

    #[test]
    fn an_explicitly_qualified_but_missing_target_is_not_bare_matched() {
        // The stored form names a schema that does not match the live routine;
        // recovery must not silently redirect it to a different schema's type.
        assert!(matches!(
            unique_bare_match(
                "area(other.rvshape, integer)",
                &["area(public.rvshape, integer)".to_string()],
            ),
            BareMatch::None
        ));
    }

    #[test]
    fn a_bare_name_without_an_argument_list_is_left_to_the_overload_check() {
        assert!(matches!(
            unique_bare_match("area", &["area(public.rvshape, integer)".to_string()]),
            BareMatch::None
        ));
    }

    #[test]
    fn no_live_routine_matches_the_stored_type() {
        assert!(matches!(
            unique_bare_match(
                "area(widget, integer)",
                &["area(public.rvshape, integer)".to_string()],
            ),
            BareMatch::None
        ));
    }

    #[test]
    fn array_and_quoted_schema_types_strip_their_schema() {
        assert_eq!(type_without_schema("public.rvshape"), "rvshape");
        assert_eq!(type_without_schema("public.rvshape[]"), "rvshape[]");
        assert_eq!(type_without_schema("integer"), "integer");
        assert_eq!(type_without_schema("integer[]"), "integer[]");
        assert_eq!(type_without_schema(r#""Odd.Schema".thing"#), "thing");
    }
}

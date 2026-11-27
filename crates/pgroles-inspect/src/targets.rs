//! Resolve every rule's schema, and every named relation or type target,
//! against the catalog before planning.
//!
//! Without this, a rule whose target does not exist is only discovered when
//! its `GRANT` fails mid-transaction, and a rule declaring the wrong kind of
//! object (a view declared as a `table`) converges against a different ACL
//! key than the one inspection reads, so it flaps between grant and revoke.

use std::collections::{BTreeMap, BTreeSet};

use pgroles_core::manifest::{Ensure, ObjectType};
use pgroles_core::targets::{CatalogKind, TargetRef, Unresolved, UnresolvedTarget};
use sqlx::PgPool;

use crate::{InspectConfig, InspectError};

/// Most near-match hints reported for one target.
const HINT_LIMIT: i64 = 5;

/// One grant or default-privilege rule, as resolution sees it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TargetRule {
    pub target: TargetRef,
    /// The rule's grantee; `PUBLIC` is the pseudo-role.
    pub grantee: String,
    pub ensure: Ensure,
}

impl TargetRule {
    /// The named relation or type this rule needs resolved by kind.
    fn relation_target(&self) -> Option<(&str, &str)> {
        let TargetRef::Grant { object_type, .. } = &self.target else {
            return None;
        };
        if !resolves_by_kind(*object_type) {
            return None;
        }
        Some((self.target.schema()?, self.target.object_name()?))
    }
}

/// Object types resolved against `pg_class`/`pg_type`. Routines resolve
/// through [`crate::routines::RoutineCatalog`] instead.
fn resolves_by_kind(object_type: ObjectType) -> bool {
    matches!(
        object_type,
        ObjectType::Table
            | ObjectType::View
            | ObjectType::MaterializedView
            | ObjectType::Sequence
            | ObjectType::Type
    )
}

#[derive(Debug, Default)]
pub(crate) struct TargetCatalog {
    schemas_read: BTreeSet<String>,
    existing_schemas: BTreeSet<String>,
    schema_hints: BTreeMap<String, Vec<String>>,
    objects_read: BTreeSet<(String, String)>,
    objects: BTreeMap<(String, String), CatalogKind>,
    object_hints: BTreeMap<(String, String), Vec<String>>,
}

impl TargetCatalog {
    pub async fn read(pool: &PgPool, config: &InspectConfig) -> Result<Self, InspectError> {
        let schemas = rule_schemas(config);
        let objects = relation_targets(config);
        let mut catalog = Self {
            schemas_read: schemas.clone(),
            objects_read: objects.clone(),
            ..Self::default()
        };
        if !schemas.is_empty() {
            let rows: Vec<(String, bool)> = sqlx::query_as(
                r#"
                SELECT s.name,
                       EXISTS (SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname = s.name)
                FROM unnest($1::text[]) AS s(name)
                "#,
            )
            .bind(schemas.iter().cloned().collect::<Vec<_>>())
            .fetch_all(pool)
            .await?;
            catalog.existing_schemas = rows
                .into_iter()
                .filter_map(|(name, exists)| exists.then_some(name))
                .collect();
            let missing: Vec<String> = schemas
                .difference(&catalog.existing_schemas)
                .cloned()
                .collect();
            if !missing.is_empty() {
                let rows: Vec<(String, Vec<String>)> = sqlx::query_as(
                    r#"
                    SELECT s.name,
                           ARRAY(SELECT '"' || n.nspname || '"'
                                 FROM pg_catalog.pg_namespace n
                                 WHERE lower(n.nspname) = lower(s.name)
                                 ORDER BY 1
                                 LIMIT $2)
                    FROM unnest($1::text[]) AS s(name)
                    "#,
                )
                .bind(missing)
                .bind(HINT_LIMIT)
                .fetch_all(pool)
                .await?;
                catalog.schema_hints = rows
                    .into_iter()
                    .filter(|(_, hints)| !hints.is_empty())
                    .collect();
            }
        }
        if !objects.is_empty() {
            let (schema_names, object_names): (Vec<String>, Vec<String>) =
                objects.iter().cloned().unzip();
            // Relation and type names share one namespace per schema, except
            // that a table's row type shadows its relation name in pg_type:
            // only a type with no relation of its own counts as standalone.
            // A composite type has both, and its relkind ('c') maps to `type`.
            let rows: Vec<(String, String, Option<String>, bool)> = sqlx::query_as(
                r#"
                SELECT t.schema_name,
                       t.object_name,
                       (SELECT c.relkind::text
                        FROM pg_catalog.pg_class c
                        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                        WHERE n.nspname = t.schema_name AND c.relname = t.object_name),
                       EXISTS (SELECT 1
                               FROM pg_catalog.pg_type ty
                               JOIN pg_catalog.pg_namespace n ON n.oid = ty.typnamespace
                               WHERE n.nspname = t.schema_name
                                 AND ty.typname = t.object_name
                                 AND ty.typtype <> 'p'
                                 AND ty.typrelid = 0)
                FROM unnest($1::text[], $2::text[]) AS t(schema_name, object_name)
                "#,
            )
            .bind(&schema_names)
            .bind(&object_names)
            .fetch_all(pool)
            .await?;
            let mut missing: Vec<(String, String)> = Vec::new();
            for (schema, name, relkind, standalone_type) in rows {
                let kind = match relkind {
                    Some(relkind) => Some(CatalogKind::from_relkind(&relkind)),
                    None if standalone_type => Some(CatalogKind::Type),
                    None => None,
                };
                match kind {
                    Some(kind) => {
                        catalog.objects.insert((schema, name), kind);
                    }
                    None if catalog.existing_schemas.contains(&schema) => {
                        missing.push((schema, name));
                    }
                    None => {}
                }
            }
            if !missing.is_empty() {
                catalog.object_hints = read_object_hints(pool, &missing, &schemas).await?;
            }
        }
        Ok(catalog)
    }

    /// The first rule schema or named target in `config` this catalog did
    /// not read.
    pub fn uncovered(&self, config: &InspectConfig) -> Option<String> {
        if let Some(schema) = rule_schemas(config)
            .into_iter()
            .find(|schema| !self.schemas_read.contains(schema))
        {
            return Some(format!("rule schema {schema:?} was not resolved"));
        }
        relation_targets(config)
            .into_iter()
            .find(|target| !self.objects_read.contains(target))
            .map(|(schema, name)| format!("grant target {schema}.{name} was not resolved"))
    }

    /// Does `schema` exist, or will this plan create it?
    pub fn schema_available(&self, config: &InspectConfig, schema: &str) -> bool {
        self.existing_schemas.contains(schema)
            || config.declared_schemas.iter().any(|s| s == schema)
    }

    /// Why `rule` does not resolve, or `None` when it does.
    fn resolve(&self, config: &InspectConfig, rule: &TargetRule) -> Option<Unresolved> {
        if let Some(schema) = rule.target.schema()
            && !self.schema_available(config, schema)
        {
            return Some(Unresolved::SchemaMissing);
        }
        let (schema, name) = rule.relation_target()?;
        let TargetRef::Grant { object_type, .. } = &rule.target else {
            return None;
        };
        match self.objects.get(&(schema.to_string(), name.to_string())) {
            Some(kind) if kind.satisfies(*object_type) => None,
            Some(kind) => Some(Unresolved::WrongKind(*kind)),
            // pgroles never creates relations or types, so a named target in
            // a schema this plan creates is missing too.
            None => Some(Unresolved::ObjectMissing),
        }
    }

    /// Every rule target in `config` that does not resolve, grouped by
    /// target and reason. A missing target satisfies an `ensure: absent`
    /// rule; a wrong kind fails whatever the rule asserts, because the rule
    /// is about an object other than the one that exists.
    pub fn unresolved(&self, config: &InspectConfig) -> Vec<UnresolvedTarget> {
        let mut grouped: BTreeMap<(TargetRef, Unresolved), BTreeSet<String>> = BTreeMap::new();
        for rule in &config.target_rules {
            let Some(reason) = self.resolve(config, rule) else {
                continue;
            };
            if reason.is_missing() && rule.ensure == Ensure::Absent {
                continue;
            }
            grouped
                .entry((rule.target.clone(), reason))
                .or_default()
                .insert(rule.grantee.clone());
        }
        grouped
            .into_iter()
            .map(|((target, reason), grantees)| {
                let hints = self.hints(&target, reason);
                UnresolvedTarget {
                    target,
                    reason,
                    grantees,
                    hints,
                }
            })
            .collect()
    }

    fn hints(&self, target: &TargetRef, reason: Unresolved) -> Vec<String> {
        match (reason, target.schema(), target.object_name()) {
            (Unresolved::SchemaMissing, Some(schema), _) => {
                self.schema_hints.get(schema).cloned().unwrap_or_default()
            }
            (Unresolved::ObjectMissing, Some(schema), Some(name)) => self
                .object_hints
                .get(&(schema.to_string(), name.to_string()))
                .cloned()
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    /// Fail when any rule target does not resolve.
    pub fn validate(&self, config: &InspectConfig) -> Result<(), InspectError> {
        let unresolved = self.unresolved(config);
        if unresolved.is_empty() {
            Ok(())
        } else {
            Err(InspectError::UnresolvedTargets(unresolved))
        }
    }
}

/// Relations and types whose names differ from a missing target's only in
/// case, plus same-named ones in the other schemas the rules address.
async fn read_object_hints(
    pool: &PgPool,
    missing: &[(String, String)],
    rule_schemas: &BTreeSet<String>,
) -> Result<BTreeMap<(String, String), Vec<String>>, InspectError> {
    let (schema_names, object_names): (Vec<String>, Vec<String>) = missing.iter().cloned().unzip();
    let rows: Vec<(String, String, Vec<String>)> = sqlx::query_as(
        r#"
        SELECT t.schema_name,
               t.object_name,
               ARRAY(SELECT candidate
                     FROM (SELECT '"' || n.nspname || '"."' || c.relname || '"' AS candidate
                           FROM pg_catalog.pg_class c
                           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                           WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f', 'c')
                             AND ((n.nspname = t.schema_name
                                   AND lower(c.relname) = lower(t.object_name))
                                  OR (n.nspname = ANY($3) AND c.relname = t.object_name))
                           UNION
                           SELECT '"' || n.nspname || '"."' || ty.typname || '"'
                           FROM pg_catalog.pg_type ty
                           JOIN pg_catalog.pg_namespace n ON n.oid = ty.typnamespace
                           WHERE ty.typtype <> 'p' AND ty.typrelid = 0
                             AND ((n.nspname = t.schema_name
                                   AND lower(ty.typname) = lower(t.object_name))
                                  OR (n.nspname = ANY($3) AND ty.typname = t.object_name))
                          ) AS candidates
                     ORDER BY candidate
                     LIMIT $4)
        FROM unnest($1::text[], $2::text[]) AS t(schema_name, object_name)
        "#,
    )
    .bind(&schema_names)
    .bind(&object_names)
    .bind(rule_schemas.iter().cloned().collect::<Vec<_>>())
    .bind(HINT_LIMIT)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter(|(_, _, hints)| !hints.is_empty())
        .map(|(schema, name, hints)| ((schema, name), hints))
        .collect())
}

fn rule_schemas(config: &InspectConfig) -> BTreeSet<String> {
    config
        .target_rules
        .iter()
        .filter_map(|rule| rule.target.schema().map(str::to_string))
        .collect()
}

fn relation_targets(config: &InspectConfig) -> BTreeSet<(String, String)> {
    config
        .target_rules
        .iter()
        .filter_map(|rule| {
            rule.relation_target()
                .map(|(schema, name)| (schema.to_string(), name.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(
        object_type: ObjectType,
        schema: Option<&str>,
        name: &str,
        ensure: Ensure,
    ) -> TargetRule {
        TargetRule {
            target: TargetRef::Grant {
                object_type,
                schema: schema.map(str::to_string),
                name: Some(name.to_string()),
            },
            grantee: "reader".to_string(),
            ensure,
        }
    }

    fn config(rules: Vec<TargetRule>, declared: &[&str]) -> InspectConfig {
        let mut config = InspectConfig::from_expanded(
            &pgroles_core::manifest::ExpandedManifest {
                schemas: Vec::new(),
                roles: Vec::new(),
                grants: Vec::new(),
                default_privileges: Vec::new(),
                memberships: Vec::new(),
            },
            false,
        );
        config.target_rules = rules;
        config.declared_schemas = declared.iter().map(|s| s.to_string()).collect();
        config
    }

    fn catalog(existing: &[&str], objects: &[(&str, &str, CatalogKind)]) -> TargetCatalog {
        TargetCatalog {
            existing_schemas: existing.iter().map(|s| s.to_string()).collect(),
            objects: objects
                .iter()
                .map(|(schema, name, kind)| ((schema.to_string(), name.to_string()), *kind))
                .collect(),
            ..TargetCatalog::default()
        }
    }

    #[test]
    fn a_view_declared_as_a_table_is_the_wrong_kind_whatever_it_asserts() {
        let catalog = catalog(&["app"], &[("app", "orders_v", CatalogKind::View)]);
        for ensure in [Ensure::Present, Ensure::Absent] {
            let config = config(
                vec![rule(ObjectType::Table, Some("app"), "orders_v", ensure)],
                &[],
            );
            let unresolved = catalog.unresolved(&config);
            assert_eq!(unresolved.len(), 1);
            assert_eq!(
                unresolved[0].reason,
                Unresolved::WrongKind(CatalogKind::View)
            );
        }
    }

    #[test]
    fn a_missing_target_fails_present_rules_and_satisfies_absent_ones() {
        let catalog = catalog(&["app"], &[]);
        let present = config(
            vec![rule(
                ObjectType::Table,
                Some("app"),
                "gone",
                Ensure::Present,
            )],
            &[],
        );
        assert_eq!(
            catalog.unresolved(&present)[0].reason,
            Unresolved::ObjectMissing
        );
        let absent = config(
            vec![rule(ObjectType::Table, Some("app"), "gone", Ensure::Absent)],
            &[],
        );
        assert!(catalog.unresolved(&absent).is_empty());
    }

    #[test]
    fn schema_missing_covers_wildcards_schema_targets_and_named_targets() {
        let catalog = catalog(&[], &[]);
        let config = config(
            vec![
                rule(ObjectType::Table, Some("reporting"), "*", Ensure::Present),
                rule(ObjectType::Schema, None, "reporting", Ensure::Present),
                rule(
                    ObjectType::Function,
                    Some("reporting"),
                    "f()",
                    Ensure::Present,
                ),
                rule(ObjectType::Table, Some("reporting"), "*", Ensure::Absent),
            ],
            &[],
        );
        let unresolved = catalog.unresolved(&config);
        assert_eq!(unresolved.len(), 3);
        assert!(
            unresolved
                .iter()
                .all(|target| target.reason == Unresolved::SchemaMissing)
        );
    }

    #[test]
    fn a_declared_schema_is_never_missing_but_its_named_objects_can_be() {
        let catalog = catalog(&[], &[]);
        let config = config(
            vec![
                rule(ObjectType::Table, Some("app"), "*", Ensure::Present),
                rule(ObjectType::Table, Some("app"), "orders", Ensure::Present),
            ],
            &["app"],
        );
        let unresolved = catalog.unresolved(&config);
        assert_eq!(unresolved.len(), 1);
        assert_eq!(unresolved[0].reason, Unresolved::ObjectMissing);
    }

    #[test]
    fn rules_on_one_target_report_every_grantee_once() {
        let catalog = catalog(&["app"], &[]);
        let mut public = rule(ObjectType::View, Some("app"), "v", Ensure::Present);
        public.grantee = "PUBLIC".to_string();
        let config = config(
            vec![
                rule(ObjectType::View, Some("app"), "v", Ensure::Present),
                public,
            ],
            &[],
        );
        let unresolved = catalog.unresolved(&config);
        assert_eq!(unresolved.len(), 1);
        assert_eq!(
            unresolved[0].grantees,
            ["PUBLIC".to_string(), "reader".to_string()].into()
        );
    }
}

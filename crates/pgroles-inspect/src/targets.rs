//! Resolution of the objects and schemas a policy names.
//!
//! ACL inspection lists the privileges that exist, so a rule naming an object
//! of another kind, or one that is not there, never meets a matching row. The
//! diff then plans its grant forever, or grants and revokes on alternate runs
//! because the live ACL is keyed by the object's real kind. Every rule is
//! therefore resolved against the catalog before a plan is computed.
//!
//! Named routines are matched by signature in [`crate::routines`]; here they
//! contribute only their schema.

use std::collections::{BTreeMap, BTreeSet};

use pgroles_core::manifest::{Ensure, ExpandedManifest, ObjectType};
use pgroles_core::model::DefaultPrivilegeScope;
use sqlx::PgPool;

use crate::{InspectConfig, InspectError};

/// Unresolved targets spelled out in the error message. The message ends up in
/// a Kubernetes condition, which is bounded; the error itself carries them all.
const MESSAGE_TARGET_LIMIT: usize = 50;

/// What one manifest rule needs to find in the catalog.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TargetRule {
    subject: RuleSubject,
    /// Empty for a target outside any schema.
    schema: String,
    /// This policy declares the schema, so its plan creates it when missing.
    schema_declared: bool,
    grantee: String,
    /// `ensure: absent` is satisfied by a missing target, never by a target of
    /// another kind.
    absent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum RuleSubject {
    Schema,
    /// Every object of the kind in the schema; vacuous when there are none.
    Wildcard(ObjectType),
    Routine(String),
    DefaultPrivileges,
    Object {
        object_type: ObjectType,
        name: String,
    },
    /// A foreign server or foreign-data wrapper.
    DatabaseWide {
        object_type: ObjectType,
        name: String,
    },
}

/// A rule whose target the catalog does not hold as declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedTarget {
    /// The rule's target, for example `table "app"."orders"`.
    pub target: String,
    pub grantees: BTreeSet<String>,
    pub reason: UnresolvedTargetReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnresolvedTargetReason {
    ObjectMissing,
    SchemaMissing {
        schema: String,
    },
    WrongKind {
        actual: String,
        /// The kind to declare instead, when pgroles manages the actual one.
        declare: Option<ObjectType>,
    },
}

impl std::fmt::Display for UnresolvedTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: ", self.target)?;
        match &self.reason {
            UnresolvedTargetReason::ObjectMissing => write!(f, "does not exist")?,
            UnresolvedTargetReason::SchemaMissing { schema } => {
                write!(f, "schema \"{schema}\" does not exist")?
            }
            UnresolvedTargetReason::WrongKind { actual, declare } => {
                write!(f, "is of another kind ({actual})")?;
                match declare {
                    Some(kind) => write!(f, "; declare it as `type: {kind}`")?,
                    None => write!(f, ", which pgroles does not manage")?,
                }
            }
        }
        let grantees: Vec<&str> = self.grantees.iter().map(String::as_str).collect();
        write!(f, " (grantee: {})", grantees.join(", "))
    }
}

pub(crate) fn describe_unresolved_targets(targets: &[UnresolvedTarget]) -> String {
    let mut message =
        String::from("policy targets do not match the objects in the connected database:");
    for target in targets.iter().take(MESSAGE_TARGET_LIMIT) {
        message.push_str("\n  - ");
        message.push_str(&target.to_string());
    }
    if targets.len() > MESSAGE_TARGET_LIMIT {
        message.push_str(&format!(
            "\n  - … and {} more",
            targets.len() - MESSAGE_TARGET_LIMIT
        ));
    }
    message.push_str(
        "\nCreate the missing objects, correct the rules, or check that the policy points at \
         the intended database.",
    );
    message
}

/// Collect the catalog lookups an expanded manifest depends on.
pub(crate) fn rules_of(expanded: &ExpandedManifest) -> Vec<TargetRule> {
    let declared: BTreeSet<&str> = expanded
        .schemas
        .iter()
        .map(|schema| schema.name.as_str())
        .collect();
    let mut rules = BTreeSet::new();

    for grant in &expanded.grants {
        let object = &grant.object;
        let (schema, subject) = match (object.object_type, &object.schema, &object.name) {
            (ObjectType::Schema, _, Some(name)) => (name.as_str(), RuleSubject::Schema),
            // A database target is checked against `current_database()`.
            (ObjectType::Schema | ObjectType::Database, _, _) => continue,
            (
                object_type @ (ObjectType::ForeignServer | ObjectType::ForeignDataWrapper),
                _,
                Some(name),
            ) => (
                "",
                RuleSubject::DatabaseWide {
                    object_type,
                    name: name.clone(),
                },
            ),
            (object_type, Some(schema), Some(name)) if name == "*" => {
                (schema.as_str(), RuleSubject::Wildcard(object_type))
            }
            (ObjectType::Function, Some(schema), Some(name)) => {
                (schema.as_str(), RuleSubject::Routine(name.clone()))
            }
            (object_type, Some(schema), Some(name)) => (
                schema.as_str(),
                RuleSubject::Object {
                    object_type,
                    name: name.clone(),
                },
            ),
            _ => continue,
        };
        rules.insert(TargetRule {
            subject,
            schema: schema.to_string(),
            schema_declared: declared.contains(schema),
            grantee: grant.role.clone(),
            absent: grant.ensure == Ensure::Absent,
        });
    }

    for entry in &expanded.default_privileges {
        let Ok(DefaultPrivilegeScope::Schema { schema }) = entry.resolved_scope() else {
            continue;
        };
        for grant in &entry.grant {
            rules.insert(TargetRule {
                subject: RuleSubject::DefaultPrivileges,
                schema: schema.clone(),
                schema_declared: declared.contains(schema.as_str()),
                grantee: grant.role.clone().unwrap_or_default(),
                absent: grant.ensure == Ensure::Absent,
            });
        }
    }

    rules.into_iter().collect()
}

impl TargetRule {
    fn named_object(&self) -> Option<(String, String)> {
        match &self.subject {
            RuleSubject::Object { name, .. } => Some((self.schema.clone(), name.clone())),
            _ => None,
        }
    }

    fn database_wide(&self) -> Option<(ObjectType, String)> {
        match &self.subject {
            RuleSubject::DatabaseWide { object_type, name } => Some((*object_type, name.clone())),
            _ => None,
        }
    }

    fn describe(&self) -> String {
        let schema = &self.schema;
        match &self.subject {
            RuleSubject::Schema => format!("schema \"{schema}\""),
            RuleSubject::Wildcard(object_type) => format!("every {object_type} in \"{schema}\""),
            RuleSubject::Routine(name) => format!("function \"{schema}\".{name}"),
            RuleSubject::DefaultPrivileges => format!("default privileges in \"{schema}\""),
            RuleSubject::Object { object_type, name } => {
                format!("{object_type} \"{schema}\".\"{name}\"")
            }
            RuleSubject::DatabaseWide { object_type, name } => {
                format!("{object_type} \"{name}\"")
            }
        }
    }
}

/// The kinds the catalog holds under one name. Relations and types have
/// separate catalogs, and most relations also own a row type of their name,
/// which carries `USAGE` of its own and is a valid `type` target.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct CatalogKinds {
    /// `pg_class.relkind`.
    relation: Option<char>,
    /// A `pg_type` entry other than a generated array type.
    grantable_type: bool,
}

const COMPOSITE_TYPE: char = 'c';

impl CatalogKinds {
    /// `None` when the name holds what the rule declares.
    fn mismatch(&self, declared: ObjectType) -> Option<UnresolvedTargetReason> {
        if declared == ObjectType::Type && self.grantable_type {
            return None;
        }
        let (actual, managed) = match self.relation {
            Some('r' | 'p') => ("table", Some(ObjectType::Table)),
            Some('v') => ("view", Some(ObjectType::View)),
            Some('m') => ("materialized view", Some(ObjectType::MaterializedView)),
            Some('S') => ("sequence", Some(ObjectType::Sequence)),
            Some('f') => ("foreign table", Some(ObjectType::ForeignTable)),
            Some('i' | 'I') => ("index", None),
            Some(COMPOSITE_TYPE) => ("composite type", Some(ObjectType::Type)),
            Some(_) => ("relation of another kind", None),
            None if self.grantable_type => ("type", Some(ObjectType::Type)),
            None => return Some(UnresolvedTargetReason::ObjectMissing),
        };
        (managed != Some(declared)).then(|| UnresolvedTargetReason::WrongKind {
            actual: actual.to_string(),
            declare: managed,
        })
    }
}

#[derive(Default)]
pub(crate) struct TargetCatalog {
    schemas_read: BTreeSet<String>,
    names_read: BTreeSet<(String, String)>,
    schemas: BTreeSet<String>,
    kinds: BTreeMap<(String, String), CatalogKinds>,
    database_wide_read: BTreeSet<(ObjectType, String)>,
    database_wide: BTreeSet<(ObjectType, String)>,
}

impl TargetCatalog {
    pub async fn read(pool: &PgPool, config: &InspectConfig) -> Result<Self, InspectError> {
        let database_wide_read = database_wide_of(config);
        let mut database_wide = BTreeSet::new();
        if !database_wide_read.is_empty() {
            let servers: Vec<String> =
                sqlx::query_scalar("SELECT srvname::text FROM pg_catalog.pg_foreign_server")
                    .fetch_all(pool)
                    .await?;
            let wrappers: Vec<String> =
                sqlx::query_scalar("SELECT fdwname::text FROM pg_catalog.pg_foreign_data_wrapper")
                    .fetch_all(pool)
                    .await?;
            database_wide.extend(servers.into_iter().map(|n| (ObjectType::ForeignServer, n)));
            database_wide.extend(
                wrappers
                    .into_iter()
                    .map(|n| (ObjectType::ForeignDataWrapper, n)),
            );
        }

        let schemas_read = schemas_of(config);
        if schemas_read.is_empty() {
            return Ok(Self {
                database_wide_read,
                database_wide,
                ..Self::default()
            });
        }
        let schemas: Vec<String> = sqlx::query_scalar(
            "SELECT nspname::text FROM pg_catalog.pg_namespace WHERE nspname = ANY($1)",
        )
        .bind(schemas_read.iter().cloned().collect::<Vec<_>>())
        .fetch_all(pool)
        .await?;

        let names_read = names_of(config);
        let mut kinds: BTreeMap<(String, String), CatalogKinds> = BTreeMap::new();
        if !names_read.is_empty() {
            let (name_schemas, names): (Vec<String>, Vec<String>) =
                names_read.iter().cloned().unzip();
            let relations: Vec<(String, String, String)> = sqlx::query_as(
                r#"
                SELECT n.nspname::text, c.relname::text, c.relkind::text
                FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                JOIN unnest($1::text[], $2::text[]) AS target(schema_name, object_name)
                  ON n.nspname = target.schema_name AND c.relname = target.object_name
                "#,
            )
            .bind(&name_schemas)
            .bind(&names)
            .fetch_all(pool)
            .await?;
            for (schema, name, relkind) in relations {
                kinds.entry((schema, name)).or_default().relation = relkind.chars().next();
            }

            // `typarray` on the element type is what marks a generated array
            // type; the leading underscore is only a naming convention.
            let types: Vec<(String, String)> = sqlx::query_as(
                r#"
                SELECT n.nspname::text, t.typname::text
                FROM pg_catalog.pg_type t
                JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
                JOIN unnest($1::text[], $2::text[]) AS target(schema_name, object_name)
                  ON n.nspname = target.schema_name AND t.typname = target.object_name
                WHERE NOT EXISTS (
                    SELECT 1 FROM pg_catalog.pg_type element WHERE element.typarray = t.oid
                )
                "#,
            )
            .bind(&name_schemas)
            .bind(&names)
            .fetch_all(pool)
            .await?;
            for key in types {
                kinds.entry(key).or_default().grantable_type = true;
            }
        }

        Ok(Self {
            schemas_read,
            names_read,
            schemas: schemas.into_iter().collect(),
            kinds,
            database_wide_read,
            database_wide,
        })
    }

    /// A target of `config` this catalog never looked up.
    pub fn missing_target(&self, config: &InspectConfig) -> Option<String> {
        if let Some(schema) = schemas_of(config).difference(&self.schemas_read).next() {
            return Some(format!("target schema {schema:?} was not resolved"));
        }
        if let Some((object_type, name)) = database_wide_of(config)
            .difference(&self.database_wide_read)
            .next()
        {
            return Some(format!("target {object_type} {name:?} was not resolved"));
        }
        names_of(config)
            .difference(&self.names_read)
            .next()
            .map(|(schema, name)| format!("target {schema:?}.{name:?} was not resolved"))
    }

    pub fn validate(&self, config: &InspectConfig) -> Result<(), InspectError> {
        // Keyed by description, so one target granted to many roles is
        // reported once.
        let mut unresolved: BTreeMap<String, UnresolvedTarget> = BTreeMap::new();
        for rule in &config.target_rules {
            let Some(reason) = self.resolve(rule) else {
                continue;
            };
            let missing = !matches!(reason, UnresolvedTargetReason::WrongKind { .. });
            if missing && rule.absent {
                continue;
            }
            unresolved
                .entry(rule.describe())
                .or_insert_with_key(|target| UnresolvedTarget {
                    target: target.clone(),
                    grantees: BTreeSet::new(),
                    reason,
                })
                .grantees
                .insert(rule.grantee.clone());
        }
        if unresolved.is_empty() {
            return Ok(());
        }
        Err(InspectError::UnresolvedTargets(
            unresolved.into_values().collect(),
        ))
    }

    fn resolve(&self, rule: &TargetRule) -> Option<UnresolvedTargetReason> {
        if let Some(target) = rule.database_wide() {
            return (!self.database_wide.contains(&target))
                .then_some(UnresolvedTargetReason::ObjectMissing);
        }
        if !self.schemas.contains(&rule.schema) && !rule.schema_declared {
            return Some(UnresolvedTargetReason::SchemaMissing {
                schema: rule.schema.clone(),
            });
        }
        let RuleSubject::Object { object_type, name } = &rule.subject else {
            return None;
        };
        self.kinds
            .get(&(rule.schema.clone(), name.clone()))
            .cloned()
            .unwrap_or_default()
            .mismatch(*object_type)
    }
}

fn schemas_of(config: &InspectConfig) -> BTreeSet<String> {
    config
        .target_rules
        .iter()
        .filter(|rule| rule.database_wide().is_none())
        .map(|rule| rule.schema.clone())
        .collect()
}

fn database_wide_of(config: &InspectConfig) -> BTreeSet<(ObjectType, String)> {
    config
        .target_rules
        .iter()
        .filter_map(TargetRule::database_wide)
        .collect()
}

fn names_of(config: &InspectConfig) -> BTreeSet<(String, String)> {
    config
        .target_rules
        .iter()
        .filter_map(TargetRule::named_object)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(yaml: &str) -> Vec<TargetRule> {
        let manifest = pgroles_core::manifest::parse_manifest(yaml).unwrap();
        rules_of(&pgroles_core::manifest::expand_manifest(&manifest).unwrap())
    }

    fn relation(relkind: char) -> CatalogKinds {
        CatalogKinds {
            relation: Some(relkind),
            grantable_type: relkind == COMPOSITE_TYPE,
        }
    }

    #[test]
    fn each_relkind_matches_only_the_kind_pgroles_grants_it_as() {
        let kinds = [
            ('r', Some(ObjectType::Table)),
            ('p', Some(ObjectType::Table)),
            ('v', Some(ObjectType::View)),
            ('m', Some(ObjectType::MaterializedView)),
            ('S', Some(ObjectType::Sequence)),
            ('c', Some(ObjectType::Type)),
            ('f', Some(ObjectType::ForeignTable)),
            ('i', None),
            ('I', None),
        ];
        for (relkind, managed) in kinds {
            for declared in [
                ObjectType::Table,
                ObjectType::View,
                ObjectType::MaterializedView,
                ObjectType::Sequence,
                ObjectType::Type,
                ObjectType::ForeignTable,
            ] {
                let mismatch = relation(relkind).mismatch(declared);
                if managed == Some(declared) {
                    assert_eq!(mismatch, None, "{relkind} declared {declared}");
                } else {
                    assert!(
                        matches!(
                            mismatch,
                            Some(UnresolvedTargetReason::WrongKind { declare, .. })
                                if declare == managed
                        ),
                        "{relkind} declared {declared}: {mismatch:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_plain_type_is_missing_as_nothing_but_wrong_as_a_table() {
        let kinds = CatalogKinds {
            relation: None,
            grantable_type: true,
        };
        assert_eq!(kinds.mismatch(ObjectType::Type), None);
        assert!(matches!(
            kinds.mismatch(ObjectType::Table),
            Some(UnresolvedTargetReason::WrongKind {
                declare: Some(ObjectType::Type),
                ..
            })
        ));
        assert_eq!(
            CatalogKinds::default().mismatch(ObjectType::Type),
            Some(UnresolvedTargetReason::ObjectMissing)
        );
    }

    #[test]
    fn databases_and_global_defaults_need_no_lookup() {
        assert_eq!(
            rules(
                r#"
roles: [{ name: reader }, { name: owner }]
grants:
  - { role: reader, privileges: [CONNECT], object: { type: database, name: db } }
default_privileges:
  - owner: owner
    scope: { type: global }
    grant: [{ role: reader, privileges: [SELECT], on_type: table }]
"#
            ),
            Vec::new()
        );
    }

    #[test]
    fn a_long_list_is_cut_in_the_message_and_counted() {
        let targets: Vec<UnresolvedTarget> = (0..MESSAGE_TARGET_LIMIT + 3)
            .map(|index| UnresolvedTarget {
                target: format!("table \"app\".\"t{index}\""),
                grantees: BTreeSet::from(["reader".to_string()]),
                reason: UnresolvedTargetReason::ObjectMissing,
            })
            .collect();
        let message = describe_unresolved_targets(&targets);
        assert!(message.contains("… and 3 more"), "{message}");
        assert_eq!(
            message.matches("does not exist").count(),
            MESSAGE_TARGET_LIMIT
        );
    }
}

//! Rule targets resolved against the catalog.
//!
//! Inspection resolves the object or schema each grant and default-privilege
//! rule addresses before planning. These types describe the outcome in terms
//! the CLI, the operator and the review artifact share: which rule, why it did
//! not resolve, and who it grants to.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::manifest::ObjectType;
use crate::model::RoleGraph;

/// The object or schema a rule addresses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TargetRef {
    /// An object grant: a named object, a wildcard (`name: "*"`), a schema
    /// (`type: schema`, the schema in `name`) or the database.
    Grant {
        object_type: ObjectType,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// A schema-scoped default-privileges entry.
    DefaultPrivileges { owner: String, schema: String },
}

impl TargetRef {
    /// The schema that must exist for this rule to apply, if any.
    pub fn schema(&self) -> Option<&str> {
        match self {
            TargetRef::Grant {
                object_type: ObjectType::Schema,
                name,
                ..
            } => name.as_deref(),
            TargetRef::Grant {
                object_type: ObjectType::Database,
                ..
            } => None,
            TargetRef::Grant { schema, .. } => schema.as_deref(),
            TargetRef::DefaultPrivileges { schema, .. } => Some(schema),
        }
    }

    /// The named object inside [`Self::schema`] this rule addresses, if it
    /// names one (not a wildcard, schema or database target).
    pub fn object_name(&self) -> Option<&str> {
        match self {
            TargetRef::Grant {
                object_type,
                name: Some(name),
                ..
            } if !matches!(object_type, ObjectType::Schema | ObjectType::Database)
                && name != "*" =>
            {
                Some(name)
            }
            _ => None,
        }
    }
}

impl std::fmt::Display for TargetRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetRef::Grant {
                object_type: ObjectType::Schema,
                name,
                ..
            } => write!(f, "schema \"{}\"", name.as_deref().unwrap_or_default()),
            TargetRef::Grant {
                object_type: ObjectType::Database,
                name,
                ..
            } => write!(f, "database \"{}\"", name.as_deref().unwrap_or_default()),
            TargetRef::Grant {
                object_type,
                schema,
                name,
            } => {
                let schema = schema.as_deref().unwrap_or_default();
                match name.as_deref() {
                    Some("*") | None => {
                        write!(f, "every {object_type} in schema \"{schema}\"")
                    }
                    Some(name) => write!(f, "{object_type} \"{schema}\".\"{name}\""),
                }
            }
            TargetRef::DefaultPrivileges { owner, schema } => write!(
                f,
                "default privileges for owner \"{owner}\" in schema \"{schema}\""
            ),
        }
    }
}

/// The kind of catalog object a named target turned out to be, when it is
/// not the kind the rule declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogKind {
    Table,
    View,
    MaterializedView,
    Sequence,
    /// A standalone type: composite (`relkind 'c'`), enum, domain, range or
    /// base type. A table's row type is never this kind.
    Type,
    ForeignTable,
    Index,
    /// Any other relation kind, such as a TOAST table.
    Other,
}

impl CatalogKind {
    /// The `type:` to declare for an object of this kind, when pgroles
    /// manages grants on it.
    pub fn declarable(self) -> Option<ObjectType> {
        match self {
            CatalogKind::Table => Some(ObjectType::Table),
            CatalogKind::View => Some(ObjectType::View),
            CatalogKind::MaterializedView => Some(ObjectType::MaterializedView),
            CatalogKind::Sequence => Some(ObjectType::Sequence),
            CatalogKind::Type => Some(ObjectType::Type),
            CatalogKind::ForeignTable | CatalogKind::Index | CatalogKind::Other => None,
        }
    }

    /// Map a `pg_class.relkind` to its kind. Composite types (`'c'`) are
    /// standalone types, partitioned tables (`'p'`) are tables.
    pub fn from_relkind(relkind: &str) -> Self {
        match relkind {
            "r" | "p" => CatalogKind::Table,
            "v" => CatalogKind::View,
            "m" => CatalogKind::MaterializedView,
            "S" => CatalogKind::Sequence,
            "c" => CatalogKind::Type,
            "f" => CatalogKind::ForeignTable,
            "i" | "I" => CatalogKind::Index,
            _ => CatalogKind::Other,
        }
    }

    /// Does an object of this kind satisfy a rule declaring `declared`?
    pub fn satisfies(self, declared: ObjectType) -> bool {
        self.declarable() == Some(declared)
    }
}

impl CatalogKind {
    /// The kind with its indefinite article, for messages.
    pub fn with_article(self) -> String {
        let article = if self == CatalogKind::Index {
            "an"
        } else {
            "a"
        };
        format!("{article} {self}")
    }
}

impl std::fmt::Display for CatalogKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            CatalogKind::Table => "table",
            CatalogKind::View => "view",
            CatalogKind::MaterializedView => "materialized view",
            CatalogKind::Sequence => "sequence",
            CatalogKind::Type => "type",
            CatalogKind::ForeignTable => "foreign table",
            CatalogKind::Index => "index",
            CatalogKind::Other => "relation of another kind",
        };
        f.write_str(label)
    }
}

/// Why a rule's target did not resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Unresolved {
    /// The schema exists but the named object does not.
    ObjectMissing,
    /// The schema the rule addresses does not exist and this plan does not
    /// create it.
    SchemaMissing,
    /// The named object exists as a different kind.
    WrongKind(CatalogKind),
}

impl Unresolved {
    pub fn is_missing(self) -> bool {
        matches!(self, Unresolved::ObjectMissing | Unresolved::SchemaMissing)
    }
}

/// One rule target that did not resolve, with every grantee whose rule
/// addresses it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UnresolvedTarget {
    pub target: TargetRef,
    pub reason: Unresolved,
    /// Grantees of the rules addressing this target. `PUBLIC` is the
    /// pseudo-role.
    pub grantees: BTreeSet<String>,
    /// Near matches worth checking for a typo: names that differ only in
    /// case, or the same name in another schema.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<String>,
}

impl std::fmt::Display for UnresolvedTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.target)?;
        if !self.grantees.is_empty() {
            let grantees = self
                .grantees
                .iter()
                .map(|grantee| format!("\"{grantee}\""))
                .collect::<Vec<_>>()
                .join(", ");
            write!(f, " (for {grantees})")?;
        }
        match self.reason {
            Unresolved::ObjectMissing => write!(f, ": does not exist")?,
            Unresolved::SchemaMissing => write!(
                f,
                ": schema \"{}\" does not exist",
                self.target.schema().unwrap_or_default()
            )?,
            Unresolved::WrongKind(actual) => {
                write!(f, ": exists as {}", actual.with_article())?;
                match actual.declarable() {
                    Some(declare) => write!(f, "; declare `type: {declare}`")?,
                    None => write!(
                        f,
                        "; pgroles does not manage grants on {}",
                        actual.with_article()
                    )?,
                }
            }
        }
        if !self.hints.is_empty() {
            write!(f, " (did you mean {}?)", self.hints.join(", "))?;
        }
        Ok(())
    }
}

/// Render every unresolved target as one message, one target per line.
pub fn describe_unresolved(targets: &[UnresolvedTarget]) -> String {
    let count = targets.len();
    let mut message = if count == 1 {
        "1 rule target cannot be resolved:".to_string()
    } else {
        format!("{count} rule targets cannot be resolved:")
    };
    for target in targets {
        message.push_str("\n  - ");
        message.push_str(&target.to_string());
    }
    if targets.iter().any(|target| target.reason.is_missing()) {
        message.push_str(
            "\nIf a later migration creates a missing schema or object, set \
             `when_missing: defer` on the rules that address it.",
        );
    }
    message
}

/// Remove the rules on `deferred` targets from a desired graph, so the plan
/// neither grants on them nor revokes anything for them.
///
/// Inspection defers a target only when every rule addressing it defers, so
/// every present grant or default privilege on the target goes. Absence
/// assertions stay: a missing target already satisfies them.
pub fn remove_deferred(graph: &mut RoleGraph, deferred: &[UnresolvedTarget]) {
    for target in deferred {
        match &target.target {
            TargetRef::Grant {
                object_type,
                schema,
                name,
            } => graph.grants.retain(|key, _| {
                !(key.object_type == *object_type && key.schema == *schema && key.name == *name)
            }),
            TargetRef::DefaultPrivileges { owner, schema } => {
                graph.default_privileges.retain(|key, _| {
                    !(key.owner == *owner && key.scope.schema() == Some(schema.as_str()))
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(object_type: ObjectType, schema: Option<&str>, name: Option<&str>) -> TargetRef {
        TargetRef::Grant {
            object_type,
            schema: schema.map(str::to_string),
            name: name.map(str::to_string),
        }
    }

    #[test]
    fn schema_is_where_the_rule_needs_a_namespace() {
        assert_eq!(
            grant(ObjectType::Table, Some("app"), Some("orders")).schema(),
            Some("app")
        );
        assert_eq!(
            grant(ObjectType::Table, Some("app"), Some("*")).schema(),
            Some("app")
        );
        assert_eq!(
            grant(ObjectType::Schema, None, Some("reporting")).schema(),
            Some("reporting")
        );
        assert_eq!(grant(ObjectType::Database, None, Some("db")).schema(), None);
        assert_eq!(
            TargetRef::DefaultPrivileges {
                owner: "migrator".into(),
                schema: "reporting".into()
            }
            .schema(),
            Some("reporting")
        );
    }

    #[test]
    fn only_named_objects_have_an_object_name() {
        assert_eq!(
            grant(ObjectType::View, Some("app"), Some("v")).object_name(),
            Some("v")
        );
        assert_eq!(
            grant(ObjectType::Table, Some("app"), Some("*")).object_name(),
            None
        );
        assert_eq!(
            grant(ObjectType::Schema, None, Some("app")).object_name(),
            None
        );
    }

    #[test]
    fn relkinds_map_to_the_kind_to_declare() {
        assert!(CatalogKind::from_relkind("p").satisfies(ObjectType::Table));
        assert!(CatalogKind::from_relkind("c").satisfies(ObjectType::Type));
        assert!(!CatalogKind::from_relkind("v").satisfies(ObjectType::Table));
        assert_eq!(CatalogKind::from_relkind("f").declarable(), None);
        assert_eq!(CatalogKind::from_relkind("I"), CatalogKind::Index);
    }

    #[test]
    fn removing_deferred_targets_leaves_every_other_rule() {
        use crate::manifest::{expand_manifest, parse_manifest};
        let manifest = parse_manifest(
            r#"
roles:
  - name: reader
grants:
  - role: reader
    privileges: [SELECT]
    object: { type: table, schema: app, name: later }
    when_missing: defer
  - role: PUBLIC
    privileges: [SELECT]
    object: { type: table, schema: app, name: later }
    when_missing: defer
  - role: reader
    privileges: [SELECT]
    object: { type: table, schema: app, name: orders }
  - role: reader
    privileges: [USAGE]
    object: { type: schema, name: reporting }
    when_missing: defer
default_privileges:
  - owner: migrator
    schema: reporting
    when_missing: defer
    grant:
      - role: reader
        privileges: [SELECT]
        on_type: table
  - owner: migrator
    schema: app
    grant:
      - role: reader
        privileges: [SELECT]
        on_type: table
"#,
        )
        .unwrap();
        let expanded = expand_manifest(&manifest).unwrap();
        let mut graph = RoleGraph::from_expanded(&expanded, None).unwrap();
        let deferred = |target: TargetRef| UnresolvedTarget {
            target,
            reason: Unresolved::SchemaMissing,
            grantees: BTreeSet::new(),
            hints: Vec::new(),
        };
        remove_deferred(
            &mut graph,
            &[
                deferred(grant(ObjectType::Table, Some("app"), Some("later"))),
                deferred(grant(ObjectType::Schema, None, Some("reporting"))),
                deferred(TargetRef::DefaultPrivileges {
                    owner: "migrator".into(),
                    schema: "reporting".into(),
                }),
            ],
        );
        let names: Vec<Option<&str>> = graph.grants.keys().map(|key| key.name.as_deref()).collect();
        assert_eq!(names, vec![Some("orders")]);
        assert_eq!(graph.default_privileges.len(), 1);
        assert!(
            graph
                .default_privileges
                .keys()
                .all(|key| key.scope.schema() == Some("app"))
        );
    }

    #[test]
    fn the_message_names_every_target_and_how_to_fix_it() {
        let message = describe_unresolved(&[
            UnresolvedTarget {
                target: grant(ObjectType::Table, Some("app"), Some("orders_v")),
                reason: Unresolved::WrongKind(CatalogKind::View),
                grantees: ["reader".to_string()].into(),
                hints: vec![],
            },
            UnresolvedTarget {
                target: grant(ObjectType::Table, Some("app"), Some("idx")),
                reason: Unresolved::WrongKind(CatalogKind::Index),
                grantees: ["reader".to_string()].into(),
                hints: vec![],
            },
            UnresolvedTarget {
                target: grant(ObjectType::Schema, None, Some("reporting")),
                reason: Unresolved::SchemaMissing,
                grantees: ["PUBLIC".to_string(), "reader".to_string()].into(),
                hints: vec!["\"Reporting\"".to_string()],
            },
        ]);
        assert_eq!(
            message,
            "3 rule targets cannot be resolved:\n  \
             - table \"app\".\"orders_v\" (for \"reader\"): exists as a view; declare `type: view`\n  \
             - table \"app\".\"idx\" (for \"reader\"): exists as an index; pgroles does not manage grants on an index\n  \
             - schema \"reporting\" (for \"PUBLIC\", \"reader\"): schema \"reporting\" does not exist (did you mean \"Reporting\"?)\n\
             If a later migration creates a missing schema or object, set `when_missing: defer` on the rules that address it."
        );
    }
}

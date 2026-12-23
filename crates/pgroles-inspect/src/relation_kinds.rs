//! Whether a rule and the catalog agree on which relations are foreign tables.
//!
//! PostgreSQL accepts `GRANT ... ON TABLE` for every kind of relation, but
//! inspection files each privilege under the relation's real kind. A rule with
//! the other kind would never match live state: it would be granted again on
//! every run, or revoked by one rule and granted by another.

use std::collections::{BTreeMap, BTreeSet};

use pgroles_core::manifest::{Grant, ObjectType};
use sqlx::PgPool;

use crate::InspectError;

/// A relation some rule names, with the type the rule gives it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RelationTarget {
    pub(crate) schema: String,
    pub(crate) name: String,
    pub(crate) object_type: ObjectType,
}

impl RelationTarget {
    /// `None` when the rule names no single relation.
    pub(crate) fn from_grant(grant: &Grant) -> Option<Self> {
        let object = &grant.object;
        let is_relation = matches!(
            object.object_type,
            ObjectType::Table
                | ObjectType::View
                | ObjectType::MaterializedView
                | ObjectType::Sequence
                | ObjectType::ForeignTable
        );
        let name = object.name.as_ref().filter(|name| *name != "*")?;
        is_relation.then_some(())?;
        Some(Self {
            schema: object.schema.clone()?,
            name: name.clone(),
            object_type: object.object_type,
        })
    }
}

/// The live kind of every relation that was asked for and exists.
#[derive(Debug, Default)]
pub(crate) struct RelationKinds {
    kinds: BTreeMap<(String, String), String>,
}

impl RelationKinds {
    pub(crate) async fn read(
        pool: &PgPool,
        targets: &BTreeSet<RelationTarget>,
    ) -> Result<Self, sqlx::Error> {
        if targets.is_empty() {
            return Ok(Self::default());
        }
        let (schemas, names): (Vec<&str>, Vec<&str>) = targets
            .iter()
            .map(|target| (target.schema.as_str(), target.name.as_str()))
            .unzip();
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            r#"
            SELECT DISTINCT n.nspname::text, c.relname::text, c.relkind::text
            FROM unnest($1::text[], $2::text[]) AS wanted(schema_name, relation_name)
            JOIN pg_namespace n ON n.nspname = wanted.schema_name
            JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = wanted.relation_name
            "#,
        )
        .bind(schemas)
        .bind(names)
        .fetch_all(pool)
        .await?;
        Ok(Self {
            kinds: rows
                .into_iter()
                .map(|(schema, name, kind)| ((schema, name), kind))
                .collect(),
        })
    }

    /// Relations that don't exist are left to PostgreSQL to report.
    pub(crate) fn validate(&self, targets: &BTreeSet<RelationTarget>) -> Result<(), InspectError> {
        for target in targets {
            let Some(kind) = self
                .kinds
                .get(&(target.schema.clone(), target.name.clone()))
            else {
                continue;
            };
            let is_foreign = kind == "f";
            if is_foreign == (target.object_type == ObjectType::ForeignTable) {
                continue;
            }
            return Err(InspectError::ForeignTableMismatch {
                schema: target.schema.clone(),
                name: target.name.clone(),
                declared: target.object_type,
                is_foreign,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(kind: &str, object_type: ObjectType) -> Result<(), InspectError> {
        let key = ("app".to_string(), "orders".to_string());
        let kinds = RelationKinds {
            kinds: BTreeMap::from([(key.clone(), kind.to_string())]),
        };
        kinds.validate(&BTreeSet::from([RelationTarget {
            schema: key.0,
            name: key.1,
            object_type,
        }]))
    }

    #[test]
    fn only_foreign_tables_may_be_named_as_foreign_tables() {
        assert!(check("f", ObjectType::ForeignTable).is_ok());
        assert!(check("r", ObjectType::Table).is_ok());
        assert!(check("p", ObjectType::Table).is_ok());

        let error = check("r", ObjectType::ForeignTable).unwrap_err();
        assert!(error.to_string().contains("is not a foreign table"));
        for object_type in [ObjectType::Table, ObjectType::View, ObjectType::Sequence] {
            let error = check("f", object_type).unwrap_err();
            assert!(error.to_string().contains("use `type: foreign_table`"));
        }
    }

    #[test]
    fn relations_that_do_not_exist_are_not_judged() {
        let targets = BTreeSet::from([RelationTarget {
            schema: "app".to_string(),
            name: "gone".to_string(),
            object_type: ObjectType::ForeignTable,
        }]);
        assert!(RelationKinds::default().validate(&targets).is_ok());
    }
}

//! Access held by roles the policy does not name.
//!
//! Inspection filters every ACL by the declared roles, so a grant to any other
//! role is invisible to the diff: a plan with no changes says nothing about it.
//! That is the right scope for *changing* a database, because roles are often
//! provisioned by a cloud provider, another tool or another policy. It is the
//! wrong scope for concluding that the manifest describes who has access.
//!
//! This read closes the gap by reporting. Nothing here contributes to a plan.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::PgPool;

use crate::DefaultPrivScopePattern;
use crate::defaults::object_type_to_defacl_char;
use crate::privileges::ForeignScope;

/// Access one role holds in the inspected schemas without being declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndeclaredGrantee {
    pub role: String,
    pub can_login: bool,
    pub access: Vec<UndeclaredAccess>,
}

/// One kind of object the role holds direct privileges on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UndeclaredAccess {
    /// `None` for the database itself, for foreign servers and foreign-data
    /// wrappers, and for default privileges that apply to every schema.
    pub schema: Option<String>,
    pub kind: UndeclaredAccessKind,
    /// PostgreSQL's names, so a privilege pgroles does not model (such as
    /// `MAINTAIN`) is still reported.
    pub privileges: BTreeSet<String>,
    pub objects: usize,
    /// The first affected object by name.
    pub example: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UndeclaredAccessKind {
    Database,
    Schema,
    Table,
    View,
    MaterializedView,
    ForeignTable,
    Column,
    Sequence,
    Function,
    Type,
    ForeignServer,
    ForeignDataWrapper,
    /// Privileges that future objects will carry. Counted per owner.
    DefaultPrivileges,
}

impl UndeclaredAccessKind {
    fn parse(kind: &str) -> Option<Self> {
        Some(match kind {
            "database" => Self::Database,
            "schema" => Self::Schema,
            "table" => Self::Table,
            "view" => Self::View,
            "materialized_view" => Self::MaterializedView,
            "foreign_table" => Self::ForeignTable,
            "column" => Self::Column,
            "sequence" => Self::Sequence,
            "function" => Self::Function,
            "type" => Self::Type,
            "foreign_server" => Self::ForeignServer,
            "foreign_data_wrapper" => Self::ForeignDataWrapper,
            "default" => Self::DefaultPrivileges,
            _ => return None,
        })
    }

    fn noun(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::Schema => "schema",
            Self::Table => "table",
            Self::View => "view",
            Self::MaterializedView => "materialized view",
            Self::ForeignTable => "foreign table",
            Self::Column => "column",
            Self::Sequence => "sequence",
            Self::Function => "function",
            Self::Type => "type",
            Self::ForeignServer => "foreign server",
            Self::ForeignDataWrapper => "foreign-data wrapper",
            Self::DefaultPrivileges => "future objects",
        }
    }
}

impl std::fmt::Display for UndeclaredAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let privileges: Vec<&str> = self.privileges.iter().map(String::as_str).collect();
        write!(f, "{} on ", privileges.join(", "))?;
        let noun = self.kind.noun();
        match (self.kind, &self.schema) {
            (UndeclaredAccessKind::Database | UndeclaredAccessKind::Schema, _) => {
                write!(f, "{noun} \"{}\"", self.example)
            }
            (UndeclaredAccessKind::DefaultPrivileges, Some(schema)) => write!(
                f,
                "{noun} created by \"{}\" in \"{schema}\"{}",
                self.example,
                others(self.objects)
            ),
            (UndeclaredAccessKind::DefaultPrivileges, None) => write!(
                f,
                "{noun} created by \"{}\" in any schema{}",
                self.example,
                others(self.objects)
            ),
            (_, None) if self.objects == 1 => write!(f, "{noun} {}", self.example),
            (_, None) => write!(f, "{} {noun}s such as {}", self.objects, self.example),
            (_, Some(schema)) => {
                if self.objects == 1 {
                    write!(f, "{noun} \"{schema}\".{}", self.example)
                } else {
                    write!(
                        f,
                        "{} {noun}s in \"{schema}\" such as {}",
                        self.objects, self.example
                    )
                }
            }
        }
    }
}

fn others(owners: usize) -> String {
    match owners {
        0 | 1 => String::new(),
        n => format!(" and {} other owner(s)", n - 1),
    }
}

impl std::fmt::Display for UndeclaredGrantee {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let login = if self.can_login { " (can log in)" } else { "" };
        let access: Vec<String> = self.access.iter().map(ToString::to_string).collect();
        write!(f, "\"{}\"{login}: {}", self.role, access.join("; "))
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct UndeclaredRow {
    schema_name: Option<String>,
    kind: String,
    role_name: String,
    can_login: bool,
    privileges: Vec<String>,
    objects: i64,
    example: String,
    /// `pg_default_acl.defaclobjtype`, for default privileges only. Those rows
    /// are one per owner and type, with the owner as `example`.
    default_type: Option<String>,
}

/// The owner and `defaclobjtype` of each global default-privilege rule.
fn global_defaults(scopes: &[DefaultPrivScopePattern]) -> BTreeSet<(&str, &'static str)> {
    scopes
        .iter()
        .filter(|scope| scope.schema.is_none())
        .filter_map(|scope| {
            Some((
                scope.owner.as_str(),
                object_type_to_defacl_char(scope.on_type)?,
            ))
        })
        .collect()
}

/// Read direct ACL entries held by roles outside `known`.
///
/// Excluded because reporting them would not say anything about the policy:
/// `PUBLIC` (reconciled only where a rule names it), an object's own owner,
/// superusers and the managed-service roles that stand in for them, predefined
/// `pg_*` roles, and the executor.
///
/// Global default privileges reach every schema, so all of them are in scope
/// once the policy manages any. Without a schema, only the ones it declares
/// rules for are.
///
/// Foreign servers and wrappers are always read; [`derive`] keeps them only for
/// a policy that manages the kind.
///
/// The known roles are removed before ACLs are aggregated: on a converged
/// database nearly every entry belongs to one of them.
pub(crate) async fn read(
    pool: &PgPool,
    schemas: &[String],
    include_database: bool,
    default_scopes: &[DefaultPrivScopePattern],
    known: &BTreeSet<String>,
) -> Result<Vec<UndeclaredRow>, sqlx::Error> {
    let known: Vec<&str> = known.iter().map(String::as_str).collect();
    let (default_owners, default_types): (Vec<&str>, Vec<&str>) =
        global_defaults(default_scopes).into_iter().unzip();
    sqlx::query_as(
        r#"
        WITH strangers AS MATERIALIZED (
            SELECT r.oid, r.rolname::text AS role_name, r.rolcanlogin
            FROM pg_roles r
            WHERE NOT r.rolsuper
              AND r.rolname !~ '^pg_'
              AND r.rolname <> ALL (ARRAY[
                    'rds_superuser', 'cloudsqlsuperuser', 'alloydbsuperuser', 'azure_pg_admin',
                    current_user, session_user
                  ]::name[])
              AND r.rolname::text <> ALL ($3::text[])
        ), scope AS (
            SELECT n.oid, n.nspname::text AS schema_name, n.nspowner, n.nspacl
            FROM pg_namespace n
            WHERE n.nspname = ANY ($1::text[])
        ), entries AS (
            SELECT s.schema_name, 'schema' AS kind, s.schema_name AS object_name,
                   acl.grantee, acl.privilege_type, NULL::text AS default_type
            FROM scope s
            CROSS JOIN LATERAL aclexplode(s.nspacl) acl
            WHERE acl.grantee <> s.nspowner
          UNION ALL
            SELECT s.schema_name,
                   CASE c.relkind
                       WHEN 'v' THEN 'view'
                       WHEN 'm' THEN 'materialized_view'
                       WHEN 'S' THEN 'sequence'
                       WHEN 'f' THEN 'foreign_table'
                       ELSE 'table'
                   END,
                   quote_ident(c.relname), acl.grantee, acl.privilege_type, NULL
            FROM scope s
            JOIN pg_class c ON c.relnamespace = s.oid
            CROSS JOIN LATERAL aclexplode(c.relacl) acl
            WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
              AND acl.grantee <> c.relowner
          UNION ALL
            SELECT s.schema_name, 'column',
                   quote_ident(c.relname) || '.' || quote_ident(a.attname),
                   acl.grantee, acl.privilege_type, NULL
            FROM scope s
            JOIN pg_class c ON c.relnamespace = s.oid
            JOIN pg_attribute a ON a.attrelid = c.oid AND NOT a.attisdropped
            CROSS JOIN LATERAL aclexplode(a.attacl) acl
            WHERE a.attacl IS NOT NULL
              AND acl.grantee <> c.relowner
          UNION ALL
            SELECT s.schema_name, 'function',
                   quote_ident(p.proname) || '(' || pg_catalog.oidvectortypes(p.proargtypes) || ')',
                   acl.grantee, acl.privilege_type, NULL
            FROM scope s
            JOIN pg_proc p ON p.pronamespace = s.oid
            CROSS JOIN LATERAL aclexplode(p.proacl) acl
            WHERE acl.grantee <> p.proowner
          UNION ALL
            SELECT s.schema_name, 'type', quote_ident(t.typname),
                   acl.grantee, acl.privilege_type, NULL
            FROM scope s
            JOIN pg_type t ON t.typnamespace = s.oid
            CROSS JOIN LATERAL aclexplode(t.typacl) acl
            WHERE acl.grantee <> t.typowner
          UNION ALL
            SELECT s.schema_name, 'default', owner_role.rolname::text,
                   acl.grantee, acl.privilege_type, d.defaclobjtype::text
            FROM pg_default_acl d
            JOIN pg_roles owner_role ON owner_role.oid = d.defaclrole
            LEFT JOIN scope s ON s.oid = d.defaclnamespace
            CROSS JOIN LATERAL aclexplode(d.defaclacl) acl
            WHERE (s.oid IS NOT NULL
                   OR (d.defaclnamespace = 0
                       AND (cardinality($1::text[]) > 0
                            OR (owner_role.rolname::text, d.defaclobjtype::text) IN (
                                SELECT * FROM unnest($4::text[], $5::text[])))))
              AND acl.grantee <> d.defaclrole
          UNION ALL
            SELECT NULL, 'database', d.datname::text, acl.grantee, acl.privilege_type, NULL
            FROM pg_database d
            CROSS JOIN LATERAL aclexplode(d.datacl) acl
            WHERE $2
              AND d.datname = current_database()
              AND acl.grantee <> d.datdba
          UNION ALL
            SELECT NULL, 'foreign_server', quote_ident(s.srvname),
                   acl.grantee, acl.privilege_type, NULL
            FROM pg_foreign_server s
            CROSS JOIN LATERAL aclexplode(s.srvacl) acl
            WHERE acl.grantee <> s.srvowner
          UNION ALL
            SELECT NULL, 'foreign_data_wrapper', quote_ident(w.fdwname),
                   acl.grantee, acl.privilege_type, NULL
            FROM pg_foreign_data_wrapper w
            CROSS JOIN LATERAL aclexplode(w.fdwacl) acl
            WHERE acl.grantee <> w.fdwowner
        )
        SELECT e.schema_name, e.kind, r.role_name, r.rolcanlogin AS can_login,
               array_agg(DISTINCT e.privilege_type) AS privileges,
               count(DISTINCT e.object_name) AS objects,
               min(e.object_name) AS example, e.default_type
        FROM entries e
        JOIN strangers r ON r.oid = e.grantee
        GROUP BY e.schema_name, e.kind, r.role_name, r.rolcanlogin, e.default_type,
                 CASE WHEN e.default_type IS NOT NULL THEN e.object_name END
        "#,
    )
    .bind(schemas)
    .bind(include_database)
    .bind(known)
    .bind(default_owners)
    .bind(default_types)
    .fetch_all(pool)
    .await
}

/// Narrow a shared read to one policy and group it by role.
pub(crate) fn derive(
    rows: &[UndeclaredRow],
    schemas: &BTreeSet<String>,
    include_database: bool,
    foreign_scope: &ForeignScope,
    default_scopes: &[DefaultPrivScopePattern],
    known: &BTreeSet<String>,
) -> Vec<UndeclaredGrantee> {
    let global_defaults = global_defaults(default_scopes);
    // Default privileges arrive one row per owner and type and are reported
    // together, so their distinct owners are counted here.
    let mut owners: BTreeMap<(&str, Option<&str>), BTreeSet<&str>> = BTreeMap::new();
    let mut grantees: BTreeMap<&str, UndeclaredGrantee> = BTreeMap::new();
    for row in rows {
        let Some(kind) = UndeclaredAccessKind::parse(&row.kind) else {
            continue;
        };
        let in_scope = match (&row.schema_name, kind) {
            (Some(schema), _) => schemas.contains(schema),
            (None, UndeclaredAccessKind::Database) => include_database,
            (None, UndeclaredAccessKind::ForeignServer) => foreign_scope.servers,
            (None, UndeclaredAccessKind::ForeignDataWrapper) => foreign_scope.wrappers,
            (None, _) => {
                !schemas.is_empty()
                    || row.default_type.as_deref().is_some_and(|on_type| {
                        global_defaults.contains(&(row.example.as_str(), on_type))
                    })
            }
        };
        if !in_scope || known.contains(&row.role_name) {
            continue;
        }
        let access = &mut grantees
            .entry(&row.role_name)
            .or_insert_with(|| UndeclaredGrantee {
                role: row.role_name.clone(),
                can_login: row.can_login,
                access: Vec::new(),
            })
            .access;
        if kind == UndeclaredAccessKind::DefaultPrivileges {
            let owners = owners
                .entry((&row.role_name, row.schema_name.as_deref()))
                .or_default();
            owners.insert(&row.example);
            if let Some(merged) = access
                .iter_mut()
                .find(|access| access.kind == kind && access.schema == row.schema_name)
            {
                merged.privileges.extend(row.privileges.iter().cloned());
                merged.objects = owners.len();
                if row.example < merged.example {
                    merged.example.clone_from(&row.example);
                }
                continue;
            }
        }
        access.push(UndeclaredAccess {
            schema: row.schema_name.clone(),
            kind,
            privileges: row.privileges.iter().cloned().collect(),
            objects: usize::try_from(row.objects).unwrap_or(usize::MAX),
            example: row.example.clone(),
        });
    }
    grantees
        .into_values()
        .map(|mut grantee| {
            grantee.access.sort();
            grantee
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use pgroles_core::manifest::ObjectType;

    use super::*;

    fn row(schema: Option<&str>, kind: &str, role: &str, objects: i64) -> UndeclaredRow {
        UndeclaredRow {
            schema_name: schema.map(str::to_string),
            kind: kind.to_string(),
            role_name: role.to_string(),
            can_login: true,
            privileges: vec!["SELECT".to_string(), "DELETE".to_string()],
            objects,
            example: "orders".to_string(),
            default_type: (kind == "default").then(|| "r".to_string()),
        }
    }

    fn default_row(owner: &str, on_type: &str, privilege: &str) -> UndeclaredRow {
        UndeclaredRow {
            privileges: vec![privilege.to_string()],
            example: owner.to_string(),
            default_type: Some(on_type.to_string()),
            ..row(None, "default", "rogue", 1)
        }
    }

    fn global_rule(owner: &str, on_type: ObjectType) -> DefaultPrivScopePattern {
        DefaultPrivScopePattern {
            owner: owner.to_string(),
            schema: None,
            on_type,
            public_privileges: BTreeSet::new(),
        }
    }

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn a_shared_read_is_narrowed_to_the_policy() {
        let rows = [
            row(Some("app"), "table", "rogue", 1),
            row(Some("other"), "table", "rogue", 1),
            row(Some("app"), "table", "peer", 1),
            row(None, "database", "rogue", 1),
            row(None, "default", "rogue", 1),
        ];
        let found = derive(
            &rows,
            &names(&["app"]),
            false,
            &ForeignScope::default(),
            &[],
            &names(&["peer"]),
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].role, "rogue");
        let kinds: Vec<_> = found[0].access.iter().map(|access| access.kind).collect();
        assert_eq!(
            kinds,
            [
                UndeclaredAccessKind::DefaultPrivileges,
                UndeclaredAccessKind::Table
            ]
        );
        // A policy with no schemas has no future objects to worry about.
        let database_only = derive(
            &rows,
            &names(&[]),
            true,
            &ForeignScope::default(),
            &[],
            &names(&[]),
        );
        assert_eq!(database_only.len(), 1);
        assert_eq!(
            database_only[0].access[0].kind,
            UndeclaredAccessKind::Database
        );
    }

    #[test]
    fn servers_and_wrappers_are_reported_only_where_the_policy_manages_the_kind() {
        let rows = [
            row(None, "foreign_server", "rogue", 1),
            row(None, "foreign_data_wrapper", "rogue", 2),
        ];
        let found = |foreign_scope: &ForeignScope| {
            derive(
                &rows,
                &names(&["app"]),
                true,
                foreign_scope,
                &[],
                &names(&[]),
            )
            .iter()
            .flat_map(|grantee| &grantee.access)
            .map(ToString::to_string)
            .collect::<Vec<_>>()
        };
        assert!(found(&ForeignScope::default()).is_empty());
        assert_eq!(
            found(&ForeignScope {
                servers: true,
                ..Default::default()
            }),
            ["DELETE, SELECT on foreign server orders"]
        );
        assert_eq!(
            found(&ForeignScope {
                wrappers: true,
                ..Default::default()
            }),
            ["DELETE, SELECT on 2 foreign-data wrappers such as orders"]
        );
    }

    #[test]
    fn global_defaults_follow_the_rules_when_no_schema_is_managed() {
        let rows = [
            default_row("maker", "r", "SELECT"),
            default_row("maker", "S", "USAGE"),
            default_row("other", "r", "INSERT"),
        ];
        let privileges = |schemas: &[&str], rules: &[DefaultPrivScopePattern]| {
            derive(
                &rows,
                &names(schemas),
                false,
                &ForeignScope::default(),
                rules,
                &names(&[]),
            )
            .into_iter()
            .flat_map(|grantee| grantee.access)
            .map(|access| (access.privileges, access.objects, access.example))
            .collect::<Vec<_>>()
        };
        assert_eq!(privileges(&[], &[]), []);
        assert_eq!(
            privileges(&[], &[global_rule("maker", ObjectType::Table)]),
            [(names(&["SELECT"]), 1, "maker".to_string())]
        );
        // One owner with rules for two types is still one owner.
        assert_eq!(
            privileges(
                &[],
                &[
                    global_rule("maker", ObjectType::Table),
                    global_rule("maker", ObjectType::Sequence),
                ]
            ),
            [(names(&["SELECT", "USAGE"]), 1, "maker".to_string())]
        );
        assert_eq!(
            privileges(&["app"], &[]),
            [(
                names(&["INSERT", "SELECT", "USAGE"]),
                2,
                "maker".to_string()
            )]
        );
    }

    #[test]
    fn access_reads_as_a_sentence() {
        let rows = [
            row(Some("app"), "table", "rogue", 412),
            row(Some("app"), "view", "rogue", 1),
            default_row("orders", "r", "SELECT"),
            default_row("zoe", "r", "DELETE"),
        ];
        let found = derive(
            &rows,
            &names(&["app"]),
            false,
            &ForeignScope::default(),
            &[],
            &names(&[]),
        );
        assert_eq!(
            found[0].to_string(),
            "\"rogue\" (can log in): DELETE, SELECT on future objects created by \"orders\" in \
             any schema and 1 other owner(s); DELETE, SELECT on 412 tables in \"app\" such as \
             orders; DELETE, SELECT on view \"app\".orders"
        );
    }
}

//! Ask PostgreSQL which logins can use an object.
//!
//! PostgreSQL decides: every answer comes from its own `has_*_privilege` and
//! `pg_has_role` functions, evaluated for each login and for each role the
//! login can `SET ROLE` to. The catalogs are then read only to explain the
//! answer, so a gap in the explanation cannot hide access.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use pgroles_core::access::{
    AccessRoute, AccessSource, AccessTarget, EffectiveAccess, ObjectAccess, privileges_of,
};
use pgroles_core::manifest::{ObjectType, Privilege};
use sqlx::PgPool;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AccessError {
    #[error("database query error: {0}")]
    Database(#[from] sqlx::Error),
    /// An assertion about nothing would pass, so it is an error instead.
    #[error("{0} matches no object in the connected database")]
    NoSuchObject(AccessTarget),
    #[error("invalid target {target}: {problem}")]
    InvalidTarget {
        target: AccessTarget,
        problem: String,
    },
}

/// Catalog SQL for one kind of object. Built only from constants; names are
/// bound as parameters.
struct Kind {
    /// Columns: oid, name, schema_oid, owner, acl. `$1` is the schema and `$2`
    /// the object name.
    objects: &'static str,
    /// Whether actor `a` holds `p.privilege` on the whole of object `o`.
    holds: &'static str,
    /// The same for at least one column.
    holds_column: &'static str,
}

fn kind_of(object_type: ObjectType) -> Kind {
    const RELATION_HOLDS: &str = "has_table_privilege(a.oid, o.oid, p.privilege)";
    const COLUMN_HOLDS: &str = "CASE WHEN p.privilege IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') \
         THEN has_any_column_privilege(a.oid, o.oid, p.privilege) ELSE false END";
    macro_rules! relation {
        ($relkinds:literal, $default:literal) => {
            concat!(
                "SELECT c.oid, c.relname::text AS name, n.oid AS schema_oid, c.relowner AS owner, \
                 coalesce(c.relacl, acldefault('",
                $default,
                "', c.relowner)) AS acl \
                 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = $1 AND ($2 = '*' OR c.relname = $2) AND c.relkind IN (",
                $relkinds,
                ")"
            )
        };
    }
    match object_type {
        ObjectType::Table => Kind {
            objects: relation!("'r', 'p'", "r"),
            holds: RELATION_HOLDS,
            holds_column: COLUMN_HOLDS,
        },
        ObjectType::View => Kind {
            objects: relation!("'v'", "r"),
            holds: RELATION_HOLDS,
            holds_column: COLUMN_HOLDS,
        },
        ObjectType::MaterializedView => Kind {
            objects: relation!("'m'", "r"),
            holds: RELATION_HOLDS,
            holds_column: COLUMN_HOLDS,
        },
        ObjectType::ForeignTable => Kind {
            objects: relation!("'f'", "r"),
            holds: RELATION_HOLDS,
            holds_column: COLUMN_HOLDS,
        },
        ObjectType::Sequence => Kind {
            objects: relation!("'S'", "s"),
            holds: "has_sequence_privilege(a.oid, o.oid, p.privilege)",
            holds_column: "false",
        },
        // A bare name covers every overload, so that a check cannot miss one.
        ObjectType::Function => Kind {
            objects: "SELECT f.oid, f.proname::text || '(' || \
                      pg_catalog.oidvectortypes(f.proargtypes) || ')' AS name, \
                      n.oid AS schema_oid, f.proowner AS owner, \
                      coalesce(f.proacl, acldefault('f', f.proowner)) AS acl \
                      FROM pg_proc f JOIN pg_namespace n ON n.oid = f.pronamespace \
                      WHERE n.nspname = $1 AND ($2 = '*' OR f.proname = $2 \
                      OR f.proname || '(' || pg_catalog.oidvectortypes(f.proargtypes) || ')' = $2)",
            holds: "has_function_privilege(a.oid, o.oid, p.privilege)",
            holds_column: "false",
        },
        // A wildcard leaves out relations' row types, which `PUBLIC` can use by
        // default, and generated array types, which have no privileges of their
        // own. Either can still be named.
        ObjectType::Type => Kind {
            objects: "SELECT t.oid, t.typname::text AS name, n.oid AS schema_oid, \
                      t.typowner AS owner, coalesce(t.typacl, acldefault('T', t.typowner)) AS acl \
                      FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace \
                      LEFT JOIN pg_class c ON c.oid = t.typrelid \
                      WHERE n.nspname = $1 AND (t.typname = $2 OR ($2 = '*' \
                      AND t.typtype <> 'p' AND (t.typrelid = 0 OR c.relkind = 'c') \
                      AND NOT EXISTS (SELECT 1 FROM pg_type element \
                                      WHERE element.typarray = t.oid)))",
            holds: "has_type_privilege(a.oid, o.oid, p.privilege)",
            holds_column: "false",
        },
        ObjectType::Schema => Kind {
            objects: "SELECT n.oid, n.nspname::text AS name, NULL::oid AS schema_oid, \
                      n.nspowner AS owner, coalesce(n.nspacl, acldefault('n', n.nspowner)) AS acl \
                      FROM pg_namespace n WHERE $1 IS NULL AND n.nspname = $2",
            holds: "has_schema_privilege(a.oid, o.oid, p.privilege)",
            holds_column: "false",
        },
        ObjectType::Database => Kind {
            objects: "SELECT d.oid, d.datname::text AS name, NULL::oid AS schema_oid, \
                      d.datdba AS owner, coalesce(d.datacl, acldefault('d', d.datdba)) AS acl \
                      FROM pg_database d WHERE $1 IS NULL AND d.datname = current_database() \
                      AND ($2 IS NULL OR d.datname = $2)",
            holds: "has_database_privilege(a.oid, o.oid, p.privilege)",
            holds_column: "false",
        },
        ObjectType::ForeignServer => Kind {
            objects: "SELECT s.oid, s.srvname::text AS name, NULL::oid AS schema_oid, \
                      s.srvowner AS owner, coalesce(s.srvacl, acldefault('S', s.srvowner)) AS acl \
                      FROM pg_foreign_server s WHERE $1 IS NULL AND s.srvname = $2",
            holds: "has_server_privilege(a.oid, o.oid, p.privilege)",
            holds_column: "false",
        },
        ObjectType::ForeignDataWrapper => Kind {
            objects: "SELECT w.oid, w.fdwname::text AS name, NULL::oid AS schema_oid, \
                      w.fdwowner AS owner, coalesce(w.fdwacl, acldefault('F', w.fdwowner)) AS acl \
                      FROM pg_foreign_data_wrapper w WHERE $1 IS NULL AND w.fdwname = $2",
            holds: "has_foreign_data_wrapper_privilege(a.oid, o.oid, p.privilege)",
            holds_column: "false",
        },
    }
}

#[derive(Debug, sqlx::FromRow)]
struct AccessRow {
    object: String,
    login: String,
    privilege: String,
    columns_only: bool,
    /// The role that holds the privilege: the login or one it can switch to.
    actor: String,
}

#[derive(Debug, sqlx::FromRow)]
struct SourceRow {
    object: String,
    owner: String,
    /// `None` for `PUBLIC`.
    grantee: Option<String>,
    privilege: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct EdgeRow {
    role: String,
    member: String,
    inherit: bool,
    set: bool,
}

/// Memberships and superusers, for explaining routes.
#[derive(Debug, Default)]
struct RoleMap {
    /// Keyed by member.
    edges: BTreeMap<String, Vec<EdgeRow>>,
    superusers: BTreeSet<String>,
}

/// Where the privileges of one object come from.
#[derive(Debug, Default)]
struct ObjectSources {
    owner: String,
    grantees: BTreeSet<(Option<String>, Privilege)>,
    /// Grants on single columns. They never explain access to the whole object.
    column_grantees: BTreeSet<(Option<String>, Privilege)>,
}

/// Reads effective access, sharing one view of the role graph across targets.
pub struct AccessReader<'a> {
    pool: &'a PgPool,
    roles: RoleMap,
    /// `SET` is a distinct membership option from PostgreSQL 16.
    switch_privilege: &'static str,
}

impl<'a> AccessReader<'a> {
    pub async fn new(pool: &'a PgPool) -> Result<Self, AccessError> {
        let (version,): (i32,) =
            sqlx::query_as("SELECT current_setting('server_version_num')::int")
                .fetch_one(pool)
                .await?;
        let has_options = version >= 160_000;
        let mut edges: Vec<EdgeRow> = sqlx::query_as(if has_options {
            "SELECT g.rolname::text AS role, m.rolname::text AS member, \
             a.inherit_option AS inherit, a.set_option AS set \
             FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid \
             JOIN pg_roles m ON m.oid = a.member"
        } else {
            "SELECT g.rolname::text AS role, m.rolname::text AS member, \
             m.rolinherit AS inherit, true AS set \
             FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid \
             JOIN pg_roles m ON m.oid = a.member"
        })
        .fetch_all(pool)
        .await?;
        // The database owner is an implicit member with no catalog row.
        edges.extend(
            sqlx::query_as::<_, EdgeRow>(
                "SELECT 'pg_database_owner' AS role, r.rolname::text AS member, \
                 true AS inherit, false AS set \
                 FROM pg_database d JOIN pg_roles r ON r.oid = d.datdba \
                 WHERE d.datname = current_database()",
            )
            .fetch_all(pool)
            .await?,
        );
        let superusers: Vec<(String,)> =
            sqlx::query_as("SELECT rolname::text FROM pg_roles WHERE rolsuper")
                .fetch_all(pool)
                .await?;
        Ok(Self {
            pool,
            roles: RoleMap::new(edges, superusers.into_iter().map(|(name,)| name).collect()),
            switch_privilege: if has_options { "SET" } else { "MEMBER" },
        })
    }

    /// Every login that can exercise a privilege on each object `target` names.
    ///
    /// A login counts when it may `CONNECT` to this database and one role, the
    /// login itself or one it can switch to, holds both the privilege and
    /// `USAGE` on the schema.
    pub async fn read(
        &self,
        target: &AccessTarget,
        privileges: &BTreeSet<Privilege>,
    ) -> Result<Vec<ObjectAccess>, AccessError> {
        target
            .validate()
            .map_err(|problem| AccessError::InvalidTarget {
                target: target.clone(),
                problem,
            })?;
        let Kind {
            objects,
            holds,
            holds_column,
        } = kind_of(target.object_type);
        let applicable = privileges_of(target.object_type);
        let privileges: Vec<String> = privileges
            .iter()
            .filter(|privilege| applicable.contains(privilege))
            .map(ToString::to_string)
            .collect();

        // LEFT JOIN keeps an object whose ACL is empty.
        let sources: Vec<SourceRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "WITH o AS ({objects}) \
             SELECT o.name AS object, pg_get_userbyid(o.owner)::text AS owner, \
             r.rolname::text AS grantee, x.privilege_type AS privilege \
             FROM o LEFT JOIN LATERAL aclexplode(o.acl) x ON true \
             LEFT JOIN pg_roles r ON r.oid = x.grantee"
        )))
        .bind(&target.schema)
        .bind(&target.name)
        .fetch_all(self.pool)
        .await?;
        if sources.is_empty() {
            return Err(AccessError::NoSuchObject(target.clone()));
        }
        let mut by_object: BTreeMap<String, ObjectSources> = BTreeMap::new();
        for row in sources {
            let entry = by_object.entry(row.object).or_default();
            entry.owner = row.owner;
            if let Some(privilege) = row.privilege.as_deref().and_then(parse_privilege) {
                entry.grantees.insert((row.grantee, privilege));
            }
        }
        if holds_column != "false" {
            let columns: Vec<SourceRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "WITH o AS ({objects}) \
                 SELECT DISTINCT o.name AS object, pg_get_userbyid(o.owner)::text AS owner, \
                 r.rolname::text AS grantee, x.privilege_type AS privilege \
                 FROM o JOIN pg_attribute c ON c.attrelid = o.oid AND NOT c.attisdropped \
                 CROSS JOIN LATERAL aclexplode(c.attacl) x \
                 LEFT JOIN pg_roles r ON r.oid = x.grantee"
            )))
            .bind(&target.schema)
            .bind(&target.name)
            .fetch_all(self.pool)
            .await?;
            for row in columns {
                if let (Some(entry), Some(privilege)) = (
                    by_object.get_mut(&row.object),
                    row.privilege.as_deref().and_then(parse_privilege),
                ) {
                    entry.column_grantees.insert((row.grantee, privilege));
                }
            }
        }

        // One row per login, object and privilege: the whole object before
        // single columns, and what the login holds before what it can reach by
        // switching role. A superuser needs no other role.
        let switch = self.switch_privilege;
        let rows: Vec<AccessRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "WITH o AS MATERIALIZED ({objects}), \
             logins AS MATERIALIZED ( \
                 SELECT oid, rolname, rolsuper FROM pg_roles \
                 WHERE rolcanlogin \
                   AND has_database_privilege(oid, current_database(), 'CONNECT') \
             ), reach AS MATERIALIZED ( \
                 SELECT l.rolname::text AS login, r.oid AS actor \
                 FROM logins l JOIN pg_roles r ON r.oid = l.oid \
                   OR (NOT l.rolsuper AND pg_has_role(l.oid, r.oid, '{switch}')) \
             ), a AS MATERIALIZED ( \
                 SELECT DISTINCT r.oid, r.rolname::text AS name \
                 FROM reach JOIN pg_roles r ON r.oid = reach.actor \
             ), usable AS MATERIALIZED ( \
                 SELECT a.oid, a.name, s.schema_oid \
                 FROM a CROSS JOIN (SELECT DISTINCT schema_oid FROM o) s \
                 WHERE s.schema_oid IS NULL OR has_schema_privilege(a.oid, s.schema_oid, 'USAGE') \
             ), held AS MATERIALIZED ( \
                 SELECT o.name AS object, a.oid AS actor, a.name AS actor_name, p.privilege, \
                        {holds} AS whole, {holds_column} AS part \
                 FROM usable a \
                 JOIN o ON o.schema_oid IS NOT DISTINCT FROM a.schema_oid \
                 CROSS JOIN unnest($3::text[]) AS p(privilege) \
             ) \
             SELECT DISTINCT ON (h.object, reach.login, h.privilege) \
                    h.object, reach.login, h.privilege, NOT h.whole AS columns_only, \
                    h.actor_name AS actor \
             FROM held h JOIN reach ON reach.actor = h.actor \
             WHERE h.whole OR h.part \
             ORDER BY h.object, reach.login, h.privilege, h.whole DESC, \
                      (h.actor_name = reach.login) DESC, h.actor_name"
        )))
        .bind(&target.schema)
        .bind(&target.name)
        .bind(&privileges)
        .fetch_all(self.pool)
        .await?;

        let mut access: BTreeMap<String, Vec<EffectiveAccess>> = BTreeMap::new();
        for row in rows {
            let (Some(privilege), Some(sources)) =
                (parse_privilege(&row.privilege), by_object.get(&row.object))
            else {
                continue;
            };
            let held = Held {
                object_type: target.object_type,
                privilege,
                columns_only: row.columns_only,
            };
            access.entry(row.object).or_default().push(EffectiveAccess {
                route: self.roles.explain(&row.login, &row.actor, held, sources),
                role: row.login,
                privilege,
                columns_only: row.columns_only,
            });
        }
        Ok(by_object
            .into_keys()
            .map(|name| {
                let mut access = access.remove(&name).unwrap_or_default();
                access.sort_by(|a, b| (&a.role, a.privilege).cmp(&(&b.role, b.privilege)));
                ObjectAccess {
                    object: AccessTarget {
                        object_type: target.object_type,
                        schema: target.schema.clone(),
                        name: Some(name),
                    },
                    access,
                }
            })
            .collect())
    }
}

fn parse_privilege(name: &str) -> Option<Privilege> {
    Some(match name {
        "SELECT" => Privilege::Select,
        "INSERT" => Privilege::Insert,
        "UPDATE" => Privilege::Update,
        "DELETE" => Privilege::Delete,
        "TRUNCATE" => Privilege::Truncate,
        "REFERENCES" => Privilege::References,
        "TRIGGER" => Privilege::Trigger,
        "EXECUTE" => Privilege::Execute,
        "USAGE" => Privilege::Usage,
        "CREATE" => Privilege::Create,
        "CONNECT" => Privilege::Connect,
        "TEMPORARY" => Privilege::Temporary,
        _ => return None,
    })
}

/// A privilege PostgreSQL reports, whose route is to be explained.
#[derive(Debug, Clone, Copy)]
struct Held {
    object_type: ObjectType,
    privilege: Privilege,
    columns_only: bool,
}

impl RoleMap {
    fn new(rows: Vec<EdgeRow>, superusers: BTreeSet<String>) -> Self {
        let mut edges: BTreeMap<String, Vec<EdgeRow>> = BTreeMap::new();
        for row in rows {
            edges.entry(row.member.clone()).or_default().push(row);
        }
        for memberships in edges.values_mut() {
            memberships.sort_by(|a, b| a.role.cmp(&b.role));
        }
        Self { edges, superusers }
    }

    /// The shortest membership path from `start` to a role `found` accepts.
    fn walk<T>(
        &self,
        start: &str,
        follows: impl Fn(&EdgeRow) -> bool,
        found: impl Fn(&str) -> Option<T>,
    ) -> Option<(Vec<String>, T)> {
        let mut seen = BTreeSet::from([start.to_string()]);
        let mut queue = VecDeque::from([vec![start.to_string()]]);
        while let Some(path) = queue.pop_front() {
            let role = path.last().expect("a path starts with a role");
            if let Some(value) = found(role) {
                return Some((path, value));
            }
            for edge in self.edges.get(role).into_iter().flatten() {
                if follows(edge) && seen.insert(edge.role.clone()) {
                    let mut next = path.clone();
                    next.push(edge.role.clone());
                    queue.push_back(next);
                }
            }
        }
        None
    }

    fn explain(
        &self,
        login: &str,
        actor: &str,
        held: Held,
        sources: &ObjectSources,
    ) -> AccessRoute {
        let switches = login != actor;
        let set_role = switches.then(|| actor.to_string());
        let mut path = if switches {
            self.walk(login, |edge| edge.set, |role| (role == actor).then_some(()))
                .map(|(path, ())| path)
                .unwrap_or_else(|| vec![login.to_string(), actor.to_string()])
        } else {
            vec![login.to_string()]
        };
        if self.superusers.contains(actor) {
            return AccessRoute {
                path,
                set_role,
                source: AccessSource::Superuser,
            };
        }

        let grantees = if held.columns_only {
            &sources.column_grantees
        } else {
            &sources.grantees
        };
        let granted = |grantee: Option<&str>| {
            grantees.contains(&(grantee.map(str::to_string), held.privilege))
        };
        let found = self.walk(
            actor,
            |edge| edge.inherit,
            |role| {
                if granted(Some(role)) {
                    Some(if role == sources.owner {
                        AccessSource::Owner
                    } else {
                        AccessSource::Grant
                    })
                } else {
                    grants_by_itself(role, held).then_some(AccessSource::Predefined)
                }
            },
        );
        let source = match found {
            Some((inherited, source)) => {
                path.extend(inherited.into_iter().skip(1));
                source
            }
            None if granted(None) => AccessSource::Public,
            None => AccessSource::Unknown,
        };
        AccessRoute {
            path,
            set_role,
            source,
        }
    }
}

/// Whether a predefined role carries the privilege without an ACL entry.
///
/// Both roles act on relations, sequences included, and add `USAGE` on schemas.
/// They give nothing on a type, routine, foreign server or foreign-data wrapper.
fn grants_by_itself(role: &str, held: Held) -> bool {
    let privilege = held.privilege;
    match (role, held.object_type) {
        ("pg_read_all_data" | "pg_write_all_data", ObjectType::Schema) => {
            privilege == Privilege::Usage
        }
        (
            _,
            ObjectType::Schema
            | ObjectType::Database
            | ObjectType::Function
            | ObjectType::Type
            | ObjectType::ForeignServer
            | ObjectType::ForeignDataWrapper,
        ) => false,
        ("pg_read_all_data", _) => privilege == Privilege::Select,
        ("pg_write_all_data", _) => matches!(
            privilege,
            Privilege::Insert | Privilege::Update | Privilege::Delete
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edge(member: &str, role: &str, inherit: bool, set: bool) -> EdgeRow {
        EdgeRow {
            role: role.to_string(),
            member: member.to_string(),
            inherit,
            set,
        }
    }

    fn sources(owner: &str, grantees: &[Option<&str>]) -> ObjectSources {
        ObjectSources {
            owner: owner.to_string(),
            grantees: grantees
                .iter()
                .map(|grantee| (grantee.map(str::to_string), Privilege::Select))
                .collect(),
            column_grantees: BTreeSet::new(),
        }
    }

    const SELECT_TABLE: Held = Held {
        object_type: ObjectType::Table,
        privilege: Privilege::Select,
        columns_only: false,
    };

    #[test]
    fn predefined_roles_explain_only_what_they_carry() {
        let carries = |role: &str, object_type, privilege| {
            grants_by_itself(
                role,
                Held {
                    object_type,
                    privilege,
                    columns_only: false,
                },
            )
        };
        let read = "pg_read_all_data";
        let write = "pg_write_all_data";
        assert!(carries(read, ObjectType::View, Privilege::Select));
        assert!(carries(read, ObjectType::Sequence, Privilege::Select));
        assert!(carries(read, ObjectType::Schema, Privilege::Usage));
        assert!(carries(write, ObjectType::Schema, Privilege::Usage));
        assert!(carries(write, ObjectType::Sequence, Privilege::Update));
        assert!(carries(read, ObjectType::ForeignTable, Privilege::Select));
        assert!(!carries(read, ObjectType::ForeignServer, Privilege::Usage));
        assert!(!carries(read, ObjectType::Type, Privilege::Usage));
        assert!(!carries(read, ObjectType::Sequence, Privilege::Usage));
        assert!(!carries(read, ObjectType::Table, Privilege::Update));
        assert!(!carries(write, ObjectType::Table, Privilege::Select));
        assert!(!carries(write, ObjectType::Schema, Privilege::Create));
        assert!(!carries("other", ObjectType::Table, Privilege::Select));
    }

    #[test]
    fn routes_name_the_shortest_path_and_its_source() {
        let roles = RoleMap::new(
            vec![
                edge("a", "team", true, true),
                edge("team", "readers", true, true),
                edge("a", "long", true, true),
                edge("long", "longer", true, true),
                edge("longer", "readers", true, true),
                edge("s", "readers", false, true),
                edge("r", "pg_read_all_data", true, false),
                edge("e", "root", false, true),
                edge("cycle", "a", true, true),
            ],
            BTreeSet::from(["root".to_string()]),
        );
        let explain = |login: &str, actor: &str, from: &ObjectSources| {
            roles.explain(login, actor, SELECT_TABLE, from).to_string()
        };
        let readers = sources("own", &[Some("own"), Some("readers"), None]);
        assert_eq!(
            explain("a", "a", &readers),
            "granted to \"readers\", via a > team > readers"
        );
        assert_eq!(
            explain("s", "readers", &readers),
            "granted to \"readers\", via s > readers, after SET ROLE \"readers\""
        );
        assert_eq!(explain("own", "own", &readers), "owner");
        assert_eq!(explain("root", "root", &readers), "superuser");
        assert_eq!(
            explain("e", "root", &readers),
            "\"root\" is a superuser, via e > root, after SET ROLE \"root\""
        );
        assert_eq!(
            explain("r", "r", &readers),
            "through \"pg_read_all_data\", via r > pg_read_all_data"
        );
        assert_eq!(explain("x", "x", &readers), "granted to PUBLIC");
        assert_eq!(
            explain("x", "x", &sources("own", &[])),
            "route not recognised"
        );
    }
}

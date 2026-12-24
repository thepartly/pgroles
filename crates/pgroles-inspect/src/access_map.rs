//! Reads an [`AccessMap`] from the catalogs.

use std::collections::{BTreeMap, BTreeSet};

use pgroles_core::access_map::{
    AccessMap, GroupKind, MapGrant, MapMembership, MapRole, MapSchema, NewTables, ObjectGroup,
};
use sqlx::{Connection, PgConnection};

/// Schemas that belong to PostgreSQL itself.
const OWN_SCHEMAS: &str = "n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'";

#[derive(sqlx::FromRow)]
struct RoleRow {
    name: String,
    login: bool,
    superuser: bool,
    inherit: bool,
    createrole: bool,
    connect: bool,
}

#[derive(sqlx::FromRow)]
struct MembershipRow {
    member: String,
    role: String,
    inherit: bool,
    set: bool,
    admin: bool,
}

/// One entry of an ACL. `of` tells which object it belongs to.
#[derive(sqlx::FromRow)]
struct AclRow {
    of: i64,
    is_public: bool,
    /// `None` for `PUBLIC`, and for a role that has since been dropped.
    grantee: Option<String>,
    privilege: String,
    grantable: bool,
}

/// Collects ACL entries into one grant per role.
fn grants_by_object(rows: Vec<AclRow>, columns: bool) -> BTreeMap<i64, Vec<MapGrant>> {
    let mut found: BTreeMap<i64, BTreeMap<Option<String>, MapGrant>> = BTreeMap::new();
    for row in rows {
        if row.grantee.is_none() && !row.is_public {
            continue;
        }
        let grant = found
            .entry(row.of)
            .or_default()
            .entry(row.grantee.clone())
            .or_insert_with(|| MapGrant {
                role: row.grantee,
                privileges: BTreeSet::new(),
                grantable: BTreeSet::new(),
                columns,
            });
        if row.grantable {
            grant.grantable.insert(row.privilege.clone());
        }
        grant.privileges.insert(row.privilege);
    }
    found
        .into_iter()
        .map(|(of, grants)| (of, grants.into_values().collect()))
        .collect()
}

/// Read the map in one read-only transaction, so that its parts agree.
///
/// Any role that may connect can read these catalogs.
pub async fn read_access_map(conn: &mut PgConnection) -> Result<AccessMap, sqlx::Error> {
    let mut tx = conn
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    sqlx::query("SET LOCAL statement_timeout = '30s'")
        .execute(&mut *tx)
        .await?;
    let map = read_access_map_on(&mut tx).await?;
    tx.rollback().await?;
    Ok(map)
}

/// Read the map as the transaction that `conn` is in sees it.
pub async fn read_access_map_on(conn: &mut PgConnection) -> Result<AccessMap, sqlx::Error> {
    let (owner, version): (String, i32) = sqlx::query_as(
        "SELECT pg_get_userbyid(datdba)::text, \
         current_setting('server_version_num')::int \
         FROM pg_database WHERE datname = current_database()",
    )
    .fetch_one(&mut *conn)
    .await?;
    let roles: Vec<RoleRow> = sqlx::query_as(
        "SELECT rolname::text AS name, rolcanlogin AS login, rolsuper AS superuser, \
         rolinherit AS inherit, \
         rolcreaterole AS createrole, \
         has_database_privilege(oid, current_database(), 'CONNECT') AS connect \
         FROM pg_roles ORDER BY rolname",
    )
    .fetch_all(&mut *conn)
    .await?;
    let memberships = read_memberships(conn, version, &owner).await?;
    let schemas = read_schemas(conn).await?;
    let servers = read_servers(conn).await?;
    Ok(AccessMap {
        owner: Some(owner),
        server_version: version / 10_000,
        roles: roles
            .into_iter()
            .map(|row| MapRole {
                name: row.name,
                login: row.login,
                superuser: row.superuser,
                inherit: row.inherit,
                createrole: row.createrole,
                connect: row.connect,
            })
            .collect(),
        memberships,
        schemas,
        servers,
        vague: false,
        recorded: None,
    })
}

async fn read_memberships(
    conn: &mut PgConnection,
    version: i32,
    owner: &str,
) -> Result<Vec<MapMembership>, sqlx::Error> {
    // From PostgreSQL 16 the same membership can come from several grantors,
    // and each option applies if any of them gave it.
    let options = if version >= 160_000 {
        "bool_or(a.inherit_option) AS inherit, bool_or(a.set_option) AS set"
    } else {
        "bool_or(m.rolinherit) AS inherit, true AS set"
    };
    let rows: Vec<MembershipRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT m.rolname::text AS member, g.rolname::text AS role, {options}, \
         bool_or(a.admin_option) AS admin \
         FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid \
         JOIN pg_roles m ON m.oid = a.member \
         GROUP BY m.rolname, g.rolname ORDER BY 1, 2"
    )))
    .fetch_all(&mut *conn)
    .await?;
    let mut memberships: Vec<MapMembership> = rows
        .into_iter()
        .map(|row| MapMembership {
            member: row.member,
            role: row.role,
            inherit: row.inherit,
            set: row.set,
            admin: row.admin,
        })
        .collect();
    // The owner of the database is in this role without a catalog row.
    memberships.push(MapMembership {
        member: owner.to_string(),
        role: "pg_database_owner".to_string(),
        inherit: true,
        set: true,
        admin: false,
    });
    Ok(memberships)
}

#[derive(sqlx::FromRow)]
struct SchemaRow {
    oid: i64,
    name: String,
    owner: String,
}

#[derive(sqlx::FromRow)]
struct GroupRow {
    schema: i64,
    kind: String,
    owner: String,
    row_security: bool,
    as_owner: bool,
    /// Any one of the objects. They all have the same ACLs.
    sample: i64,
    names: Vec<String>,
}

#[derive(sqlx::FromRow)]
struct CreatorRow {
    of: i64,
    schema: i64,
    creator: String,
}

/// What the objects of one group have in common.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct GroupKey {
    kind: GroupKind,
    owner: String,
    grants: Vec<MapGrant>,
    row_security: bool,
    as_owner: bool,
}

/// By schema.
type Groups = BTreeMap<i64, BTreeMap<GroupKey, Vec<String>>>;

fn kind_named(name: &str) -> GroupKind {
    match name {
        "views" => GroupKind::Views,
        "materialized views" => GroupKind::MaterializedViews,
        "foreign tables" => GroupKind::ForeignTables,
        "functions" => GroupKind::Functions,
        "procedures" => GroupKind::Procedures,
        "trigger functions" => GroupKind::TriggerFunctions,
        "event trigger functions" => GroupKind::EventTriggerFunctions,
        "foreign servers" => GroupKind::ForeignServers,
        "foreign-data wrappers" => GroupKind::ForeignDataWrappers,
        _ => GroupKind::Tables,
    }
}

/// Puts rows into groups. The same grants made in another order are in several
/// rows and come together here.
fn add_rows(found: &mut Groups, rows: Vec<GroupRow>, mut grants: BTreeMap<i64, Vec<MapGrant>>) {
    for row in rows {
        let key = GroupKey {
            kind: kind_named(&row.kind),
            owner: row.owner,
            grants: grants.remove(&row.sample).unwrap_or_default(),
            row_security: row.row_security,
            as_owner: row.as_owner,
        };
        let groups = found.entry(row.schema).or_default();
        groups.entry(key).or_default().extend(row.names);
    }
}

fn in_order(groups: BTreeMap<GroupKey, Vec<String>>) -> Vec<ObjectGroup> {
    let mut groups: Vec<ObjectGroup> = groups
        .into_iter()
        .map(|(key, mut names)| {
            names.sort();
            ObjectGroup {
                kind: key.kind,
                names,
                owner: Some(key.owner),
                grants: key.grants,
                row_security: key.row_security,
                as_owner: key.as_owner,
            }
        })
        .collect();
    groups
        .sort_by(|a, b| (a.kind, b.names.len(), &a.names).cmp(&(b.kind, a.names.len(), &b.names)));
    groups
}

async fn read_schemas(conn: &mut PgConnection) -> Result<Vec<MapSchema>, sqlx::Error> {
    let schemas: Vec<SchemaRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT n.oid::int8 AS oid, n.nspname::text AS name, \
         pg_get_userbyid(n.nspowner)::text AS owner \
         FROM pg_namespace n WHERE {OWN_SCHEMAS} ORDER BY n.nspname"
    )))
    .fetch_all(&mut *conn)
    .await?;
    let schema_acls: Vec<AclRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT n.oid::int8 AS of, x.grantee = 0 AS is_public, r.rolname::text AS grantee, \
         x.privilege_type AS privilege, x.is_grantable AS grantable \
         FROM pg_namespace n \
         CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) x \
         LEFT JOIN pg_roles r ON r.oid = x.grantee WHERE {OWN_SCHEMAS}"
    )))
    .fetch_all(&mut *conn)
    .await?;
    let mut schema_grants = grants_by_object(schema_acls, false);
    let mut groups = read_tables(conn).await?;
    read_functions(conn, &mut groups).await?;
    let mut future = read_new_tables(conn).await?;

    Ok(schemas
        .into_iter()
        .map(|schema| {
            let grants = schema_grants.remove(&schema.oid).unwrap_or_default();
            let holders = |privilege: &str| {
                grants
                    .iter()
                    .filter(|grant| grant.privileges.contains(privilege))
                    .map(|grant| grant.role.clone())
                    .collect()
            };
            let grantors = |privilege: &str| {
                grants
                    .iter()
                    .filter(|grant| grant.grantable.contains(privilege))
                    .filter_map(|grant| grant.role.clone())
                    .collect()
            };
            MapSchema {
                usage: holders("USAGE"),
                create: holders("CREATE"),
                grantable_usage: grantors("USAGE"),
                grantable_create: grantors("CREATE"),
                name: schema.name,
                owner: Some(schema.owner),
                groups: groups.remove(&schema.oid).map(in_order).unwrap_or_default(),
                future: future.remove(&schema.oid).unwrap_or_default(),
            }
        })
        .collect())
}

/// Tables by schema and by what their access has in common.
async fn read_tables(conn: &mut PgConnection) -> Result<Groups, sqlx::Error> {
    // Grouping by the text of the ACLs avoids taking apart those of every
    // table.
    let rows: Vec<GroupRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH by_column AS ( \
             SELECT attrelid, string_agg(DISTINCT attacl::text, ' ' ORDER BY attacl::text) AS acl \
             FROM pg_attribute WHERE attacl IS NOT NULL AND NOT attisdropped GROUP BY attrelid \
         ) \
         SELECT c.relnamespace::int8 AS schema, \
                CASE c.relkind WHEN 'v' THEN 'views' WHEN 'm' THEN 'materialized views' \
                     WHEN 'f' THEN 'foreign tables' ELSE 'tables' END AS kind, \
                pg_get_userbyid(c.relowner)::text AS owner, c.relrowsecurity AS row_security, \
                false AS as_owner, \
                min(c.oid::int8) AS sample, array_agg(c.relname::text) AS names \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         LEFT JOIN by_column b ON b.attrelid = c.oid \
         WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND {OWN_SCHEMAS} \
         GROUP BY 1, 2, c.relowner, c.relrowsecurity, c.relacl::text, b.acl"
    )))
    .fetch_all(&mut *conn)
    .await?;
    let samples: Vec<i64> = rows.iter().map(|row| row.sample).collect();
    let whole: Vec<AclRow> = sqlx::query_as(
        "SELECT c.oid::int8 AS of, x.grantee = 0 AS is_public, r.rolname::text AS grantee, \
         x.privilege_type AS privilege, x.is_grantable AS grantable \
         FROM pg_class c \
         CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) x \
         LEFT JOIN pg_roles r ON r.oid = x.grantee WHERE c.oid = ANY($1::int8[]::oid[])",
    )
    .bind(&samples)
    .fetch_all(&mut *conn)
    .await?;
    let columns: Vec<AclRow> = sqlx::query_as(
        "SELECT a.attrelid::int8 AS of, x.grantee = 0 AS is_public, r.rolname::text AS grantee, \
         x.privilege_type AS privilege, x.is_grantable AS grantable \
         FROM pg_attribute a CROSS JOIN LATERAL aclexplode(a.attacl) x \
         LEFT JOIN pg_roles r ON r.oid = x.grantee \
         WHERE a.attrelid = ANY($1::int8[]::oid[]) AND NOT a.attisdropped",
    )
    .bind(&samples)
    .fetch_all(&mut *conn)
    .await?;
    let mut whole = grants_by_object(whole, false);
    let mut columns = grants_by_object(columns, true);

    for (table, grants) in &mut columns {
        whole.entry(*table).or_default().append(grants);
    }
    let mut found = Groups::new();
    add_rows(&mut found, rows, whole);
    Ok(found)
}

/// Functions by schema and by what their access has in common.
async fn read_functions(conn: &mut PgConnection, found: &mut Groups) -> Result<(), sqlx::Error> {
    let rows: Vec<GroupRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT p.pronamespace::int8 AS schema, \
                CASE WHEN p.prorettype = 'trigger'::regtype THEN 'trigger functions' \
                     WHEN p.prorettype = 'event_trigger'::regtype THEN 'event trigger functions' \
                     WHEN p.prokind = 'p' THEN 'procedures' ELSE 'functions' END AS kind, \
                pg_get_userbyid(p.proowner)::text AS owner, false AS row_security, \
                p.prosecdef AS as_owner, min(p.oid::int8) AS sample, \
                array_agg(p.proname || '(' || oidvectortypes(p.proargtypes) || ')') AS names \
         FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE {OWN_SCHEMAS} \
         GROUP BY 1, 2, p.proowner, p.prosecdef, p.proacl::text"
    )))
    .fetch_all(&mut *conn)
    .await?;
    let samples: Vec<i64> = rows.iter().map(|row| row.sample).collect();
    // Unless it was changed, everyone may call a function.
    let acls: Vec<AclRow> = sqlx::query_as(
        "SELECT p.oid::int8 AS of, x.grantee = 0 AS is_public, r.rolname::text AS grantee, \
         x.privilege_type AS privilege, x.is_grantable AS grantable \
         FROM pg_proc p \
         CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) x \
         LEFT JOIN pg_roles r ON r.oid = x.grantee WHERE p.oid = ANY($1::int8[]::oid[])",
    )
    .bind(&samples)
    .fetch_all(&mut *conn)
    .await?;
    add_rows(found, rows, grants_by_object(acls, false));
    Ok(())
}

/// Foreign servers and foreign-data wrappers, which are in no schema.
async fn read_servers(conn: &mut PgConnection) -> Result<Vec<ObjectGroup>, sqlx::Error> {
    let mut found = Groups::new();
    for (kind, table, column, code) in [
        ("foreign servers", "pg_foreign_server", "srv", 'S'),
        (
            "foreign-data wrappers",
            "pg_foreign_data_wrapper",
            "fdw",
            'F',
        ),
    ] {
        let rows: Vec<GroupRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT 0::int8 AS schema, '{kind}' AS kind, \
             pg_get_userbyid({column}owner)::text AS owner, false AS row_security, \
             false AS as_owner, min(oid::int8) AS sample, array_agg({column}name::text) AS names \
             FROM {table} GROUP BY {column}owner, {column}acl::text"
        )))
        .fetch_all(&mut *conn)
        .await?;
        let samples: Vec<i64> = rows.iter().map(|row| row.sample).collect();
        let acls: Vec<AclRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT o.oid::int8 AS of, x.grantee = 0 AS is_public, r.rolname::text AS grantee, \
             x.privilege_type AS privilege, x.is_grantable AS grantable \
             FROM {table} o CROSS JOIN LATERAL \
             aclexplode(coalesce(o.{column}acl, acldefault('{code}', o.{column}owner))) x \
             LEFT JOIN pg_roles r ON r.oid = x.grantee WHERE o.oid = ANY($1::int8[]::oid[])"
        )))
        .bind(&samples)
        .fetch_all(&mut *conn)
        .await?;
        add_rows(&mut found, rows, grants_by_object(acls, false));
    }
    Ok(found.remove(&0).map(in_order).unwrap_or_default())
}

/// What the next table gets in each schema, for everyone likely to create one:
/// who owns the schema or a table in it, or has default privileges that apply.
async fn read_new_tables(
    conn: &mut PgConnection,
) -> Result<BTreeMap<i64, Vec<NewTables>>, sqlx::Error> {
    let creators = format!(
        "WITH creators AS ( \
             SELECT n.oid AS schema, r.oid AS creator, r.rolname::text AS name, \
                    row_number() OVER (ORDER BY n.oid, r.rolname) AS of \
             FROM ( \
                 SELECT n.oid AS schema, n.nspowner AS creator FROM pg_namespace n \
                 UNION SELECT c.relnamespace, c.relowner FROM pg_class c \
                       WHERE c.relkind IN ('r', 'p') \
                 UNION SELECT n.oid, d.defaclrole FROM pg_default_acl d \
                       JOIN pg_namespace n ON d.defaclnamespace IN (0, n.oid) \
                       WHERE d.defaclobjtype = 'r' \
             ) likely JOIN pg_namespace n ON n.oid = likely.schema \
             JOIN pg_roles r ON r.oid = likely.creator \
             WHERE {OWN_SCHEMAS} AND has_schema_privilege(r.oid, n.oid, 'CREATE') \
         )"
    );
    let rows: Vec<CreatorRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{creators} SELECT of, schema::int8 AS schema, name AS creator FROM creators ORDER BY of"
    )))
    .fetch_all(&mut *conn)
    .await?;
    // A default for all schemas replaces what PostgreSQL gives by itself. One
    // for a single schema only ever adds to it.
    let acls: Vec<AclRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{creators} SELECT c.of, x.grantee = 0 AS is_public, r.rolname::text AS grantee, \
         x.privilege_type AS privilege, x.is_grantable AS grantable \
         FROM creators c \
         LEFT JOIN pg_default_acl everywhere ON everywhere.defaclrole = c.creator \
              AND everywhere.defaclnamespace = 0 AND everywhere.defaclobjtype = 'r' \
         LEFT JOIN pg_default_acl here ON here.defaclrole = c.creator \
              AND here.defaclnamespace = c.schema AND here.defaclobjtype = 'r' \
         CROSS JOIN LATERAL ( \
             SELECT * FROM aclexplode(coalesce(everywhere.defaclacl, acldefault('r', c.creator))) \
             UNION ALL SELECT * FROM aclexplode(here.defaclacl) \
         ) x \
         LEFT JOIN pg_roles r ON r.oid = x.grantee"
    )))
    .fetch_all(&mut *conn)
    .await?;
    let mut grants = grants_by_object(acls, false);
    let mut found: BTreeMap<i64, Vec<NewTables>> = BTreeMap::new();
    for row in rows {
        found.entry(row.schema).or_default().push(NewTables {
            creator: row.creator,
            grants: grants.remove(&row.of).unwrap_or_default(),
        });
    }
    Ok(found)
}

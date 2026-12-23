//! Everything needed to work out who can reach which tables of a database.
//!
//! This only reads the catalogs. Whoever shows the map follows the memberships
//! and combines them with the grants, which keeps the answer small and lets it
//! explain itself. Tables of one schema with the same owner and grants are one
//! [`TableGroup`], so the size depends on how many ways access is given rather
//! than on how many tables there are.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sqlx::{Connection, PgConnection};

/// Schemas that belong to PostgreSQL itself.
const OWN_SCHEMAS: &str = "n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessMap {
    pub database: String,
    pub owner: String,
    /// The major version. PostgreSQL 16 changed who may hand out a role.
    pub server_version: i32,
    pub roles: Vec<MapRole>,
    pub memberships: Vec<MapMembership>,
    pub schemas: Vec<MapSchema>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct MapRole {
    pub name: String,
    pub login: bool,
    pub superuser: bool,
    /// Whether it inherits by default. Before PostgreSQL 16 this decided it.
    pub inherit: bool,
    pub createrole: bool,
    /// Whether it may connect to this database.
    pub connect: bool,
}

/// A membership, with the options PostgreSQL applies to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub struct MapMembership {
    pub member: String,
    pub role: String,
    pub inherit: bool,
    pub set: bool,
    pub admin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MapSchema {
    pub name: String,
    pub owner: String,
    /// Who holds `USAGE`. `None` is `PUBLIC`.
    pub usage: BTreeSet<Option<String>>,
    /// Who holds `CREATE`. `None` is `PUBLIC`.
    pub create: BTreeSet<Option<String>>,
    pub groups: Vec<TableGroup>,
    /// What a table gets when it is created now, by who creates it.
    pub future: Vec<NewTables>,
}

/// Tables of one kind and schema with the same owner and grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TableGroup {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub names: Vec<String>,
    pub owner: String,
    pub grants: Vec<MapGrant>,
    /// Row security can hide rows from whoever may read the table.
    pub row_security: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NewTables {
    pub creator: String,
    pub grants: Vec<MapGrant>,
}

/// What one role holds. The owner's own privileges are listed too, because an
/// owner can revoke them from itself.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct MapGrant {
    /// `None` is `PUBLIC`.
    pub role: Option<String>,
    pub privileges: BTreeSet<String>,
    /// The part of `privileges` held `WITH GRANT OPTION`.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub grantable: BTreeSet<String>,
    /// Whether this covers only some columns.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub columns: bool,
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
    let (database, owner, version): (String, String, i32) = sqlx::query_as(
        "SELECT datname::text, pg_get_userbyid(datdba)::text, \
         current_setting('server_version_num')::int \
         FROM pg_database WHERE datname = current_database()",
    )
    .fetch_one(&mut *conn)
    .await?;
    let roles = sqlx::query_as(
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
    Ok(AccessMap {
        database,
        owner,
        server_version: version / 10_000,
        roles,
        memberships,
        schemas,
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
    let mut memberships: Vec<MapMembership> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT m.rolname::text AS member, g.rolname::text AS role, {options}, \
         bool_or(a.admin_option) AS admin \
         FROM pg_auth_members a JOIN pg_roles g ON g.oid = a.roleid \
         JOIN pg_roles m ON m.oid = a.member \
         GROUP BY m.rolname, g.rolname ORDER BY 1, 2"
    )))
    .fetch_all(&mut *conn)
    .await?;
    // The owner of the database is in this role without a catalog row.
    memberships.push(MapMembership {
        member: owner.to_string(),
        role: "pg_database_owner".to_string(),
        inherit: true,
        set: false,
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
    /// Any one of the tables. They all have the same ACLs.
    sample: i64,
    names: Vec<String>,
}

#[derive(sqlx::FromRow)]
struct CreatorRow {
    of: i64,
    schema: i64,
    creator: String,
}

type GroupKey = (&'static str, String, Vec<MapGrant>, bool);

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
    let mut groups = read_groups(conn).await?;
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
            let mut groups: Vec<TableGroup> = groups
                .remove(&schema.oid)
                .into_iter()
                .flatten()
                .map(|((kind, owner, grants, row_security), mut names)| {
                    names.sort();
                    TableGroup {
                        kind,
                        names,
                        owner,
                        grants,
                        row_security,
                    }
                })
                .collect();
            groups.sort_by(|a, b| {
                (a.kind, b.names.len(), &a.names).cmp(&(b.kind, a.names.len(), &b.names))
            });
            MapSchema {
                usage: holders("USAGE"),
                create: holders("CREATE"),
                name: schema.name,
                owner: schema.owner,
                groups,
                future: future.remove(&schema.oid).unwrap_or_default(),
            }
        })
        .collect())
}

/// Tables by schema and by what their access has in common.
async fn read_groups(
    conn: &mut PgConnection,
) -> Result<BTreeMap<i64, BTreeMap<GroupKey, Vec<String>>>, sqlx::Error> {
    // Grouping by the text of the ACLs avoids taking apart those of every
    // table. The same grants made in another order are put together below.
    let rows: Vec<GroupRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH by_column AS ( \
             SELECT attrelid, string_agg(DISTINCT attacl::text, ' ' ORDER BY attacl::text) AS acl \
             FROM pg_attribute WHERE attacl IS NOT NULL AND NOT attisdropped GROUP BY attrelid \
         ) \
         SELECT c.relnamespace::int8 AS schema, \
                CASE c.relkind WHEN 'v' THEN 'views' WHEN 'm' THEN 'materialized views' \
                     WHEN 'f' THEN 'foreign tables' ELSE 'tables' END AS kind, \
                pg_get_userbyid(c.relowner)::text AS owner, c.relrowsecurity AS row_security, \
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

    let mut found: BTreeMap<i64, BTreeMap<GroupKey, Vec<String>>> = BTreeMap::new();
    for row in rows {
        let mut grants = whole.remove(&row.sample).unwrap_or_default();
        grants.extend(columns.remove(&row.sample).unwrap_or_default());
        let kind = match row.kind.as_str() {
            "views" => "views",
            "materialized views" => "materialized views",
            "foreign tables" => "foreign tables",
            _ => "tables",
        };
        found
            .entry(row.schema)
            .or_default()
            .entry((kind, row.owner, grants, row.row_security))
            .or_default()
            .extend(row.names);
    }
    Ok(found)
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

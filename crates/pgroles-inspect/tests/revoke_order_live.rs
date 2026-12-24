//! Revoking access that was passed on, and as owners who can't use the schema.
//! Everything happens in a database and with roles of its own.

use pgroles_core::diff::{Change, ReconciliationMode, diff, filter_changes};
use pgroles_core::manifest::{expand_manifest, parse_manifest};
use pgroles_core::model::RoleGraph;
use pgroles_core::sql::render_statements;
use pgroles_inspect::{AuthorityIssue, InspectConfig, inspect, preflight_authority_issues};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, Executor, PgPool};

const SETUP: &str = r#"
CREATE ROLE rvo_owner; CREATE ROLE rvo_a; CREATE ROLE rvo_b; CREATE ROLE rvo_other; CREATE ROLE rvo_keep;
CREATE SCHEMA rvo;
GRANT USAGE ON SCHEMA rvo TO rvo_owner, rvo_b, rvo_other;
GRANT USAGE ON SCHEMA rvo TO rvo_a WITH GRANT OPTION;
CREATE TABLE rvo.t (x int); ALTER TABLE rvo.t OWNER TO rvo_owner;
CREATE FUNCTION rvo.f(int) RETURNS int LANGUAGE sql AS 'SELECT 1';
REVOKE ALL ON FUNCTION rvo.f FROM PUBLIC; ALTER FUNCTION rvo.f OWNER TO rvo_owner;
CREATE SEQUENCE rvo.s; ALTER SEQUENCE rvo.s OWNER TO rvo_owner;
CREATE TYPE rvo.e AS ENUM ('x'); REVOKE ALL ON TYPE rvo.e FROM PUBLIC;
ALTER TYPE rvo.e OWNER TO rvo_owner;
CREATE FOREIGN DATA WRAPPER rvo_w; CREATE SERVER rvo_srv FOREIGN DATA WRAPPER rvo_w;
CREATE FOREIGN TABLE rvo.ft (x int) SERVER rvo_srv; ALTER FOREIGN TABLE rvo.ft OWNER TO rvo_owner;
GRANT USAGE ON FOREIGN DATA WRAPPER rvo_w TO rvo_a WITH GRANT OPTION;
GRANT USAGE ON FOREIGN SERVER rvo_srv TO rvo_a WITH GRANT OPTION;
SET ROLE rvo_owner;
GRANT SELECT ON rvo.ft TO rvo_a WITH GRANT OPTION;
GRANT SELECT ON rvo.t TO rvo_a WITH GRANT OPTION;
GRANT EXECUTE ON FUNCTION rvo.f TO rvo_b WITH GRANT OPTION;
GRANT USAGE ON SEQUENCE rvo.s TO rvo_a WITH GRANT OPTION;
GRANT USAGE ON TYPE rvo.e TO rvo_b WITH GRANT OPTION;
SET ROLE rvo_a;
GRANT SELECT ON rvo.ft TO rvo_b;
GRANT USAGE ON FOREIGN DATA WRAPPER rvo_w TO rvo_b;
GRANT USAGE ON FOREIGN SERVER rvo_srv TO rvo_b;
GRANT SELECT ON rvo.t TO rvo_b;
GRANT USAGE ON SEQUENCE rvo.s TO rvo_b;
SET ROLE rvo_b;
GRANT EXECUTE ON FUNCTION rvo.f TO rvo_a;
GRANT USAGE ON TYPE rvo.e TO rvo_a;
RESET ROLE;
"#;

const NOTHING_ALLOWED: &str = "
roles: [{name: rvo_a}, {name: rvo_b}, {name: rvo_keep}]
schemas: [{name: rvo}]
grants:
  - {role: rvo_b, privileges: [USAGE], object: {type: schema, name: rvo}}
  - {role: rvo_b, privileges: [INSERT], object: {type: foreign_table, schema: rvo, name: ft}}
  - {role: rvo_keep, privileges: [USAGE], object: {type: foreign_server, name: rvo_srv}}
  - {role: rvo_keep, privileges: [USAGE], object: {type: foreign_data_wrapper, name: rvo_w}}
";

struct Database {
    admin: PgPool,
    pool: PgPool,
}

impl Database {
    async fn new() -> Self {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
        let admin = PgPool::connect(&url).await.expect("a connection");
        let options: PgConnectOptions = url.parse().expect("a URL");
        remove(&admin).await;
        run(&admin, "CREATE DATABASE rvo_test").await;
        let pool = PgPool::connect_with(options.database("rvo_test")).await;
        let pool = pool.expect("a connection");
        run(&pool, SETUP).await;
        Self { admin, pool }
    }

    async fn plan(&self, manifest: &str) -> (Vec<Change>, Vec<AuthorityIssue>) {
        let manifest = parse_manifest(manifest).expect("a manifest");
        let expanded = expand_manifest(&manifest).expect("an expanded manifest");
        let desired = RoleGraph::from_expanded(&expanded, None).expect("a graph");
        let config = InspectConfig::from_expanded(&expanded, false);
        let current = inspect(&self.pool, &config).await.expect("inspection");
        let changes = filter_changes(diff(&current, &desired), ReconciliationMode::Authoritative);
        let issues = preflight_authority_issues(&self.pool, &changes, &current).await;
        (changes, issues.expect("a preflight"))
    }

    async fn apply(&self, changes: &[Change]) -> Result<(), sqlx::Error> {
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin().await?;
        for statement in changes.iter().flat_map(|c| render_statements(c).unwrap()) {
            tx.execute(sqlx::AssertSqlSafe(statement)).await?;
        }
        tx.commit().await
    }

    async fn close(self) {
        self.pool.close().await;
        remove(&self.admin).await;
    }
}

async fn run(pool: &PgPool, sql: &'static str) {
    sqlx::raw_sql(sql).execute(pool).await.expect(sql);
}

async fn remove(admin: &PgPool) {
    run(admin, "DROP DATABASE IF EXISTS rvo_test WITH (FORCE)").await;
    run(
        admin,
        "DROP ROLE IF EXISTS rvo_owner, rvo_a, rvo_b, rvo_other, rvo_keep",
    )
    .await;
}

#[tokio::test]
#[ignore = "needs a PostgreSQL superuser in DATABASE_URL"]
async fn revokes_that_postgresql_refuses_are_ordered_or_reported() {
    let database = Database::new().await;

    // Access was passed on in both directions, and rvo_a also loses USAGE.
    let (changes, issues) = database.plan(NOTHING_ALLOWED).await;
    assert!(issues.is_empty(), "{issues:?}");
    database.apply(&changes).await.expect("an ordered plan");
    let (changes, _) = database.plan(NOTHING_ALLOWED).await;
    assert_eq!(changes, []);

    // The plan can't revoke what it doesn't manage.
    run(
        &database.pool,
        "GRANT USAGE ON SCHEMA rvo TO rvo_a; \
         SET ROLE rvo_owner; GRANT EXECUTE ON FUNCTION rvo.f TO rvo_a WITH GRANT OPTION; \
         SET ROLE rvo_a; GRANT EXECUTE ON FUNCTION rvo.f TO rvo_other; RESET ROLE",
    )
    .await;
    let (changes, issues) = database.plan(NOTHING_ALLOWED).await;
    let [AuthorityIssue::DependentGrant { role, grantee, .. }] = &issues[..] else {
        panic!("{issues:?}");
    };
    assert_eq!((&**role, &**grantee), ("rvo_a", "rvo_other"));
    assert!(database.apply(&changes).await.is_err());

    // Foreign servers are in no schema, and are checked all the same.
    run(
        &database.pool,
        "GRANT USAGE ON FOREIGN SERVER rvo_srv TO rvo_a WITH GRANT OPTION; \
         SET ROLE rvo_a; GRANT USAGE ON FOREIGN SERVER rvo_srv TO rvo_other; RESET ROLE",
    )
    .await;
    let (_, issues) = database.plan(NOTHING_ALLOWED).await;
    assert!(
        issues.iter().any(|issue| matches!(issue,
            AuthorityIssue::DependentGrant { object_type, name, .. }
                if object_type == "foreign_server" && name == "rvo_srv")),
        "{issues:?}"
    );
    run(
        &database.pool,
        "REVOKE USAGE ON FOREIGN SERVER rvo_srv FROM rvo_a CASCADE",
    )
    .await;

    // With a second grant option, PostgreSQL has no objection.
    run(
        &database.pool,
        "SET ROLE rvo_owner; GRANT EXECUTE ON FUNCTION rvo.f TO rvo_b WITH GRANT OPTION; \
         SET ROLE rvo_b; GRANT EXECUTE ON FUNCTION rvo.f TO rvo_a WITH GRANT OPTION; RESET ROLE",
    )
    .await;
    let (mut changes, _) = database.plan(NOTHING_ALLOWED).await;
    changes.retain(|change| {
        matches!(change, Change::Revoke { role, grantor, .. }
            if role.as_str() == "rvo_a" && grantor.as_deref() == Some("rvo_owner"))
    });
    assert_eq!(changes.len(), 1);
    let issues = preflight_authority_issues(&database.pool, &changes, &RoleGraph::default()).await;
    assert!(issues.expect("a preflight").is_empty());
    database.apply(&changes).await.expect("a second option");

    run(
        &database.pool,
        "REVOKE ALL ON FUNCTION rvo.f FROM rvo_a, rvo_b CASCADE; \
         GRANT SELECT ON rvo.t TO rvo_a; REVOKE USAGE ON SCHEMA rvo FROM rvo_owner",
    )
    .await;
    let (changes, issues) = database.plan(NOTHING_ALLOWED).await;
    let [AuthorityIssue::GrantorLacksSchemaUsage { grantor, schema }] = &issues[..] else {
        panic!("{issues:?}");
    };
    assert_eq!((&**grantor, &**schema), ("rvo_owner", "rvo"));
    assert!(database.apply(&changes).await.is_err());

    // The advice works, also as part of the same plan.
    let fixed = format!(
        "{}  - {{role: rvo_owner, privileges: [USAGE], object: {{type: schema, name: rvo}}}}\n",
        NOTHING_ALLOWED.replace("{name: rvo_keep}]", "{name: rvo_keep}, {name: rvo_owner}]")
    );
    let (changes, issues) = database.plan(&fixed).await;
    assert!(issues.is_empty(), "{issues:?}");
    database.apply(&changes).await.expect("USAGE for the owner");

    database.close().await;
}

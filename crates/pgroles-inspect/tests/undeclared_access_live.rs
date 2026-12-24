//! Access held by roles outside the policy is reported, never planned.
//!
//! Requires DATABASE_URL; run with `cargo test -- --include-ignored`.

use std::collections::{BTreeMap, BTreeSet};

use pgroles_core::manifest::{expand_manifest, parse_manifest};
use pgroles_inspect::{
    InspectConfig, RawInspection, UndeclaredAccessKind as Kind, UndeclaredGrantee,
    inspect_with_diagnostics,
};
use sqlx::{Executor, PgPool};

struct Fixture {
    pool: PgPool,
    prefix: String,
}

const ROLES: [&str; 6] = ["owner", "app", "rogue", "peer", "table_owner", "root"];

impl Fixture {
    async fn new(name: &str) -> Self {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let fixture = Self {
            pool: PgPool::connect(&url).await.unwrap(),
            prefix: format!("undecl_{name}_{}", std::process::id()),
        };
        fixture
            .run(
                r#"
                CREATE ROLE $_owner; CREATE ROLE $_app; CREATE ROLE $_rogue LOGIN;
                CREATE ROLE $_peer; CREATE ROLE $_table_owner; CREATE ROLE $_root SUPERUSER;
                CREATE SCHEMA $_s AUTHORIZATION $_owner;
                CREATE SCHEMA $_elsewhere;
                CREATE TABLE $_s.orders (id int, secret text);
                CREATE TABLE $_s."Odd Name" (id int);
                CREATE VIEW $_s.v AS SELECT 1 AS x;
                CREATE SEQUENCE $_s.sq;
                CREATE FUNCTION $_s.f(int) RETURNS int LANGUAGE sql AS 'SELECT 1';
                CREATE TYPE $_s.mood AS ENUM ('ok');
                CREATE TABLE $_elsewhere.t (id int);
                ALTER TABLE $_s."Odd Name" OWNER TO $_table_owner;
                "#,
            )
            .await;
        fixture
    }

    async fn run(&self, sql: &str) {
        self.pool
            .execute(sqlx::AssertSqlSafe(
                sql.replace("$_", &format!("{}_", self.prefix)),
            ))
            .await
            .unwrap();
    }

    async fn drop(self) {
        self.run("DROP SCHEMA $_s CASCADE; DROP SCHEMA $_elsewhere CASCADE")
            .await;
        for role in ROLES {
            self.run(&format!("DROP OWNED BY $_{role}; DROP ROLE $_{role}"))
                .await;
        }
    }

    fn role(&self, name: &str) -> String {
        format!("{}_{name}", self.prefix)
    }

    fn config(&self, extra: &str) -> InspectConfig {
        let yaml = format!(
            "roles: [{{name: $_owner}}, {{name: $_app}}{extra}]\nschemas: [{{name: $_s, owner: $_owner}}]"
        )
        .replace("$_", &format!("{}_", self.prefix));
        InspectConfig::from_expanded(
            &expand_manifest(&parse_manifest(&yaml).unwrap()).unwrap(),
            false,
        )
    }

    /// Findings for this fixture's roles; other tests share the cluster.
    async fn find(&self, config: &InspectConfig) -> BTreeMap<String, UndeclaredGrantee> {
        let result = inspect_with_diagnostics(&self.pool, config).await.unwrap();
        self.ours(result.diagnostics.undeclared_grantees)
    }

    fn ours(&self, found: Vec<UndeclaredGrantee>) -> BTreeMap<String, UndeclaredGrantee> {
        found
            .into_iter()
            .filter_map(|grantee| {
                let name = grantee.role.strip_prefix(&format!("{}_", self.prefix))?;
                Some((name.to_string(), grantee.clone()))
            })
            .collect()
    }
}

#[tokio::test]
#[ignore]
async fn every_kind_of_direct_access_is_reported() {
    let fixture = Fixture::new("kinds").await;
    fixture
        .run(
            r#"
            GRANT USAGE ON SCHEMA $_s TO $_rogue;
            GRANT SELECT ON $_s.orders, $_s."Odd Name" TO $_rogue;
            GRANT DELETE ON $_s.orders TO $_rogue;
            GRANT UPDATE (secret) ON $_s.orders TO $_rogue;
            GRANT SELECT ON $_s.v TO $_rogue;
            GRANT USAGE ON SEQUENCE $_s.sq TO $_rogue;
            GRANT EXECUTE ON FUNCTION $_s.f(int) TO $_rogue;
            GRANT USAGE ON TYPE $_s.mood TO $_rogue;
            ALTER DEFAULT PRIVILEGES FOR ROLE $_owner IN SCHEMA $_s GRANT SELECT ON TABLES TO $_rogue;
            ALTER DEFAULT PRIVILEGES FOR ROLE $_owner GRANT INSERT ON TABLES TO $_rogue;
            GRANT SELECT ON $_elsewhere.t TO $_rogue;
            "#,
        )
        .await;
    let found = fixture
        .find(&fixture.config("").reporting_undeclared_access([]))
        .await;
    let unasked = fixture.find(&fixture.config("")).await;
    let schema = fixture.role("s");
    fixture.drop().await;

    assert!(unasked.is_empty(), "the read is opt-in");
    let rogue = &found["rogue"];
    assert!(rogue.can_login);
    let access: BTreeMap<(bool, Kind), (Vec<&str>, usize)> = rogue
        .access
        .iter()
        .map(|access| {
            assert!(access.schema.as_deref().is_none_or(|name| name == schema));
            let privileges = access.privileges.iter().map(String::as_str).collect();
            (
                (access.schema.is_some(), access.kind),
                (privileges, access.objects),
            )
        })
        .collect();
    assert_eq!(
        access,
        BTreeMap::from([
            ((false, Kind::DefaultPrivileges), (vec!["INSERT"], 1)),
            ((true, Kind::DefaultPrivileges), (vec!["SELECT"], 1)),
            ((true, Kind::Schema), (vec!["USAGE"], 1)),
            ((true, Kind::Table), (vec!["DELETE", "SELECT"], 2)),
            ((true, Kind::Column), (vec!["UPDATE"], 1)),
            ((true, Kind::View), (vec!["SELECT"], 1)),
            ((true, Kind::Sequence), (vec!["USAGE"], 1)),
            ((true, Kind::Function), (vec!["EXECUTE"], 1)),
            ((true, Kind::Type), (vec!["USAGE"], 1)),
        ])
    );
}

#[tokio::test]
#[ignore]
async fn accounted_owning_and_superuser_roles_are_not_reported() {
    let fixture = Fixture::new("quiet").await;
    fixture
        .run(
            r#"
            GRANT SELECT ON $_s.orders TO $_app, $_rogue, $_peer, $_root, PUBLIC, pg_monitor;
            GRANT SELECT ON $_s."Odd Name" TO $_table_owner;
            "#,
        )
        .await;
    let reported = fixture
        .find(
            &fixture
                .config("")
                .reporting_undeclared_access([fixture.role("peer")]),
        )
        .await;
    // Declaring the role is how a policy accepts a role managed elsewhere.
    let accepted = fixture
        .find(
            &fixture
                .config(", {name: $_rogue, external: true, preserve_undeclared_grants: true}")
                .reporting_undeclared_access([fixture.role("peer")]),
        )
        .await;
    fixture.drop().await;

    assert_eq!(
        reported.keys().collect::<BTreeSet<_>>(),
        BTreeSet::from([&"rogue".to_string()])
    );
    assert!(accepted.is_empty());
}

#[tokio::test]
#[ignore]
async fn a_shared_read_answers_each_policy_separately() {
    let fixture = Fixture::new("shared").await;
    fixture
        .run("GRANT SELECT ON $_s.orders TO $_rogue, $_peer")
        .await;
    let knows_peer = fixture
        .config("")
        .reporting_undeclared_access([fixture.role("peer")]);
    let knows_rogue = fixture
        .config("")
        .reporting_undeclared_access([fixture.role("rogue")]);
    let shared = RawInspection::read(
        &fixture.pool,
        &InspectConfig::union_of([&knows_peer, &knows_rogue]),
    )
    .await
    .unwrap();
    let mut names = Vec::new();
    for config in [&knows_peer, &knows_rogue] {
        let result = shared.derive(&fixture.pool, config).await.unwrap();
        names.push(
            fixture
                .ours(result.diagnostics.undeclared_grantees)
                .into_keys()
                .collect::<Vec<_>>(),
        );
    }
    let narrow = RawInspection::read(&fixture.pool, &knows_peer)
        .await
        .unwrap();
    let left_out = narrow.covers(&knows_rogue);
    fixture.drop().await;

    assert_eq!(names, [["rogue"], ["peer"]]);
    assert!(
        !left_out,
        "a read that left a role out cannot answer for a policy that would report it"
    );
}

#[tokio::test]
#[ignore]
async fn a_policy_of_global_defaults_reports_other_holders_of_the_same_defaults() {
    let fixture = Fixture::new("global").await;
    fixture
        .run(
            "ALTER DEFAULT PRIVILEGES FOR ROLE $_owner GRANT SELECT ON TABLES TO $_app, $_rogue;
             ALTER DEFAULT PRIVILEGES FOR ROLE $_owner GRANT USAGE ON SEQUENCES TO $_rogue;
             ALTER DEFAULT PRIVILEGES FOR ROLE $_table_owner GRANT DELETE ON TABLES TO $_rogue;",
        )
        .await;
    let yaml = "roles: [{name: $_owner}, {name: $_app}]
default_privileges:
  - owner: $_owner
    scope: {type: global}
    grant: [{role: $_app, privileges: [SELECT], on_type: table}]"
        .replace("$_", &format!("{}_", fixture.prefix));
    let config = InspectConfig::from_expanded(
        &expand_manifest(&parse_manifest(&yaml).unwrap()).unwrap(),
        false,
    )
    .reporting_undeclared_access([]);
    let found = fixture.find(&config).await;
    fixture.drop().await;

    let rogue = &found["rogue"];
    assert_eq!(found.len(), 1);
    assert_eq!(rogue.access.len(), 1, "{rogue}");
    assert_eq!(
        rogue.access[0].privileges,
        BTreeSet::from(["SELECT".to_string()]),
        "only the declared owner and type are this policy's business"
    );
}

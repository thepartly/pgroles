//! Effective access as PostgreSQL reports it, checked by using it.
//!
//! Requires DATABASE_URL; run with `cargo test -- --include-ignored`.

use std::collections::{BTreeMap, BTreeSet};

use pgroles_core::access::{AccessTarget, EffectiveAccess};
use pgroles_core::manifest::{ObjectType, Privilege};
use pgroles_inspect::{AccessError, AccessReader};
use sqlx::{Connection, Executor, PgConnection, PgPool};

struct Fixture {
    pool: PgPool,
    prefix: String,
}

const ROLES: [&str; 13] = [
    "owner",
    "readers",
    "team",
    "direct",
    "inherits",
    "switcher",
    "column",
    "no_usage",
    "split",
    "reads_all",
    "root",
    "to_root",
    "nobody",
];

impl Fixture {
    async fn new(name: &str) -> Self {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let fixture = Self {
            pool: PgPool::connect(&url).await.unwrap(),
            prefix: format!("eff_{name}_{}", std::process::id()),
        };
        fixture
            .run(
                r#"
                CREATE ROLE $_owner LOGIN;
                CREATE ROLE $_readers;
                CREATE ROLE $_team IN ROLE $_readers;
                CREATE ROLE $_direct LOGIN;
                CREATE ROLE $_inherits LOGIN IN ROLE $_team;
                CREATE ROLE $_switcher LOGIN NOINHERIT IN ROLE $_readers;
                CREATE ROLE $_column LOGIN;
                CREATE ROLE $_no_usage LOGIN;
                CREATE ROLE $_split LOGIN NOINHERIT;
                CREATE ROLE $_reads_all LOGIN IN ROLE pg_read_all_data;
                CREATE ROLE $_root SUPERUSER LOGIN;
                CREATE ROLE $_to_root LOGIN NOINHERIT IN ROLE $_root;
                CREATE ROLE $_nobody LOGIN;
                CREATE SCHEMA $_s AUTHORIZATION $_owner;
                SET ROLE $_owner;
                CREATE TABLE $_s.cards (id int, last4 text);
                CREATE TABLE $_s.other (id int);
                CREATE SEQUENCE $_s.sq;
                CREATE FUNCTION $_s.f(int) RETURNS int LANGUAGE sql AS 'SELECT 1';
                CREATE FUNCTION $_s.f(text) RETURNS int LANGUAGE sql AS 'SELECT 1';
                GRANT USAGE ON SCHEMA $_s TO $_readers, $_direct, $_column;
                GRANT SELECT ON $_s.cards TO $_readers, $_direct, $_no_usage;
                GRANT INSERT ON $_s.cards TO $_direct;
                GRANT SELECT (last4) ON $_s.cards TO $_column;
                RESET ROLE;
                "#,
            )
            .await;
        fixture
    }

    fn sql(&self, sql: &str) -> String {
        sql.replace("$_", &format!("{}_", self.prefix))
    }

    async fn run(&self, sql: &str) {
        self.pool
            .execute(sqlx::AssertSqlSafe(self.sql(sql)))
            .await
            .unwrap();
    }

    async fn drop(self) {
        self.run("DROP SCHEMA $_s CASCADE").await;
        for role in ROLES {
            self.run(&format!("DROP OWNED BY $_{role}")).await;
        }
        for role in ROLES {
            self.run(&format!("DROP ROLE $_{role}")).await;
        }
    }

    fn target(&self, object_type: ObjectType, name: &str) -> AccessTarget {
        AccessTarget {
            object_type,
            schema: Some(self.sql("$_s")),
            name: Some(name.to_string()),
        }
    }

    async fn access(
        &self,
        target: &AccessTarget,
        privilege: Privilege,
    ) -> BTreeMap<String, EffectiveAccess> {
        let reader = AccessReader::new(&self.pool).await.unwrap();
        let mut found = reader
            .read(target, &BTreeSet::from([privilege]))
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        found
            .remove(0)
            .access
            .into_iter()
            .filter_map(|access| {
                let name = access.role.strip_prefix(&format!("{}_", self.prefix))?;
                Some((name.to_string(), access.clone()))
            })
            .collect()
    }

    /// Whether `login` can run `sql`, trying each role it may switch to.
    async fn can_run(&self, login: &str, sql: &str) -> bool {
        let url = std::env::var("DATABASE_URL").unwrap();
        let mut attempts = vec![String::new()];
        attempts.extend(ROLES.map(|role| self.sql(&format!("SET LOCAL ROLE $_{role};"))));
        let mut connection = PgConnection::connect(&url).await.unwrap();
        let mut succeeded = false;
        for switch in attempts {
            let script = self.sql(&format!(
                "BEGIN; SET LOCAL SESSION AUTHORIZATION $_{login}; {switch} {sql};"
            ));
            succeeded |= connection
                .execute(sqlx::AssertSqlSafe(script))
                .await
                .is_ok();
            connection.execute("ROLLBACK").await.unwrap();
        }
        connection.close().await.unwrap();
        succeeded
    }
}

#[tokio::test]
#[ignore]
async fn the_answer_matches_what_each_login_can_run() {
    let fixture = Fixture::new("truth").await;
    let cards = fixture.target(ObjectType::Table, "cards");
    let select = fixture.access(&cards, Privilege::Select).await;
    let insert = fixture.access(&cards, Privilege::Insert).await;
    let mut disagreements = Vec::new();
    for role in ROLES {
        if ["readers", "team"].contains(&role) {
            assert!(!select.contains_key(role), "{role} cannot log in");
            continue;
        }
        for (found, statement) in [
            (&select, "SELECT last4 FROM $_s.cards"),
            (&insert, "INSERT INTO $_s.cards VALUES (1, 'x')"),
        ] {
            let actual = fixture.can_run(role, statement).await;
            if found.contains_key(role) != actual {
                disagreements.push(format!("{role}: {statement}: actually {actual}"));
            }
        }
    }
    let prefix = fixture.prefix.clone();
    fixture.drop().await;

    assert!(disagreements.is_empty(), "{disagreements:#?}");
    let routes: BTreeMap<&str, String> = select
        .iter()
        .map(|(role, access)| {
            let route = access.route.to_string().replace(&format!("{prefix}_"), "");
            (role.as_str(), route)
        })
        .collect();
    let to_root = if routes["to_root"].contains("SET ROLE") {
        "\"root\" is a superuser, via to_root > root, after SET ROLE \"root\""
    } else {
        panic!("{routes:#?}")
    };
    assert_eq!(
        routes,
        BTreeMap::from([
            ("owner", "owner".to_string()),
            ("direct", "granted directly".to_string()),
            (
                "inherits",
                "granted to \"readers\", via inherits > team > readers".to_string()
            ),
            (
                "switcher",
                "granted to \"readers\", via switcher > readers, after SET ROLE \"readers\""
                    .to_string()
            ),
            ("column", "granted directly".to_string()),
            (
                "reads_all",
                "through \"pg_read_all_data\", via reads_all > pg_read_all_data".to_string()
            ),
            ("root", "superuser".to_string()),
            ("to_root", to_root.to_string()),
        ])
    );
    assert!(select["column"].columns_only);
    assert!(!select["direct"].columns_only);
}

#[tokio::test]
#[ignore]
async fn public_and_schema_usage_are_part_of_the_answer() {
    let fixture = Fixture::new("public").await;
    let cards = fixture.target(ObjectType::Table, "cards");
    fixture.run("GRANT SELECT ON $_s.cards TO PUBLIC").await;
    let without_usage = fixture.access(&cards, Privilege::Select).await;
    fixture.run("GRANT USAGE ON SCHEMA $_s TO PUBLIC").await;
    let with_usage = fixture.access(&cards, Privilege::Select).await;
    // USAGE through one role and SELECT through another never meet in one
    // session of a login that inherits neither.
    fixture
        .run(
            "REVOKE USAGE ON SCHEMA $_s FROM PUBLIC; REVOKE SELECT ON $_s.cards FROM PUBLIC;
             REVOKE SELECT ON $_s.cards FROM $_readers;
             GRANT SELECT ON $_s.cards TO $_team; GRANT $_readers, $_no_usage TO $_split;",
        )
        .await;
    let split = fixture.access(&cards, Privilege::Select).await;
    let split_can_read = fixture.can_run("split", "SELECT 1 FROM $_s.cards").await;
    fixture.drop().await;

    assert!(!without_usage.contains_key("nobody"));
    assert_eq!(
        with_usage["nobody"].route.to_string(),
        "granted to PUBLIC".to_string()
    );
    assert!(!split.contains_key("split"));
    assert!(!split_can_read);
}

#[tokio::test]
#[ignore]
async fn wildcards_overloads_and_other_kinds_resolve() {
    let fixture = Fixture::new("kinds").await;
    let reader = AccessReader::new(&fixture.pool).await.unwrap();
    let count = async |object_type, name: &str| {
        reader
            .read(
                &fixture.target(object_type, name),
                &pgroles_core::access::privileges_of(object_type)
                    .iter()
                    .copied()
                    .collect(),
            )
            .await
            .map(|found| found.len())
    };
    let tables = count(ObjectType::Table, "*").await.unwrap();
    let overloads = count(ObjectType::Function, "f").await.unwrap();
    let signature = count(ObjectType::Function, "f(integer)").await.unwrap();
    let sequences = count(ObjectType::Sequence, "sq").await.unwrap();
    let missing = count(ObjectType::View, "cards").await;
    let schema = reader
        .read(
            &AccessTarget {
                object_type: ObjectType::Schema,
                schema: None,
                name: Some(fixture.sql("$_s")),
            },
            &BTreeSet::from([Privilege::Usage]),
        )
        .await
        .unwrap();
    let database = reader
        .read(
            &AccessTarget {
                object_type: ObjectType::Database,
                schema: None,
                name: None,
            },
            &BTreeSet::from([Privilege::Connect]),
        )
        .await
        .unwrap();
    let direct = fixture.sql("$_direct");
    fixture.drop().await;

    assert_eq!((tables, overloads, signature, sequences), (2, 2, 1, 1));
    assert!(matches!(missing, Err(AccessError::NoSuchObject(_))));
    assert!(schema[0].access.iter().any(|access| access.role == direct));
    assert!(
        database[0]
            .access
            .iter()
            .any(|access| access.role == direct && access.route.to_string() == "granted to PUBLIC")
    );
}

#[tokio::test]
#[ignore]
async fn a_type_wildcard_covers_underscored_names_but_not_generated_types() {
    let fixture = Fixture::new("types").await;
    fixture
        .run(
            "CREATE TYPE $_s.clean AS ENUM ('a'); CREATE TYPE $_s._secret AS ENUM ('a');
             CREATE TYPE $_s.pair AS (a int); CREATE DOMAIN $_s.code AS text;
             REVOKE USAGE ON TYPE $_s.clean, $_s._secret, $_s.pair, $_s.code FROM PUBLIC;
             GRANT USAGE ON TYPE $_s._secret TO $_direct;",
        )
        .await;
    let found = AccessReader::new(&fixture.pool)
        .await
        .unwrap()
        .read(
            &fixture.target(ObjectType::Type, "*"),
            &BTreeSet::from([Privilege::Usage]),
        )
        .await
        .unwrap();
    let holders: BTreeMap<String, Vec<String>> = found
        .into_iter()
        .map(|object| {
            let roles = object
                .access
                .into_iter()
                .filter_map(|access| {
                    let name = access.role.strip_prefix(&format!("{}_", fixture.prefix))?;
                    ["direct", "reads_all"]
                        .contains(&name)
                        .then(|| name.to_string())
                })
                .collect();
            (object.object.name.unwrap(), roles)
        })
        .collect();
    fixture.drop().await;

    assert_eq!(
        holders,
        BTreeMap::from([
            ("_secret".to_string(), vec!["direct".to_string()]),
            ("clean".to_string(), vec![]),
            ("code".to_string(), vec![]),
            ("pair".to_string(), vec![]),
        ])
    );
}

#[tokio::test]
#[ignore]
async fn a_route_leads_to_what_actually_gives_the_access() {
    let fixture = Fixture::new("route").await;
    fixture
        .run(
            "CREATE TYPE $_s.open AS ENUM ('a');
             GRANT $_readers TO $_column;",
        )
        .await;
    let cards = fixture.target(ObjectType::Table, "cards");
    let whole = fixture.access(&cards, Privilege::Select).await;
    let open = fixture
        .access(&fixture.target(ObjectType::Type, "open"), Privilege::Usage)
        .await;
    fixture.run("REVOKE $_readers FROM $_column").await;
    let columns = fixture.access(&cards, Privilege::Select).await;
    let readers = fixture.sql("$_readers");
    let column = fixture.sql("$_column");
    fixture.drop().await;

    assert!(!whole["column"].columns_only);
    assert_eq!(
        whole["column"].route.to_string(),
        format!("granted to \"{readers}\", via {column} > {readers}"),
        "a grant on one column does not give the whole table"
    );
    assert!(columns["column"].columns_only);
    assert_eq!(
        columns["column"].route.to_string(),
        "granted directly".to_string()
    );
    assert_eq!(
        open["reads_all"].route.to_string(),
        "granted to PUBLIC".to_string(),
        "pg_read_all_data gives nothing on types"
    );
}

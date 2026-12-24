//! Foreign tables, foreign servers and foreign-data wrappers against a live
//! PostgreSQL: grants converge, undeclared ones are reported before a manifest
//! names the kind and revoked after, and ordinary tables are never confused
//! with foreign ones.

use std::collections::BTreeSet;

use pgroles_core::access::{AccessSource, AccessTarget};
use pgroles_core::diff::{Change, diff};
use pgroles_core::export::role_graph_to_manifest;
use pgroles_core::manifest::{ObjectType, Privilege, expand_manifest, parse_manifest};
use pgroles_core::model::RoleGraph;
use pgroles_core::sql::{SqlContext, render_statements_with_context};
use pgroles_inspect::{
    AccessError, AccessReader, InspectAllConfig, InspectConfig, InspectError, InspectionResult,
    RawInspection, UndeclaredAccessKind, UnresolvedTargetReason, fetch_owned_relations,
    fetch_relation_inventory, inspect_all, inspect_with_diagnostics,
};
use sqlx::{Executor, PgPool};

struct Fixture {
    pool: PgPool,
    /// Suffix that keeps concurrently running tests apart.
    id: String,
}

impl Fixture {
    async fn new() -> Self {
        let pool = PgPool::connect(&std::env::var("DATABASE_URL").unwrap())
            .await
            .unwrap();
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let id = format!(
            "{}_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let fixture = Self { pool, id };
        // A wrapper without a handler needs no extension. It can't be queried,
        // but its privileges behave like any other's.
        fixture
            .run(
                r#"
                CREATE ROLE "reader_ID"; CREATE ROLE "other_ID"; CREATE ROLE "owner_ID";
                CREATE SCHEMA "app_ID";
                CREATE FOREIGN DATA WRAPPER "fdw_ID";
                CREATE SERVER "one_ID" FOREIGN DATA WRAPPER "fdw_ID";
                CREATE SERVER "two_ID" FOREIGN DATA WRAPPER "fdw_ID";
                CREATE TABLE "app_ID".local (id int);
                CREATE FOREIGN TABLE "app_ID".remote_a (id int) SERVER "one_ID";
                CREATE FOREIGN TABLE "app_ID"."Remote B" (id int) SERVER "one_ID";
                "#,
            )
            .await;
        fixture
    }

    fn name(&self, template: &str) -> String {
        template.replace("ID", &self.id)
    }

    async fn run(&self, sql: &str) {
        self.pool
            .execute(sqlx::AssertSqlSafe(self.name(sql)))
            .await
            .unwrap();
    }

    async fn ask(&self, sql: &str) -> bool {
        sqlx::query_scalar(sqlx::AssertSqlSafe(self.name(sql)))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    fn policy(&self, yaml: &str) -> (RoleGraph, InspectConfig) {
        let expanded = expand_manifest(&parse_manifest(&self.name(yaml)).unwrap()).unwrap();
        (
            RoleGraph::from_expanded(&expanded, None).unwrap(),
            InspectConfig::from_expanded(&expanded, false),
        )
    }

    async fn inspect(&self, config: &InspectConfig) -> InspectionResult {
        inspect_with_diagnostics(&self.pool, config).await.unwrap()
    }

    /// Apply the policy as `pgroles apply` renders it, then check that a second
    /// plan is empty. Returns the changes of the first.
    async fn converge(&self, yaml: &str) -> Vec<Change> {
        let (desired, config) = self.policy(yaml);
        let changes = diff(&self.inspect(&config).await.graph, &desired);
        let schema = self.name("app_ID");
        let context = SqlContext::default()
            .with_object_inventory(
                fetch_relation_inventory(&self.pool, &[&schema])
                    .await
                    .unwrap(),
            )
            .with_owned_relations(fetch_owned_relations(&self.pool, &[&schema]).await.unwrap());
        let mut transaction = self.pool.begin().await.unwrap();
        for change in &changes {
            for statement in render_statements_with_context(change, &context).unwrap() {
                transaction
                    .execute(sqlx::AssertSqlSafe(statement))
                    .await
                    .unwrap();
            }
        }
        transaction.commit().await.unwrap();
        let again = diff(&self.inspect(&config).await.graph, &desired);
        assert!(again.is_empty(), "{again:?}");
        changes
    }

    async fn cleanup(self) {
        self.run(
            r#"
            DROP SCHEMA "app_ID" CASCADE;
            DROP FOREIGN DATA WRAPPER "fdw_ID" CASCADE;
            DROP OWNED BY "reader_ID", "other_ID", "owner_ID";
            DROP ROLE "reader_ID"; DROP ROLE "other_ID"; DROP ROLE "owner_ID";
            "#,
        )
        .await;
        self.pool.close().await;
    }
}

const READ_REMOTE_A: &str =
    r#"SELECT has_table_privilege('reader_ID', '"app_ID".remote_a', 'SELECT')"#;
const READ_REMOTE_B: &str =
    r#"SELECT has_table_privilege('reader_ID', '"app_ID"."Remote B"', 'SELECT')"#;
const READ_LOCAL: &str = r#"SELECT has_table_privilege('reader_ID', '"app_ID".local', 'SELECT')"#;

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn named_and_wildcard_grants_converge() {
    let f = Fixture::new().await;

    f.converge(
        r#"
roles: [{name: reader_ID}]
grants:
  - {role: reader_ID, privileges: [SELECT], object: {type: foreign_table, schema: app_ID, name: remote_a}}
  - {role: reader_ID, privileges: [USAGE], object: {type: foreign_server, name: one_ID}}
  - {role: reader_ID, privileges: [USAGE], object: {type: foreign_data_wrapper, name: fdw_ID}}
"#,
    )
    .await;
    assert!(f.ask(READ_REMOTE_A).await);
    assert!(!f.ask(READ_REMOTE_B).await);
    assert!(
        f.ask("SELECT has_server_privilege('reader_ID', 'one_ID', 'USAGE')")
            .await
    );
    assert!(
        !f.ask("SELECT has_server_privilege('reader_ID', 'two_ID', 'USAGE')")
            .await
    );
    assert!(
        f.ask("SELECT has_foreign_data_wrapper_privilege('reader_ID', 'fdw_ID', 'USAGE')")
            .await
    );

    // The foreign wildcard covers every foreign table and nothing else.
    f.converge(
        r#"
roles: [{name: reader_ID}]
grants:
  - {role: reader_ID, privileges: [SELECT], object: {type: foreign_table, schema: app_ID, name: "*"}}
"#,
    )
    .await;
    assert!(f.ask(READ_REMOTE_A).await);
    assert!(f.ask(READ_REMOTE_B).await);
    assert!(!f.ask(READ_LOCAL).await);

    // Dropping one rule while others keep the kind managed revokes it.
    f.converge(
        r#"
roles: [{name: reader_ID}]
grants:
  - {role: reader_ID, privileges: [SELECT], object: {type: foreign_table, schema: app_ID, name: "Remote B"}}
  - {role: reader_ID, privileges: [USAGE], object: {type: foreign_server, name: two_ID}}
"#,
    )
    .await;
    assert!(!f.ask(READ_REMOTE_A).await);
    assert!(f.ask(READ_REMOTE_B).await);
    assert!(
        !f.ask("SELECT has_server_privilege('reader_ID', 'one_ID', 'USAGE')")
            .await
    );

    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn undeclared_grants_are_reported_until_a_rule_names_the_kind() {
    let f = Fixture::new().await;
    f.run(
        r#"
        GRANT SELECT ON "app_ID".remote_a, "app_ID"."Remote B" TO "other_ID";
        GRANT USAGE ON FOREIGN SERVER "one_ID" TO "other_ID";
        GRANT USAGE ON FOREIGN DATA WRAPPER "fdw_ID" TO "other_ID";
        "#,
    )
    .await;

    // `type: table` leaves foreign tables alone: nothing extra is granted, and
    // access from before pgroles knew about foreign objects is not revoked.
    let tables_only = r#"
roles: [{name: reader_ID}, {name: other_ID}]
grants:
  - {role: reader_ID, privileges: [SELECT], object: {type: table, schema: app_ID, name: "*"}}
"#;
    let changes = f.converge(tables_only).await;
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert!(f.ask(READ_LOCAL).await);
    assert!(!f.ask(READ_REMOTE_A).await);

    let (_, config) = f.policy(tables_only);
    let found = f.inspect(&config).await.diagnostics;
    assert!(found.blocking_message().is_none());
    let reported: BTreeSet<_> = found
        .unmanaged_foreign_grants
        .iter()
        .map(|grant| (grant.role.clone(), grant.object_type, grant.object_count))
        .collect();
    let other = f.name("other_ID");
    assert_eq!(
        reported,
        BTreeSet::from([
            (other.clone(), ObjectType::ForeignTable, 2),
            (other.clone(), ObjectType::ForeignServer, 1),
            (other, ObjectType::ForeignDataWrapper, 1),
        ])
    );

    // Naming each kind, even only as an absence, brings it under management.
    let changes = f
        .converge(
            r#"
roles: [{name: reader_ID}, {name: other_ID}]
grants:
  - {role: reader_ID, privileges: [SELECT], object: {type: table, schema: app_ID, name: "*"}}
  - {role: reader_ID, privileges: [SELECT], object: {type: foreign_table, schema: app_ID, name: remote_a}}
  - {role: other_ID, ensure: absent, privileges: [USAGE], object: {type: foreign_server, name: one_ID}}
"#,
        )
        .await;
    let revoked: BTreeSet<_> = changes
        .iter()
        .filter_map(|change| match change {
            Change::Revoke { object_type, .. } => Some(*object_type),
            _ => None,
        })
        .collect();
    assert_eq!(
        revoked,
        BTreeSet::from([ObjectType::ForeignTable, ObjectType::ForeignServer])
    );
    // No rule names wrappers yet.
    assert!(
        f.ask("SELECT has_foreign_data_wrapper_privilege('other_ID', 'fdw_ID', 'USAGE')")
            .await
    );

    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn public_and_delegated_grants_are_revoked() {
    let f = Fixture::new().await;
    // The second entry on the server belongs to `other`, not to the owner, so
    // a plain revoke would silently leave it.
    f.run(
        r#"
        GRANT USAGE ON FOREIGN SERVER "one_ID" TO "other_ID" WITH GRANT OPTION;
        SET ROLE "other_ID"; GRANT USAGE ON FOREIGN SERVER "one_ID" TO "reader_ID"; RESET ROLE;
        GRANT USAGE ON FOREIGN SERVER "one_ID" TO PUBLIC;
        GRANT SELECT ON "app_ID".remote_a TO PUBLIC;
        "#,
    )
    .await;
    f.converge(
        r#"
roles: [{name: reader_ID}, {name: other_ID}]
grants:
  - {role: other_ID, privileges: [USAGE], object: {type: foreign_server, name: one_ID}}
  - {role: PUBLIC, ensure: absent, privileges: [USAGE], object: {type: foreign_server, name: one_ID}}
  - {role: PUBLIC, ensure: absent, privileges: [SELECT], object: {type: foreign_table, schema: app_ID, name: "*"}}
"#,
    )
    .await;
    assert!(
        !f.ask("SELECT has_server_privilege('reader_ID', 'one_ID', 'USAGE')")
            .await
    );
    assert!(!f.ask(READ_REMOTE_A).await);

    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn a_public_rule_alone_manages_no_role() {
    let f = Fixture::new().await;
    f.run(r#"GRANT USAGE ON FOREIGN SERVER "one_ID" TO "other_ID", PUBLIC"#)
        .await;
    let changes = f
        .converge(
            r#"
roles: [{name: other_ID}]
grants:
  - {role: PUBLIC, ensure: absent, privileges: [USAGE], object: {type: foreign_server, name: one_ID}}
"#,
        )
        .await;
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert!(
        f.ask("SELECT has_server_privilege('other_ID', 'one_ID', 'USAGE')")
            .await
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn an_owner_keeps_its_own_privileges() {
    let f = Fixture::new().await;
    f.run(
        r#"
        GRANT USAGE ON SCHEMA "app_ID" TO "owner_ID";
        ALTER FOREIGN TABLE "app_ID".remote_a OWNER TO "owner_ID";
        GRANT USAGE ON FOREIGN DATA WRAPPER "fdw_ID" TO "owner_ID";
        ALTER SERVER "one_ID" OWNER TO "owner_ID";
        GRANT SELECT ON "app_ID".remote_a TO "reader_ID";
        GRANT USAGE ON FOREIGN SERVER "one_ID" TO "reader_ID";
        "#,
    )
    .await;
    f.converge(
        r#"
roles: [{name: reader_ID}, {name: owner_ID}]
grants:
  - {role: owner_ID, privileges: [USAGE], object: {type: schema, name: app_ID}}
  - {role: reader_ID, privileges: [SELECT], object: {type: foreign_table, schema: app_ID, name: "Remote B"}}
  - {role: reader_ID, privileges: [USAGE], object: {type: foreign_server, name: two_ID}}
"#,
    )
    .await;
    assert!(!f.ask(READ_REMOTE_A).await);
    assert!(
        f.ask(r#"SELECT has_table_privilege('owner_ID', '"app_ID".remote_a', 'INSERT')"#)
            .await
    );
    assert!(
        f.ask("SELECT has_server_privilege('owner_ID', 'one_ID', 'USAGE')")
            .await
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn an_exported_manifest_round_trips() {
    let f = Fixture::new().await;
    f.run(
        r#"
        GRANT SELECT, INSERT ON "app_ID"."Remote B" TO "reader_ID";
        GRANT USAGE ON FOREIGN SERVER "one_ID" TO "reader_ID";
        GRANT USAGE ON FOREIGN DATA WRAPPER "fdw_ID" TO "reader_ID";
        "#,
    )
    .await;
    let mut graph = inspect_all(
        &f.pool,
        &InspectAllConfig {
            exclude_system_roles: true,
        },
    )
    .await
    .unwrap();
    // Other tests share this database.
    let reader = f.name("reader_ID");
    graph.roles.retain(|name, _| *name == reader);
    graph.grants.retain(|key, _| key.role.as_str() == reader);
    graph.schemas.retain(|name, _| *name == f.name("app_ID"));
    graph.memberships.clear();
    graph.default_privileges.clear();
    assert_eq!(graph.grants.len(), 3, "{:?}", graph.grants);

    let expanded = expand_manifest(&role_graph_to_manifest(&graph)).unwrap();
    let desired = RoleGraph::from_expanded(&expanded, None).unwrap();
    let config = InspectConfig::from_expanded(&expanded, false);
    let changes = diff(&f.inspect(&config).await.graph, &desired);
    assert!(changes.is_empty(), "{changes:?}");
    f.cleanup().await;
}

/// The operator derives several policies from one read.
#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn a_shared_read_keeps_each_policy_to_its_own_scope() {
    let f = Fixture::new().await;
    f.run(r#"GRANT USAGE ON FOREIGN SERVER "one_ID" TO "other_ID""#)
        .await;
    let (_, with_servers) = f.policy(
        r#"
roles: [{name: other_ID}]
grants:
  - {role: other_ID, privileges: [USAGE], object: {type: foreign_server, name: two_ID}}
"#,
    );
    let (_, without) = f.policy("roles: [{name: other_ID}]\nschemas: [{name: app_ID}]");
    let raw = RawInspection::read(&f.pool, &InspectConfig::union_of([&with_servers, &without]))
        .await
        .unwrap();

    let managed = raw.derive(&f.pool, &with_servers).await.unwrap();
    assert_eq!(managed.graph.grants.len(), 1);
    assert!(managed.diagnostics.is_empty());

    let unmanaged = raw.derive(&f.pool, &without).await.unwrap();
    assert!(unmanaged.graph.grants.is_empty());
    assert_eq!(unmanaged.diagnostics.unmanaged_foreign_grants.len(), 1);
    f.cleanup().await;
}

/// Without the check, a rule with the wrong type is granted by one apply and
/// revoked by the next.
#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn a_rule_must_say_whether_its_table_is_foreign() {
    let f = Fixture::new().await;
    let policy = |role: &str, ensure: &str, object_type: &str, table: &str| {
        f.policy(&format!(
            r#"
roles: [{{name: reader_ID}}]
grants:
  - {{role: {role}, ensure: {ensure}, privileges: [SELECT], object: {{type: {object_type}, schema: app_ID, name: "{table}"}}}}
"#
        ))
        .1
    };
    for (role, ensure) in [
        ("reader_ID", "present"),
        ("reader_ID", "absent"),
        ("PUBLIC", "present"),
    ] {
        for (object_type, table, foreign) in [
            ("foreign_table", "local", false),
            ("table", "remote_a", true),
            ("view", "Remote B", true),
        ] {
            let config = policy(role, ensure, object_type, table);
            let error = inspect_with_diagnostics(&f.pool, &config)
                .await
                .err()
                .unwrap();
            let InspectError::UnresolvedTargets(targets) = &error else {
                panic!("{error}");
            };
            let expected = if foreign {
                ObjectType::ForeignTable
            } else {
                ObjectType::Table
            };
            assert!(
                matches!(
                    targets[0].reason,
                    UnresolvedTargetReason::WrongKind { declare: Some(kind), .. } if kind == expected
                ),
                "{error}"
            );
        }
    }

    // One policy's mistake must not fail the read it shares with others.
    let wrong = policy("reader_ID", "present", "foreign_table", "local");
    let right = policy("reader_ID", "present", "table", "local");
    let raw = RawInspection::read(&f.pool, &InspectConfig::union_of([&wrong, &right]))
        .await
        .unwrap();
    assert!(raw.derive(&f.pool, &wrong).await.is_err());
    raw.derive(&f.pool, &right).await.unwrap();
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn a_rule_for_a_missing_server_or_wrapper_fails_before_planning() {
    let f = Fixture::new().await;
    let policy = |ensure: &str, server: &str, wrapper: &str| {
        f.policy(&format!(
            r#"
roles: [{{name: reader_ID}}]
grants:
  - {{role: reader_ID, ensure: {ensure}, privileges: [USAGE], object: {{type: foreign_server, name: {server}}}}}
  - {{role: reader_ID, ensure: {ensure}, privileges: [USAGE], object: {{type: foreign_data_wrapper, name: {wrapper}}}}}
"#
        ))
        .1
    };
    let present = policy("present", "one_ID", "fdw_ID");
    // A wrapper's name is no server's name.
    let missing = policy("present", "fdw_ID", "one_ID");
    let absent = policy("absent", "gone_ID", "gone_ID");

    inspect_with_diagnostics(&f.pool, &present).await.unwrap();
    inspect_with_diagnostics(&f.pool, &absent).await.unwrap();
    let error = inspect_with_diagnostics(&f.pool, &missing)
        .await
        .err()
        .unwrap();
    let InspectError::UnresolvedTargets(targets) = error else {
        panic!("{error}");
    };
    assert_eq!(
        targets
            .iter()
            .map(|target| (target.target.as_str(), &target.reason))
            .collect::<Vec<_>>(),
        [
            (
                f.name("foreign_data_wrapper \"one_ID\"").as_str(),
                &UnresolvedTargetReason::ObjectMissing
            ),
            (
                f.name("foreign_server \"fdw_ID\"").as_str(),
                &UnresolvedTargetReason::ObjectMissing
            ),
        ]
    );
    let narrow = RawInspection::read(&f.pool, &present).await.unwrap();
    assert!(!narrow.covers(&missing));
    f.cleanup().await;
}

/// Roles outside the policy hold access to a kind the policy manages.
#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn undeclared_roles_are_reported_on_servers_the_policy_manages() {
    let f = Fixture::new().await;
    f.run(
        r#"
        GRANT USAGE ON FOREIGN SERVER "one_ID" TO "other_ID";
        GRANT USAGE ON FOREIGN DATA WRAPPER "fdw_ID" TO "other_ID";
        "#,
    )
    .await;
    let reporting = |yaml: &str| {
        f.policy(yaml)
            .1
            .reporting_undeclared_access([f.name("reader_ID")])
    };
    let servers = reporting(
        r#"
roles: [{name: reader_ID}]
grants:
  - {role: reader_ID, privileges: [USAGE], object: {type: foreign_server, name: two_ID}}
"#,
    );
    let neither = reporting("roles: [{name: reader_ID}]");
    let raw = RawInspection::read(&f.pool, &InspectConfig::union_of([&servers, &neither]))
        .await
        .unwrap();
    let mut found = Vec::new();
    for config in [&servers, &neither] {
        let result = raw.derive(&f.pool, config).await.unwrap();
        // Tests share the cluster, so other roles can appear as well.
        found.push(
            result
                .diagnostics
                .undeclared_grantees
                .into_iter()
                .filter(|grantee| grantee.role == f.name("other_ID"))
                .flat_map(|grantee| grantee.access)
                .map(|access| (access.kind, access.objects))
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(
        found,
        [vec![(UndeclaredAccessKind::ForeignServer, 1)], vec![]]
    );
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn effective_access_covers_foreign_objects() {
    let f = Fixture::new().await;
    f.run(
        r#"
        ALTER ROLE "reader_ID" LOGIN;
        ALTER ROLE "other_ID" LOGIN;
        GRANT USAGE ON SCHEMA "app_ID" TO "reader_ID";
        GRANT SELECT ON "app_ID".remote_a TO "reader_ID";
        GRANT USAGE ON FOREIGN SERVER "one_ID" TO "reader_ID";
        GRANT USAGE ON FOREIGN DATA WRAPPER "fdw_ID" TO "other_ID";
        "#,
    )
    .await;
    let reader = AccessReader::new(&f.pool).await.unwrap();
    for (object_type, schema, name, privilege, login) in [
        (
            ObjectType::ForeignTable,
            Some("app_ID"),
            "remote_a",
            Privilege::Select,
            "reader_ID",
        ),
        (
            ObjectType::ForeignServer,
            None,
            "one_ID",
            Privilege::Usage,
            "reader_ID",
        ),
        (
            ObjectType::ForeignDataWrapper,
            None,
            "fdw_ID",
            Privilege::Usage,
            "other_ID",
        ),
    ] {
        let target = AccessTarget {
            object_type,
            schema: schema.map(|schema| f.name(schema)),
            name: Some(f.name(name)),
        };
        let found = reader
            .read(&target, &BTreeSet::from([privilege]))
            .await
            .unwrap();
        let ours: Vec<_> = found[0]
            .access
            .iter()
            .filter(|access| access.role.ends_with(&f.id))
            .map(|access| (access.role.clone(), access.route.source))
            .collect();
        assert_eq!(ours, [(f.name(login), AccessSource::Grant)], "{target}");
    }

    // A foreign table is not an ordinary one here either.
    let as_table = AccessTarget {
        object_type: ObjectType::Table,
        schema: Some(f.name("app_ID")),
        name: Some("remote_a".to_string()),
    };
    assert!(matches!(
        reader
            .read(&as_table, &BTreeSet::from([Privilege::Select]))
            .await,
        Err(AccessError::NoSuchObject(_))
    ));
    f.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn server_grants_are_reported_without_any_schema() {
    let f = Fixture::new().await;
    f.run(
        r#"
        GRANT USAGE ON FOREIGN SERVER "one_ID" TO "other_ID";
        GRANT USAGE ON FOREIGN DATA WRAPPER "fdw_ID" TO "other_ID";
        "#,
    )
    .await;
    let (desired, config) = f.policy("roles: [{name: other_ID}]");
    let found = f.inspect(&config).await;
    assert!(diff(&found.graph, &desired).is_empty());
    let reported: BTreeSet<_> = found
        .diagnostics
        .unmanaged_foreign_grants
        .iter()
        .map(|grant| grant.object_type)
        .collect();
    assert_eq!(
        reported,
        BTreeSet::from([ObjectType::ForeignServer, ObjectType::ForeignDataWrapper])
    );
    f.cleanup().await;
}

/// Exported or revoked by name, `*` would reach every object in the schema.
#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn an_object_named_like_a_wildcard_is_refused() {
    let mut f = Fixture::new().await;
    // `inspect_all` reads the whole database, so this object needs its own.
    f.run(r#"CREATE DATABASE "star_ID""#).await;
    let options = f.pool.connect_options().as_ref().clone();
    let options = options.database(&f.name("star_ID"));
    let main = std::mem::replace(&mut f.pool, PgPool::connect_with(options).await.unwrap());
    f.run(
        r#"
        CREATE SCHEMA "app_ID";
        CREATE FOREIGN DATA WRAPPER "fdw_ID";
        CREATE SERVER "one_ID" FOREIGN DATA WRAPPER "fdw_ID";
        CREATE TABLE "app_ID".secret (id int);
        "#,
    )
    .await;
    let all = InspectAllConfig {
        exclude_system_roles: true,
    };
    let (_, config) = f.policy(
        r#"
roles: [{name: reader_ID}]
schemas: [{name: app_ID}]
grants:
  - {role: reader_ID, privileges: [USAGE], object: {type: foreign_server, name: one_ID}}
  - {role: reader_ID, privileges: [SELECT], object: {type: foreign_table, schema: app_ID, name: "*"}}
"#,
    );
    for (create, grant, drop) in [
        (
            r#"CREATE TABLE "app_ID"."*" (id int)"#,
            r#"GRANT SELECT ON "app_ID"."*" TO "reader_ID""#,
            r#"DROP TABLE "app_ID"."*""#,
        ),
        (
            r#"CREATE FOREIGN TABLE "app_ID"."*" (id int) SERVER "one_ID""#,
            r#"GRANT SELECT ON "app_ID"."*" TO "reader_ID""#,
            r#"DROP FOREIGN TABLE "app_ID"."*""#,
        ),
        (
            r#"CREATE SERVER "*" FOREIGN DATA WRAPPER "fdw_ID""#,
            r#"GRANT USAGE ON FOREIGN SERVER "*" TO "reader_ID""#,
            r#"DROP SERVER "*""#,
        ),
    ] {
        f.run(create).await;
        // Nobody holds anything on it, so there is nothing to export.
        inspect_all(&f.pool, &all).await.unwrap();
        f.run(grant).await;
        for error in [
            inspect_all(&f.pool, &all).await.err(),
            inspect_with_diagnostics(&f.pool, &config).await.err(),
        ] {
            assert!(
                matches!(error, Some(InspectError::ObjectNamedWildcard { .. })),
                "{create}: {error:?}"
            );
        }
        f.run(drop).await;
    }

    let star = std::mem::replace(&mut f.pool, main);
    star.close().await;
    f.run(r#"DROP DATABASE "star_ID""#).await;
    f.cleanup().await;
}

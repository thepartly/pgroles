//! Rules resolve against the catalog before anything is planned.
//!
//! Requires DATABASE_URL; run with `cargo test -- --include-ignored`.

use std::collections::BTreeMap;

use pgroles_core::manifest::{ObjectType, expand_manifest, parse_manifest};
use pgroles_inspect::{
    InspectConfig, InspectError, RawInspection, UnresolvedTargetReason, inspect_with_diagnostics,
};
use sqlx::{Executor, PgPool};

struct Fixture {
    pool: PgPool,
    schema: String,
}

impl Fixture {
    async fn new(name: &str) -> Self {
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let pool = PgPool::connect(&url).await.unwrap();
        let schema = format!("target_{name}_{}", std::process::id());
        let fixture = Self { pool, schema };
        let s = &fixture.schema;
        fixture
            .run(&format!(
                r#"
                DROP SCHEMA IF EXISTS {s} CASCADE;
                CREATE SCHEMA {s};
                CREATE TABLE {s}.orders (id int);
                CREATE TABLE {s}."Mixed Case" (id int);
                CREATE TABLE {s}.parted (id int) PARTITION BY RANGE (id);
                CREATE INDEX orders_idx ON {s}.orders (id);
                CREATE VIEW {s}.orders_v AS SELECT * FROM {s}.orders;
                CREATE MATERIALIZED VIEW {s}.orders_mv AS SELECT * FROM {s}.orders;
                CREATE SEQUENCE {s}.order_seq;
                CREATE TYPE {s}.addr AS (street text);
                CREATE TYPE {s}.status AS ENUM ('open');
                CREATE DOMAIN {s}.code AS text;
                CREATE FOREIGN DATA WRAPPER {s}_fdw;
                CREATE SERVER {s}_server FOREIGN DATA WRAPPER {s}_fdw;
                CREATE FOREIGN TABLE {s}.remote (id int) SERVER {s}_server;
                "#
            ))
            .await;
        fixture
    }

    async fn run(&self, sql: &str) {
        self.pool
            .execute(sqlx::AssertSqlSafe(sql.to_string()))
            .await
            .unwrap();
    }

    async fn drop(self) {
        let s = &self.schema;
        self.run(&format!(
            "DROP SCHEMA {s} CASCADE; DROP FOREIGN DATA WRAPPER {s}_fdw CASCADE"
        ))
        .await;
    }

    fn config(&self, body: &str) -> InspectConfig {
        let yaml =
            format!("roles: [{{ name: target_reader }}]\n{body}").replace("$S", &self.schema);
        let manifest = parse_manifest(&yaml).unwrap();
        InspectConfig::from_expanded(&expand_manifest(&manifest).unwrap(), false)
    }

    /// The unresolved targets, by description with the schema name removed.
    async fn unresolved(&self, body: &str) -> BTreeMap<String, UnresolvedTargetReason> {
        match inspect_with_diagnostics(&self.pool, &self.config(body)).await {
            Ok(_) => BTreeMap::new(),
            Err(InspectError::UnresolvedTargets(targets)) => targets
                .into_iter()
                .map(|target| (target.target.replace(&self.schema, "S"), target.reason))
                .collect(),
            Err(other) => panic!("unexpected inspection error: {other}"),
        }
    }
}

fn grant(object_type: &str, name: &str, extra: &str) -> String {
    let privilege = match object_type {
        "sequence" | "type" => "USAGE",
        _ => "SELECT",
    };
    format!(
        "  - {{ role: target_reader, privileges: [{privilege}], \
         object: {{ type: {object_type}, schema: $S, name: \"{name}\" }}{extra} }}\n"
    )
}

fn grants(rules: &[(&str, &str)]) -> String {
    let mut body = "grants:\n".to_string();
    for (object_type, name) in rules {
        body.push_str(&grant(object_type, name, ""));
    }
    body
}

#[tokio::test]
#[ignore]
async fn correctly_declared_kinds_resolve() {
    let fixture = Fixture::new("ok").await;
    let unresolved = fixture
        .unresolved(&grants(&[
            ("table", "orders"),
            ("table", "Mixed Case"),
            ("table", "parted"),
            ("view", "orders_v"),
            ("materialized_view", "orders_mv"),
            ("sequence", "order_seq"),
            ("type", "addr"),
            ("type", "status"),
            ("type", "code"),
            ("foreign_table", "remote"),
            // A table's row type carries `USAGE` too, and `generate` exports it.
            ("type", "orders"),
            ("type", "orders_v"),
        ]))
        .await;
    fixture.drop().await;
    assert_eq!(unresolved, BTreeMap::new());
}

#[tokio::test]
#[ignore]
async fn every_wrong_kind_is_reported_with_the_kind_to_declare() {
    let fixture = Fixture::new("kind").await;
    let cases = [
        ("table", "orders_v", Some(ObjectType::View)),
        ("table", "orders_mv", Some(ObjectType::MaterializedView)),
        ("table", "order_seq", Some(ObjectType::Sequence)),
        ("table", "addr", Some(ObjectType::Type)),
        ("table", "status", Some(ObjectType::Type)),
        ("table", "remote", Some(ObjectType::ForeignTable)),
        ("foreign_table", "orders", Some(ObjectType::Table)),
        ("table", "orders_idx", None),
        ("view", "orders", Some(ObjectType::Table)),
        ("sequence", "orders", Some(ObjectType::Table)),
        ("type", "order_seq", Some(ObjectType::Sequence)),
    ];
    let rules: Vec<(&str, &str)> = cases.iter().map(|(kind, name, _)| (*kind, *name)).collect();
    let unresolved = fixture.unresolved(&grants(&rules)).await;
    let absent = fixture
        .unresolved(&format!(
            "grants:\n{}",
            grant("table", "orders_v", ", ensure: absent")
        ))
        .await;
    fixture.drop().await;

    assert_eq!(unresolved.len(), cases.len(), "{unresolved:?}");
    for (kind, name, expected) in cases {
        let reason = &unresolved[&format!("{kind} \"S\".\"{name}\"")];
        assert!(
            matches!(reason, UnresolvedTargetReason::WrongKind { declare, .. } if *declare == expected),
            "{kind} {name}: {reason:?}"
        );
    }
    assert_eq!(absent.len(), 1, "a wrong kind fails whatever `ensure` says");
}

#[tokio::test]
#[ignore]
async fn missing_targets_are_reported_together_and_satisfy_absence() {
    let fixture = Fixture::new("missing").await;
    let kinds = ["table", "view", "materialized_view", "sequence", "type"];
    let present = fixture
        .unresolved(&grants(&kinds.map(|kind| (kind, "nowhere"))))
        .await;
    let mut absent = "grants:\n".to_string();
    for kind in kinds {
        absent.push_str(&grant(kind, "nowhere", ", ensure: absent"));
    }
    let absent = fixture.unresolved(&absent).await;
    fixture.drop().await;

    assert_eq!(present.len(), kinds.len(), "{present:?}");
    assert!(
        present
            .values()
            .all(|reason| *reason == UnresolvedTargetReason::ObjectMissing)
    );
    assert_eq!(absent, BTreeMap::new());
}

#[tokio::test]
#[ignore]
async fn a_missing_schema_fails_every_rule_in_it_unless_this_policy_creates_it() {
    let fixture = Fixture::new("schema").await;
    let rules = r#"
grants:
  - { role: target_reader, privileges: [USAGE], object: { type: schema, name: $S_later } }
  - { role: target_reader, privileges: [SELECT], object: { type: table, schema: $S_later, name: "*" } }
  - { role: target_reader, privileges: [SELECT], object: { type: table, schema: $S_later, name: orders } }
default_privileges:
  - owner: target_reader
    schema: $S_later
    grant: [{ role: target_reader, privileges: [SELECT], on_type: table }]
"#;
    let missing = fixture.unresolved(rules).await;
    let declared = fixture
        .unresolved(&format!(
            "schemas: [{{ name: $S_later, profiles: [] }}]\n{rules}"
        ))
        .await;
    let absent = fixture
        .unresolved(
            "grants:\n  - { role: target_reader, privileges: [USAGE], \
             object: { type: schema, name: $S_later }, ensure: absent }\n",
        )
        .await;
    fixture.drop().await;

    assert_eq!(missing.len(), 4, "{missing:?}");
    assert!(
        missing
            .values()
            .all(|reason| matches!(reason, UnresolvedTargetReason::SchemaMissing { .. }))
    );
    assert_eq!(
        declared.into_values().collect::<Vec<_>>(),
        vec![UnresolvedTargetReason::ObjectMissing],
        "pgroles creates a declared schema but never the table inside it"
    );
    assert_eq!(absent, BTreeMap::new());
}

#[tokio::test]
#[ignore]
async fn a_shared_snapshot_judges_each_policy_by_its_own_targets() {
    let fixture = Fixture::new("shared").await;
    let good = fixture.config(&grants(&[("table", "orders")]));
    let bad = fixture.config(&grants(&[("table", "orders_v")]));
    let snapshot = RawInspection::read(&fixture.pool, &InspectConfig::union_of([&good, &bad]))
        .await
        .unwrap();
    let good_result = snapshot.derive(&fixture.pool, &good).await;
    let bad_result = snapshot.derive(&fixture.pool, &bad).await;

    let narrow = RawInspection::read(&fixture.pool, &good).await.unwrap();
    let uncovered = narrow.derive(&fixture.pool, &bad).await;
    let membership_only = narrow
        .derive(&fixture.pool, &bad.clone().for_memberships())
        .await;
    fixture.drop().await;

    assert!(good_result.is_ok());
    assert!(matches!(
        bad_result,
        Err(InspectError::UnresolvedTargets(_))
    ));
    assert!(matches!(uncovered, Err(InspectError::ScopeNotCovered(_))));
    assert!(
        membership_only.is_ok(),
        "revoking temporary access must not depend on unrelated objects"
    );
}

#[tokio::test]
#[ignore]
async fn a_granted_type_with_a_leading_underscore_is_seen() {
    let fixture = Fixture::new("underscore").await;
    let role = format!("{}_role", fixture.schema);
    let s = &fixture.schema;
    fixture
        .run(&format!(
            "CREATE TYPE {s}._hidden AS ENUM ('a'); CREATE ROLE {role};
             REVOKE USAGE ON TYPE {s}._hidden FROM PUBLIC;
             GRANT USAGE ON TYPE {s}._hidden TO {role};"
        ))
        .await;
    let yaml = format!(
        "roles: [{{name: {role}}}]
grants: [{{role: {role}, privileges: [USAGE], object: {{type: type, schema: {s}, name: _hidden}}}}]"
    );
    let expanded = expand_manifest(&parse_manifest(&yaml).unwrap()).unwrap();
    let result = inspect_with_diagnostics(
        &fixture.pool,
        &InspectConfig::from_expanded(&expanded, false),
    )
    .await;
    fixture
        .run(&format!("DROP OWNED BY {role}; DROP ROLE {role}"))
        .await;
    fixture.drop().await;

    let grants = result.unwrap().graph.grants;
    assert_eq!(grants.len(), 1, "an unseen grant is planned on every run");
}

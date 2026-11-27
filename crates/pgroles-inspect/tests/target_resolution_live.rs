//! Grant targets and rule schemas resolve against the catalog before
//! planning: a missing target or schema, or an object declared as the wrong
//! kind, fails inspection with every unresolved rule listed.

use pgroles_core::diff::diff;
use pgroles_core::manifest::{expand_manifest, parse_manifest};
use pgroles_core::model::RoleGraph;
use pgroles_core::sql::render_statements;
use pgroles_core::targets::{CatalogKind, TargetRef, Unresolved, UnresolvedTarget};
use pgroles_inspect::{InspectConfig, InspectError, RawInspection, inspect};
use serde_json::{Value, json};
use sqlx::{Executor, PgPool};

struct Fixture {
    pool: PgPool,
    schema: String,
    role: String,
    /// Names of extra schemas a test creates, dropped on cleanup.
    extra_schemas: Vec<String>,
}

impl Fixture {
    async fn new() -> Self {
        let pool = PgPool::connect(&std::env::var("DATABASE_URL").unwrap())
            .await
            .unwrap();
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let suffix = format!(
            "{}_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let schema = format!("targets_{suffix}");
        let role = format!("targets_role_{suffix}");
        pool.execute(
            format!(
                r#"
            CREATE SCHEMA "{schema}";
            CREATE ROLE "{role}";
            CREATE TABLE "{schema}".orders (id int);
            CREATE INDEX orders_idx ON "{schema}".orders (id);
            CREATE TABLE "{schema}".events (id int) PARTITION BY RANGE (id);
            CREATE VIEW "{schema}".orders_v AS SELECT id FROM "{schema}".orders;
            CREATE MATERIALIZED VIEW "{schema}".orders_mv AS SELECT id FROM "{schema}".orders;
            CREATE SEQUENCE "{schema}".order_seq;
            CREATE TYPE "{schema}".addr AS (street text);
            CREATE TYPE "{schema}".status AS ENUM ('open');
            CREATE TABLE "{schema}"."Mixed" (id int);
            CREATE FOREIGN DATA WRAPPER "{schema}_fdw";
            CREATE SERVER "{schema}_srv" FOREIGN DATA WRAPPER "{schema}_fdw";
            CREATE FOREIGN TABLE "{schema}".remote (id int) SERVER "{schema}_srv";
        "#
            )
            .as_str(),
        )
        .await
        .unwrap();
        Self {
            pool,
            schema,
            role,
            extra_schemas: Vec::new(),
        }
    }

    fn grant(&self, object_type: &str, name: &str) -> Value {
        json!({
            "role": self.role, "privileges": [privilege(object_type)],
            "object": {"type": object_type, "schema": self.schema, "name": name}
        })
    }

    fn table(&self, name: &str) -> TargetRef {
        TargetRef::Grant {
            object_type: pgroles_core::manifest::ObjectType::Table,
            schema: Some(self.schema.clone()),
            name: Some(name.to_string()),
        }
    }

    fn policy(&self, grants: Vec<Value>) -> (RoleGraph, InspectConfig) {
        self.policy_with(json!({"roles": [{"name": self.role}], "grants": grants}))
    }

    fn policy_with(&self, manifest: Value) -> (RoleGraph, InspectConfig) {
        let parsed = parse_manifest(&manifest.to_string()).unwrap();
        let expanded = expand_manifest(&parsed).unwrap();
        (
            RoleGraph::from_expanded(&expanded, None).unwrap(),
            InspectConfig::from_expanded(&expanded, false),
        )
    }

    async fn unresolved(&self, config: &InspectConfig) -> Vec<UnresolvedTarget> {
        match inspect(&self.pool, config).await {
            Err(InspectError::UnresolvedTargets(targets)) => targets,
            other => panic!("expected unresolved targets, got {other:?}"),
        }
    }

    async fn cleanup(self) {
        let mut sql = format!(
            r#"DROP SCHEMA "{schema}" CASCADE;
               DROP SERVER "{schema}_srv" CASCADE;
               DROP FOREIGN DATA WRAPPER "{schema}_fdw" CASCADE;
               DROP ROLE "{role}";"#,
            schema = self.schema,
            role = self.role
        );
        for extra in &self.extra_schemas {
            sql.push_str(&format!(r#"DROP SCHEMA IF EXISTS "{extra}" CASCADE;"#));
        }
        self.pool.execute(sql.as_str()).await.unwrap();
        self.pool.close().await;
    }
}

fn privilege(object_type: &str) -> &'static str {
    match object_type {
        "type" | "schema" => "USAGE",
        "function" => "EXECUTE",
        _ => "SELECT",
    }
}

/// Apply the plan twice and require an empty diff afterwards.
async fn converge(pool: &PgPool, desired: &RoleGraph, config: &InspectConfig) {
    for _ in 0..2 {
        let current = inspect(pool, config).await.unwrap();
        let mut transaction = pool.begin().await.unwrap();
        for change in diff(&current, desired) {
            for statement in render_statements(&change).unwrap() {
                transaction.execute(statement.as_str()).await.unwrap();
            }
        }
        transaction.commit().await.unwrap();
    }
    let current = inspect(pool, config).await.unwrap();
    assert!(diff(&current, desired).is_empty());
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn correctly_declared_kinds_resolve_and_converge() {
    let fixture = Fixture::new().await;
    let (desired, config) = fixture.policy(vec![
        fixture.grant("table", "orders"),
        fixture.grant("table", "events"),
        fixture.grant("table", "Mixed"),
        fixture.grant("view", "orders_v"),
        fixture.grant("materialized_view", "orders_mv"),
        fixture.grant("sequence", "order_seq"),
        fixture.grant("type", "addr"),
        fixture.grant("type", "status"),
    ]);
    converge(&fixture.pool, &desired, &config).await;
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn every_missing_target_is_reported_together() {
    let fixture = Fixture::new().await;
    let (_, config) = fixture.policy(vec![
        fixture.grant("table", "gone_one"),
        fixture.grant("view", "gone_two"),
        fixture.grant("materialized_view", "gone_three"),
        fixture.grant("sequence", "gone_four"),
        fixture.grant("type", "gone_five"),
    ]);
    let unresolved = fixture.unresolved(&config).await;
    assert_eq!(unresolved.len(), 5, "{unresolved:?}");
    assert!(
        unresolved
            .iter()
            .all(|target| target.reason == Unresolved::ObjectMissing
                && target.grantees.contains(&fixture.role))
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn objects_declared_as_a_table_report_their_real_kind() {
    let fixture = Fixture::new().await;
    let (_, config) = fixture.policy(vec![
        fixture.grant("table", "orders_v"),
        fixture.grant("table", "orders_mv"),
        fixture.grant("table", "order_seq"),
        fixture.grant("table", "remote"),
        fixture.grant("table", "orders_idx"),
        fixture.grant("table", "addr"),
        fixture.grant("table", "status"),
    ]);
    let reasons: Vec<(TargetRef, Unresolved)> = fixture
        .unresolved(&config)
        .await
        .into_iter()
        .map(|target| (target.target, target.reason))
        .collect();
    let expected = [
        ("orders_v", CatalogKind::View),
        ("orders_mv", CatalogKind::MaterializedView),
        ("order_seq", CatalogKind::Sequence),
        ("remote", CatalogKind::ForeignTable),
        ("orders_idx", CatalogKind::Index),
        ("addr", CatalogKind::Type),
        ("status", CatalogKind::Type),
    ];
    assert_eq!(reasons.len(), expected.len(), "{reasons:?}");
    for (name, kind) in expected {
        assert!(
            reasons.contains(&(fixture.table(name), Unresolved::WrongKind(kind))),
            "{name}: {reasons:?}"
        );
    }
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn a_table_declared_as_another_kind_is_the_wrong_kind() {
    let fixture = Fixture::new().await;
    let (_, config) = fixture.policy(vec![
        fixture.grant("view", "orders"),
        fixture.grant("sequence", "orders"),
        // The table's row type is in pg_type, but it is not a type target.
        fixture.grant("type", "orders"),
    ]);
    let unresolved = fixture.unresolved(&config).await;
    assert_eq!(unresolved.len(), 3, "{unresolved:?}");
    assert!(
        unresolved
            .iter()
            .all(|target| target.reason == Unresolved::WrongKind(CatalogKind::Table))
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn the_wrong_kind_no_longer_flaps_between_grant_and_revoke() {
    let fixture = Fixture::new().await;
    let (_, config) = fixture.policy(vec![fixture.grant("table", "orders_v")]);
    // Before resolution, the first apply granted and the next revoked. Now
    // planning refuses the rule on every run instead.
    for _ in 0..2 {
        let unresolved = fixture.unresolved(&config).await;
        assert_eq!(
            unresolved[0].reason,
            Unresolved::WrongKind(CatalogKind::View)
        );
    }
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn quoted_identifiers_resolve_exactly_and_hint_on_case() {
    let fixture = Fixture::new().await;
    let (_, config) = fixture.policy(vec![fixture.grant("table", "mixed")]);
    let unresolved = fixture.unresolved(&config).await;
    assert_eq!(unresolved[0].reason, Unresolved::ObjectMissing);
    assert_eq!(
        unresolved[0].hints,
        vec![format!("\"{}\".\"Mixed\"", fixture.schema)]
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn absence_assertions_on_missing_targets_and_schemas_are_satisfied() {
    let fixture = Fixture::new().await;
    let missing_schema = format!("{}_absent", fixture.schema);
    let (desired, config) = fixture.policy(vec![
        json!({"role": fixture.role, "privileges": ["SELECT"], "ensure": "absent",
               "object": {"type": "table", "schema": fixture.schema, "name": "gone"}}),
        json!({"role": fixture.role, "privileges": ["SELECT"], "ensure": "absent",
               "object": {"type": "table", "schema": missing_schema, "name": "*"}}),
        json!({"role": fixture.role, "privileges": ["USAGE"], "ensure": "absent",
               "object": {"type": "schema", "name": missing_schema}}),
    ]);
    converge(&fixture.pool, &desired, &config).await;

    // A wrong kind fails an absence assertion too.
    let (_, wrong) = fixture.policy(vec![
        json!({"role": fixture.role, "privileges": ["SELECT"], "ensure": "absent",
               "object": {"type": "table", "schema": fixture.schema, "name": "orders_v"}}),
    ]);
    let unresolved = fixture.unresolved(&wrong).await;
    assert_eq!(
        unresolved[0].reason,
        Unresolved::WrongKind(CatalogKind::View)
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn every_rule_in_a_missing_schema_fails_for_its_schema() {
    let fixture = Fixture::new().await;
    let missing = format!("{}_missing", fixture.schema);
    let (_, config) = fixture.policy_with(json!({
        "roles": [{"name": fixture.role}],
        "grants": [
            {"role": fixture.role, "privileges": ["SELECT"],
             "object": {"type": "table", "schema": missing, "name": "orders"}},
            {"role": fixture.role, "privileges": ["SELECT"],
             "object": {"type": "table", "schema": missing, "name": "*"}},
            {"role": fixture.role, "privileges": ["USAGE"],
             "object": {"type": "schema", "name": missing}},
            {"role": fixture.role, "privileges": ["EXECUTE"],
             "object": {"type": "function", "schema": missing, "name": "f()"}},
        ],
        "default_privileges": [{
            "owner": "postgres", "schema": missing,
            "grant": [{"role": fixture.role, "privileges": ["SELECT"], "on_type": "table"}]
        }]
    }));
    let unresolved = fixture.unresolved(&config).await;
    assert_eq!(unresolved.len(), 5, "{unresolved:?}");
    assert!(
        unresolved
            .iter()
            .all(|target| target.reason == Unresolved::SchemaMissing)
    );
    assert!(unresolved.iter().any(|target| matches!(
        &target.target,
        TargetRef::DefaultPrivileges { schema, .. } if schema == &missing
    )));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn a_declared_schema_is_created_but_its_named_objects_are_missing() {
    let mut fixture = Fixture::new().await;
    let declared = format!("{}_declared", fixture.schema);
    fixture.extra_schemas.push(declared.clone());
    let manifest = |grants: Value| {
        json!({
            "roles": [{"name": fixture.role}],
            "schemas": [{"name": declared, "profiles": []}],
            "grants": grants,
        })
    };
    let (desired, config) = fixture.policy_with(manifest(json!([
        {"role": fixture.role, "privileges": ["USAGE"],
         "object": {"type": "schema", "name": declared}},
        {"role": fixture.role, "privileges": ["SELECT"],
         "object": {"type": "table", "schema": declared, "name": "*"}},
    ])));
    converge(&fixture.pool, &desired, &config).await;

    let (_, named) = fixture.policy_with(manifest(json!([
        {"role": fixture.role, "privileges": ["SELECT"],
         "object": {"type": "table", "schema": declared, "name": "later"}},
    ])));
    fixture
        .pool
        .execute(format!(r#"DROP SCHEMA "{declared}""#).as_str())
        .await
        .unwrap();
    let unresolved = fixture.unresolved(&named).await;
    assert_eq!(unresolved[0].reason, Unresolved::ObjectMissing);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL"]
async fn a_shared_snapshot_resolves_each_policys_targets() {
    let fixture = Fixture::new().await;
    let (_, valid) = fixture.policy(vec![fixture.grant("view", "orders_v")]);
    let (_, broken) = fixture.policy(vec![fixture.grant("table", "orders_v")]);
    let (_, unread) = fixture.policy(vec![fixture.grant("view", "never_read")]);

    let snapshot = RawInspection::read(&fixture.pool, &InspectConfig::union_of([&valid, &broken]))
        .await
        .unwrap();
    snapshot.derive(&fixture.pool, &valid).await.unwrap();
    assert!(matches!(
        snapshot.derive(&fixture.pool, &broken).await,
        Err(InspectError::UnresolvedTargets(_))
    ));
    assert!(matches!(
        snapshot.derive(&fixture.pool, &unread).await,
        Err(InspectError::ScopeNotCovered(_))
    ));
    fixture.cleanup().await;
}

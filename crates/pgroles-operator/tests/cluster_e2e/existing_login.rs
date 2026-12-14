//! A provider owns the login. The operator owns only the temporary membership.

use kube::Api;
use pgroles_operator::crd::{
    EphemeralAccessPolicy, EphemeralAccessRequest, EphemeralAccessRequestPhase as Phase,
    EphemeralSubjectMode,
};
use serde_json::json;

use crate::harness::{Scenario, delete_and_wait, scenario};

const TARGET: &str = "existing-login-target";
const ACCESS: &str = "existing-login-access";
const LOGIN: &str = "cel_login";
const EDITOR: &str = "cel_editor";

async fn setup(s: &Scenario) {
    s.owns_roles(&[LOGIN, EDITOR]);
    s.sql("CREATE ROLE cel_login LOGIN").await;
    s.create_policy(
        TARGET,
        json!({
            "connection": {"secretRef": {"name":"postgres-credentials"}},
            "interval":"1h", "mode":"apply", "approval":"auto",
            "reconciliation_mode":"authoritative",
            "roles":[{"name":EDITOR,"login":false}]
        }),
    )
    .await;
    s.wait_policy_ready(TARGET, "True", "Reconciled").await;
}

async fn entitlement(s: &Scenario, name: &str, existing: bool) {
    let mut spec = json!({
        "postgresPolicyRef":{"name":TARGET},
        "memberships":[{"role":EDITOR,"inherit":false}],
        "maximumDuration":"30m",
        "justification":{"required":true},
        "approval":{"mode":"Automatic"}
    });
    if existing {
        spec["subjectMode"] = json!("ExistingLogin");
    }
    let policy = EphemeralAccessPolicy::new(name, serde_json::from_value(spec).unwrap());
    let api = s.create_access_policy(policy).await;
    s.wait_for(&api, name, "Accepted", |p| {
        p.status.as_ref().is_some_and(|status| {
            status
                .conditions
                .iter()
                .any(|c| c.condition_type == "Accepted" && c.status == "True")
        })
    })
    .await;
}

async fn request(
    s: &Scenario,
    name: &str,
    policy: &str,
    subject: &str,
    duration: &str,
) -> Api<EphemeralAccessRequest> {
    let request = EphemeralAccessRequest::new(
        name,
        serde_json::from_value(json!({
            "accessPolicyRef":{"name":policy}, "subject":{"role":subject},
            "requestedBy":{"username":"e2e-client"}, "requestedDuration":duration,
            "justification":"Verify provider-managed login access"
        }))
        .unwrap(),
    );
    s.create_request(request).await
}

#[tokio::test]
async fn undeclared_subject_requires_opt_in_and_a_live_login() {
    scenario(|s| async move {
        setup(&s).await;
        s.owns_roles(&["cel_group"]);
        s.sql("CREATE ROLE cel_group NOLOGIN").await;
        entitlement(&s, "existing-login-default", false).await;
        entitlement(&s, ACCESS, true).await;
        for (name, policy, subject, error) in [
            (
                "cel-default",
                "existing-login-default",
                LOGIN,
                "not in the expanded target policy",
            ),
            (
                "cel-missing",
                ACCESS,
                "cel_missing",
                "must already exist in PostgreSQL",
            ),
            (
                "cel-nologin",
                ACCESS,
                "cel_group",
                "must be an existing PostgreSQL login",
            ),
        ] {
            let api = request(&s, name, policy, subject, "30m").await;
            s.wait_for(&api, name, error, move |r| {
                r.status
                    .as_ref()
                    .and_then(|status| status.last_error.as_deref())
                    .is_some_and(|e| e.contains(error))
            })
            .await;
            assert!(!s.is_member(LOGIN, EDITOR).await);
            assert!(!s.is_member("cel_group", EDITOR).await);
            assert!(
                s.query_bool("SELECT to_regrole('cel_missing') IS NULL")
                    .await
            );
            delete_and_wait(&api, name).await;
        }
    })
    .await;
}

async fn activate(
    s: &Scenario,
    name: &str,
    duration: &str,
    expected: &str,
) -> Api<EphemeralAccessRequest> {
    assert!(!s.is_member(LOGIN, EDITOR).await);
    let api = request(s, name, ACCESS, LOGIN, duration).await;
    let active = s
        .wait_for(&api, name, "Active", |r| {
            r.status
                .as_ref()
                .is_some_and(|status| status.phase == Phase::Active)
        })
        .await;
    let resolved = active.status.unwrap().resolved_access.unwrap();
    assert_eq!(resolved.subject_mode, EphemeralSubjectMode::ExistingLogin);
    assert_eq!(resolved.granted_duration, expected);
    assert!(
        s.query_bool(
            "SELECT pg_has_role('cel_login','cel_editor','SET')
         AND NOT pg_has_role('cel_login','cel_editor','USAGE')"
        )
        .await
    );
    api
}

#[tokio::test]
async fn existing_login_membership_ends_on_deletion_or_expiry() {
    scenario(|s| async move {
        setup(&s).await;
        entitlement(&s, ACCESS, true).await;
        let api = activate(&s, "cel-revoke", "30m", "1800s").await;
        s.reconcile(TARGET).await;
        s.wait_policy_ready(TARGET, "True", "Reconciled").await;
        assert!(s.is_member(LOGIN, EDITOR).await);
        delete_and_wait(&api, "cel-revoke").await;
        assert!(api.get_opt("cel-revoke").await.unwrap().is_none());
        assert!(!s.is_member(LOGIN, EDITOR).await);

        let api = activate(&s, "cel-expire", "15s", "15s").await;
        s.wait_for(&api, "cel-expire", "Ended", |r| {
            r.status
                .as_ref()
                .is_some_and(|status| status.phase == Phase::Ended)
        })
        .await;
        assert!(!s.is_member(LOGIN, EDITOR).await);
        assert!(
            s.query_bool("SELECT rolcanlogin FROM pg_roles WHERE rolname='cel_login'")
                .await
        );
    })
    .await;
}

#[tokio::test]
async fn ordinary_reconcile_does_not_grant_to_a_replacement_login() {
    scenario(|s| async move {
        setup(&s).await;
        entitlement(&s, ACCESS, true).await;
        activate(&s, "cel-replace", "30m", "1800s").await;
        s.sql("DROP ROLE cel_login; CREATE ROLE cel_login LOGIN")
            .await;
        s.reconcile(TARGET).await;
        s.wait_policy_ready(TARGET, "True", "Reconciled").await;
        assert!(!s.is_member(LOGIN, EDITOR).await);
    })
    .await;
}

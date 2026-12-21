//! A provider owns the login. The operator owns only the temporary membership.

use kube::Api;
use kube::api::{Patch, PatchParams};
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

async fn entitlement(s: &Scenario, name: &str, existing: bool, approval: &str) {
    let mut spec = json!({
        "postgresPolicyRef":{"name":TARGET},
        "memberships":[{"role":EDITOR,"inherit":false}],
        "maximumDuration":"30m",
        "justification":{"required":true},
        "approval":{"mode":approval}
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
        entitlement(&s, "existing-login-default", false, "Automatic").await;
        entitlement(&s, ACCESS, true, "Automatic").await;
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
    assert_eq!(
        resolved.subject_oid.unwrap().to_string(),
        s.query_text("SELECT oid::text FROM pg_roles WHERE rolname='cel_login'")
            .await
    );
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
        entitlement(&s, ACCESS, true, "Automatic").await;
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
        entitlement(&s, ACCESS, true, "Automatic").await;
        activate(&s, "cel-replace", "30m", "1800s").await;
        s.sql("DROP ROLE cel_login; CREATE ROLE cel_login LOGIN")
            .await;
        s.reconcile(TARGET).await;
        s.wait_policy_ready(TARGET, "True", "Reconciled").await;
        assert!(!s.is_member(LOGIN, EDITOR).await);
    })
    .await;
}

#[tokio::test]
async fn declaring_the_login_does_not_convert_a_lease_into_a_desired_grant() {
    scenario(|s| async move {
        setup(&s).await;
        entitlement(&s, ACCESS, true, "Automatic").await;
        let api = activate(&s, "cel-declare", "30m", "1800s").await;
        s.patch_policy_spec(
            TARGET,
            json!({
                "roles":[{"name":EDITOR,"login":false},{"name":LOGIN,"external":true}]
            }),
        )
        .await;
        s.reconcile(TARGET).await;
        s.wait_policy_ready(TARGET, "True", "Reconciled").await;
        assert!(s.is_member(LOGIN, EDITOR).await);
        s.sql("DROP ROLE cel_login; CREATE ROLE cel_login LOGIN")
            .await;
        s.reconcile(TARGET).await;
        s.wait_policy_ready(TARGET, "True", "Reconciled").await;
        assert!(!s.is_member(LOGIN, EDITOR).await);

        // A grant to the replacement belongs to someone else.
        s.sql("GRANT cel_editor TO cel_login WITH INHERIT FALSE")
            .await;
        delete_and_wait(&api, "cel-declare").await;
        assert!(api.get_opt("cel-declare").await.unwrap().is_none());
        assert!(s.is_member(LOGIN, EDITOR).await);
    })
    .await;
}

#[tokio::test]
async fn retirement_allows_other_expiries_and_early_revocation() {
    scenario(|s| async move {
        setup(&s).await;
        s.owns_roles(&["cel_peer"]);
        s.sql("CREATE ROLE cel_peer LOGIN").await;
        entitlement(&s, ACCESS, true, "Automatic").await;
        let api = activate(&s, "cel-retire", "30m", "1800s").await;
        request(&s, "cel-peer", ACCESS, "cel_peer", "20s").await;
        s.wait_for(&api, "cel-peer", "Active", |r| {
            r.status
                .as_ref()
                .is_some_and(|status| status.phase == Phase::Active)
        })
        .await;
        assert!(s.is_member("cel_peer", EDITOR).await);
        s.patch_policy_spec(TARGET, json!({"retirements":[{"role":LOGIN}]}))
            .await;
        s.wait_policy_ready(TARGET, "False", "InvalidSpec").await;
        assert!(s.is_member(LOGIN, EDITOR).await);
        s.wait_for(&api, "cel-peer", "Ended", |r| {
            r.status
                .as_ref()
                .is_some_and(|status| status.phase == Phase::Ended)
        })
        .await;
        assert!(!s.is_member("cel_peer", EDITOR).await);
        assert!(s.is_member(LOGIN, EDITOR).await);
        delete_and_wait(&api, "cel-retire").await;
        assert!(api.get_opt("cel-retire").await.unwrap().is_none());
        assert!(
            !s.query_bool(
                "SELECT EXISTS (SELECT FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member
             WHERE r.rolname='cel_login' AND m.roleid='cel_editor'::regrole)"
            )
            .await
        );
    })
    .await;
}

#[tokio::test]
async fn approval_binds_the_login_that_was_resolved() {
    scenario(|s| async move {
        setup(&s).await;
        entitlement(&s, ACCESS, true, "Required").await;
        for (name, replace) in [("cel-approve", false), ("cel-stale", true)] {
            let api = request(&s, name, ACCESS, LOGIN, "30m").await;
            let pending = s.wait_for(&api, name, "PendingApproval", |r| {
                r.status.as_ref().is_some_and(|status| status.phase == Phase::PendingApproval)
            }).await;
            assert!(!s.is_member(LOGIN, EDITOR).await);
            let status = pending.status.unwrap();
            let bundle = status.resolved_access.unwrap();
            assert!(bundle.subject_oid.is_some());
            if replace {
                s.sql("DROP ROLE cel_login; CREATE ROLE cel_login LOGIN").await;
            }
            let mut conditions = serde_json::to_value(status.conditions).unwrap();
            conditions.as_array_mut().unwrap().push(json!({
                "type":"Approved", "status":"True", "reason":"E2EApproved",
                "bundleHash":bundle.bundle_hash, "grantedDuration":bundle.granted_duration
            }));
            let approved = api.patch_status(name, &PatchParams::default(), &Patch::Merge(json!({
                "status":{"conditions":conditions,"decidedBy":{"username":"e2e-reviewer","groups":[]}}
            }))).await;
            match approved {
                Ok(_) => {}
                // The controller may notice the replaced login and cancel the
                // request first; the API server then refuses the late decision.
                Err(kube::Error::Api(status))
                    if replace && status.message.contains("a decision is accepted only while") => {}
                Err(error) => panic!("approval of {name} failed: {error}"),
            }
            let expected = if replace { Phase::Cancelled } else { Phase::Active };
            s.wait_for(&api, name, "approval outcome", move |r| {
                r.status.as_ref().is_some_and(|status| status.phase == expected)
            }).await;
            assert_eq!(s.is_member(LOGIN, EDITOR).await, !replace);
            delete_and_wait(&api, name).await;
            assert!(!s.is_member(LOGIN, EDITOR).await);
        }
    }).await;
}

#[tokio::test]
async fn reconciliation_and_revocation_follow_the_original_login_after_a_rename() {
    scenario(|s| async move {
        setup(&s).await;
        s.owns_roles(&["cel_renamed"]);
        entitlement(&s, ACCESS, true, "Automatic").await;
        let api = activate(&s, "cel-rename", "30m", "1800s").await;
        s.sql(
            "ALTER ROLE cel_login RENAME TO cel_renamed;
             CREATE ROLE cel_login LOGIN;
             GRANT cel_editor TO cel_login WITH INHERIT FALSE",
        )
        .await;
        s.reconcile(TARGET).await;
        s.wait_policy_ready(TARGET, "True", "Reconciled").await;
        assert!(s.is_member("cel_renamed", EDITOR).await);
        assert!(!s.is_member(LOGIN, EDITOR).await);

        s.create_candidate(
            "cel-rename-preview",
            TARGET,
            json!({
                "roles":[{"name":EDITOR,"login":false},{"name":"cel_renamed","external":true}],
                "memberships":[{"role":EDITOR,"members":[{"name":"cel_renamed","inherit":true}]}]
            }),
            None,
        )
        .await;
        s.wait_candidate_ready("cel-rename-preview", "False", "OverlayOverlap")
            .await;
        s.delete_candidate("cel-rename-preview").await;

        s.patch_policy_spec(TARGET, json!({"retirements":[{"role":"cel_renamed"}]}))
            .await;
        s.wait_policy_ready(TARGET, "False", "InvalidSpec").await;
        assert!(s.is_member("cel_renamed", EDITOR).await);
        s.patch_policy_spec(TARGET, json!({"retirements":[]})).await;
        s.wait_policy_ready(TARGET, "True", "Reconciled").await;

        // Scoped cleanup has no authority over a new, independent grant.
        s.sql("GRANT cel_editor TO cel_login WITH INHERIT FALSE")
            .await;
        delete_and_wait(&api, "cel-rename").await;
        assert!(api.get_opt("cel-rename").await.unwrap().is_none());
        assert!(!s.is_member("cel_renamed", EDITOR).await);
        assert!(s.is_member(LOGIN, EDITOR).await);
    })
    .await;
}

#[tokio::test]
async fn option_conflict_leaves_the_lease_alone_and_allows_unrelated_changes() {
    scenario(|s| async move {
        setup(&s).await;
        entitlement(&s, ACCESS, true, "Automatic").await;
        let api = activate(&s, "cel-drift", "30m", "1800s").await;
        s.sql("GRANT cel_editor TO cel_login WITH ADMIN TRUE, INHERIT TRUE")
            .await;
        const CONFLICT: &str = "EphemeralMembershipConflict";
        s.owns_roles(&["cel_unrelated"]);
        let roles = json!([{"name":EDITOR,"login":false},{"name":"cel_unrelated","login":false}]);
        s.patch_policy_spec(TARGET, json!({"roles":roles})).await;
        s.reconcile(TARGET).await;
        let policy = s.wait_policy_ready(TARGET, "True", "Reconciled").await;
        assert!(
            policy
                .status
                .unwrap()
                .conditions
                .iter()
                .any(|c| c.condition_type == CONFLICT && c.status == "True")
        );
        s.wait_for(&api, "cel-drift", "options mismatch", |r| {
            r.status.as_ref().is_some_and(|status| {
                status.conditions.iter().any(|c| {
                    c.condition_type == CONFLICT && c.reason.as_deref() == Some("OptionsMismatch")
                })
            })
        })
        .await;
        assert!(
            s.query_bool("SELECT to_regrole('cel_unrelated') IS NOT NULL")
                .await
        );
        assert!(
            s.query_bool(
                "SELECT admin_option AND inherit_option FROM pg_auth_members
            WHERE roleid='cel_editor'::regrole AND member='cel_login'::regrole"
            )
            .await
        );

        let mut proposed = roles;
        proposed
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"cel_proposed","login":false}));
        s.create_candidate("cel-drift-preview", TARGET, json!({"roles":proposed}), None)
            .await;
        let preview = s
            .wait_candidate_ready("cel-drift-preview", "True", "Planned")
            .await;
        let sql = s
            .plan_sql(&crate::harness::candidate_plan(&preview).unwrap())
            .await;
        assert!(sql.contains("cel_proposed"));
        assert!(!sql.contains(LOGIN));
        assert!(
            preview
                .status
                .unwrap()
                .conditions
                .iter()
                .any(|c| c.condition_type == CONFLICT && c.status == "True")
        );

        s.sql(
            "REVOKE ADMIN OPTION FOR cel_editor FROM cel_login;
               GRANT cel_editor TO cel_login WITH INHERIT FALSE",
        )
        .await;
        let repaired = s.reconcile(TARGET).await;
        assert!(
            !repaired
                .status
                .unwrap()
                .conditions
                .iter()
                .any(|c| c.condition_type == CONFLICT)
        );
        s.wait_for(&api, "cel-drift", "request conflict cleared", |r| {
            r.status.as_ref().is_some_and(|status| {
                !status
                    .conditions
                    .iter()
                    .any(|c| c.condition_type == CONFLICT)
            })
        })
        .await;
        s.wait_for(
            &s.candidates(),
            "cel-drift-preview",
            "preview conflict cleared",
            |p| {
                p.status.as_ref().is_some_and(|status| {
                    !status
                        .conditions
                        .iter()
                        .any(|c| c.condition_type == CONFLICT)
                })
            },
        )
        .await;
        assert!(s.is_member(LOGIN, EDITOR).await);
        delete_and_wait(&api, "cel-drift").await;
        assert!(!s.is_member(LOGIN, EDITOR).await);
    })
    .await;
}

#[tokio::test]
async fn switching_to_existing_login_requires_a_fresh_request_after_rejection() {
    scenario(|s| async move {
        setup(&s).await;
        entitlement(&s, ACCESS, false, "Automatic").await;
        let api = request(&s, "cel-before", ACCESS, LOGIN, "30m").await;
        s.wait_for(&api, "cel-before", "undeclared login", |r| {
            r.status
                .as_ref()
                .and_then(|status| status.last_error.as_deref())
                .is_some_and(|e| e.contains("not in the expanded target policy"))
        })
        .await;
        let policies =
            Api::<EphemeralAccessPolicy>::namespaced(s.client.clone(), crate::harness::NAMESPACE);
        policies
            .patch(
                ACCESS,
                &PatchParams::default(),
                &Patch::Merge(json!({
                    "spec":{"subjectMode":"ExistingLogin"}
                })),
            )
            .await
            .unwrap();
        s.wait_for(&policies, ACCESS, "ExistingLogin accepted", |p| {
            p.status.as_ref().is_some_and(|status| {
                status.observed_generation == p.metadata.generation
                    && status
                        .conditions
                        .iter()
                        .any(|c| c.condition_type == "Accepted" && c.status == "True")
            })
        })
        .await;
        s.wait_for(&api, "cel-before", "resubmission required", |r| {
            r.status.as_ref().is_some_and(|status| {
                status.phase == Phase::Cancelled
                    && status.resolved_access.is_none()
                    && status
                        .conditions
                        .iter()
                        .any(|c| c.reason.as_deref() == Some("ResubmissionRequired"))
            })
        })
        .await;
        assert!(!s.is_member(LOGIN, EDITOR).await);
        delete_and_wait(&api, "cel-before").await;
        activate(&s, "cel-after", "30m", "1800s").await;
    })
    .await;
}

#[tokio::test]
async fn provisioning_a_missing_login_allows_the_original_request_to_retry() {
    scenario(|s| async move {
        setup(&s).await;
        entitlement(&s, ACCESS, true, "Automatic").await;
        s.sql("DROP ROLE cel_login").await;
        let api = request(&s, "cel-late", ACCESS, LOGIN, "30m").await;
        s.wait_for(&api, "cel-late", "login missing", |r| {
            r.status
                .as_ref()
                .and_then(|s| s.last_error.as_deref())
                .is_some_and(|e| e.contains("must already exist in PostgreSQL"))
        })
        .await;
        s.sql("CREATE ROLE cel_login LOGIN").await;
        s.wait_for(&api, "cel-late", "retry activated", |r| {
            r.status
                .as_ref()
                .is_some_and(|status| status.phase == Phase::Active)
        })
        .await;
        assert!(s.is_member(LOGIN, EDITOR).await);
    })
    .await;
}

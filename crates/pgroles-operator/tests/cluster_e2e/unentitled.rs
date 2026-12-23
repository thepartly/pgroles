//! Requests from requesters without the logical `use` verb.
//!
//! No admission layer runs here, so `spec.entitlement` is whatever the test
//! writes: these scenarios cover what the operator and the API server do with
//! a recorded entitlement, not how it is recorded. The CRD rules are exercised
//! by writing status by hand, the way an older or faulty controller would.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::Event;
use kube::api::{ListParams, Patch, PatchParams};
use kube::{Api, ResourceExt};
use pgroles_operator::crd::{
    ENTITLEMENT_DENIAL_ACTOR, EphemeralAccessPolicy, EphemeralAccessRequest,
    EphemeralAccessRequestPhase as Phase, EphemeralAccessRequestStatus,
    EphemeralApprovalRequirement as Requirement, PostgresPolicyPlan,
};
use serde_json::{Value, json};

use crate::harness::{NAMESPACE, Scenario, delete_and_wait, scenario};

const TARGET: &str = "unentitled-target";
const SUBJECT: &str = "une_subject";
const EDITOR: &str = "une_editor";
const DENIAL_MESSAGE: &str = "The requester does not hold the use verb on the referenced access policy, and the policy does not exist or does not accept such requests";

async fn setup(s: &Scenario) {
    s.owns_roles(&[SUBJECT, EDITOR]);
    s.create_policy(
        TARGET,
        json!({
            "connection": {"secretRef": {"name":"postgres-credentials"}},
            "interval":"1h", "mode":"apply", "approval":"auto",
            "reconciliation_mode":"authoritative",
            "roles":[{"name":EDITOR,"login":false},{"name":SUBJECT,"login":true}]
        }),
    )
    .await;
    s.wait_policy_ready(TARGET, "True", "Reconciled").await;
}

/// An access policy. `unentitled` is `spec.approval.unentitledRequesters`, or
/// `None` to leave the field out and take the default.
async fn access_policy(
    s: &Scenario,
    name: &str,
    mode: &str,
    unentitled: Option<&str>,
    suspend: bool,
) -> Api<EphemeralAccessPolicy> {
    let mut spec = json!({
        "postgresPolicyRef":{"name":TARGET},
        "memberships":[{"role":EDITOR,"inherit":true}],
        "maximumDuration":"30m",
        "justification":{"required":false},
        "approval":{"mode":mode},
        "suspend":suspend
    });
    if let Some(unentitled) = unentitled {
        spec["approval"]["unentitledRequesters"] = json!(unentitled);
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
    api
}

fn request_object(
    name: &str,
    policy: &str,
    requester: &str,
    entitlement: Option<&str>,
    duration: &str,
) -> EphemeralAccessRequest {
    let mut spec = json!({
        "accessPolicyRef":{"name":policy}, "subject":{"role":SUBJECT},
        "requestedBy":{"username":requester}, "requestedDuration":duration,
        "justification":"Investigate incident 42"
    });
    if let Some(entitlement) = entitlement {
        spec["entitlement"] = json!(entitlement);
    }
    EphemeralAccessRequest::new(name, serde_json::from_value(spec).unwrap())
}

async fn request(
    s: &Scenario,
    name: &str,
    policy: &str,
    requester: &str,
    entitlement: Option<&str>,
) -> Api<EphemeralAccessRequest> {
    s.create_request(request_object(name, policy, requester, entitlement, "30m"))
        .await
}

fn in_phase(phase: Phase) -> impl Fn(&EphemeralAccessRequest) -> bool + Send + 'static {
    move |request| {
        request
            .status
            .as_ref()
            .is_some_and(|status| status.phase == phase)
    }
}

async fn wait_phase(
    s: &Scenario,
    api: &Api<EphemeralAccessRequest>,
    name: &str,
    phase: Phase,
) -> EphemeralAccessRequestStatus {
    s.wait_for(api, name, &format!("{phase}"), in_phase(phase))
        .await
        .status
        .unwrap()
}

/// Merge `patch` into the request's status and return the API server's error
/// message, or `None` if the write was accepted.
async fn write_status(
    api: &Api<EphemeralAccessRequest>,
    name: &str,
    patch: Value,
) -> Option<String> {
    match api
        .patch_status(
            name,
            &PatchParams::default(),
            &Patch::Merge(json!({"status": patch})),
        )
        .await
    {
        Ok(_) => None,
        Err(kube::Error::Api(error)) => Some(error.message),
        Err(error) => panic!("status write for {name} failed unexpectedly: {error}"),
    }
}

async fn assert_refused(
    api: &Api<EphemeralAccessRequest>,
    name: &str,
    patch: Value,
    expected: &str,
) {
    let message = write_status(api, name, patch.clone())
        .await
        .unwrap_or_else(|| panic!("the API server accepted {patch} on {name}"));
    assert!(
        message.contains(expected),
        "expected refusal {expected:?}, got {message:?}"
    );
}

/// The current conditions with one decision appended.
fn with_decision(status: &EphemeralAccessRequestStatus, decision: Value) -> Value {
    let mut conditions = serde_json::to_value(&status.conditions).unwrap();
    conditions.as_array_mut().unwrap().push(decision);
    conditions
}

fn approval(status: &EphemeralAccessRequestStatus, attest: Option<&str>) -> Value {
    let bundle = status.resolved_access.as_ref().expect("resolved bundle");
    let mut decision = json!({
        "type":"Approved", "status":"True", "reason":"E2EApproved",
        "bundleHash":bundle.bundle_hash, "grantedDuration":bundle.granted_duration
    });
    if let Some(requirement) = attest {
        decision["approvalRequirement"] = json!(requirement);
    }
    with_decision(status, decision)
}

fn denied_condition(status: &EphemeralAccessRequestStatus) -> (String, String) {
    let denied = status
        .conditions
        .iter()
        .find(|c| c.condition_type == "Denied" && c.status == "True")
        .expect("Denied=True");
    (
        denied.reason.clone().unwrap_or_default(),
        denied.message.clone().unwrap_or_default(),
    )
}

async fn request_owned_plans(s: &Scenario, request: &EphemeralAccessRequest) -> usize {
    let uid = request.uid().unwrap_or_default();
    Api::<PostgresPolicyPlan>::namespaced(s.client.clone(), NAMESPACE)
        .list(&ListParams::default())
        .await
        .unwrap()
        .items
        .iter()
        .filter(|plan| {
            plan.spec
                .origin
                .as_ref()
                .is_some_and(|origin| origin.uid == uid)
        })
        .count()
}

#[tokio::test]
async fn an_unentitled_request_is_denied_by_the_operator_without_resolving_anything() {
    scenario(|s| async move {
        setup(&s).await;
        // The field is left out: the default is to decline such requests, so
        // an existing Automatic policy does not start granting to strangers.
        access_policy(&s, "une-default", "Automatic", None, false).await;

        let api = request(
            &s,
            "une-declined",
            "une-default",
            "stranger",
            Some("Unentitled"),
        )
        .await;
        let declined = wait_phase(&s, &api, "une-declined", Phase::Denied).await;
        assert_eq!(
            denied_condition(&declined),
            (
                "RequesterNotEntitled".to_string(),
                DENIAL_MESSAGE.to_string()
            )
        );
        assert_eq!(
            declined.decided_by.as_ref().unwrap().username,
            ENTITLEMENT_DENIAL_ACTOR
        );
        assert!(declined.ended_at.is_some());
        assert!(declined.resolved_access.is_none());
        assert!(declined.approval_requirement.is_none());
        assert!(declined.activated_at.is_none());
        let object = api.get("une-declined").await.unwrap();
        assert_eq!(request_owned_plans(&s, &object).await, 0);
        assert!(!s.is_member(SUBJECT, EDITOR).await);

        // A policy that does not exist is indistinguishable: same reason, same
        // message, no retry.
        let api = request(
            &s,
            "une-missing",
            "une-no-such-policy",
            "stranger",
            Some("Unentitled"),
        )
        .await;
        let missing = wait_phase(&s, &api, "une-missing", Phase::Denied).await;
        assert_eq!(denied_condition(&missing), denied_condition(&declined));
        assert_eq!(missing.decided_by, declined.decided_by);
        assert!(missing.resolved_access.is_none());
        assert!(missing.last_error.is_none());

        // The denial is announced as a Warning Event on the request.
        let events: Api<Event> = Api::namespaced(s.client.clone(), NAMESPACE);
        let uid = object.uid().unwrap();
        let mut warned = false;
        for _ in 0..50 {
            warned = events
                .list(&ListParams::default())
                .await
                .unwrap()
                .items
                .iter()
                .any(|event| {
                    event.involved_object.uid.as_deref() == Some(uid.as_str())
                        && event.reason.as_deref() == Some("RequesterNotEntitled")
                        && event.type_.as_deref() == Some("Warning")
                });
            if warned {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        assert!(warned, "no Warning Event with reason RequesterNotEntitled");

        // Denied is terminal: the request can never be approved afterwards.
        assert_refused(
            &api,
            "une-missing",
            json!({"conditions": with_decision(&missing, json!({
                "type":"Approved","status":"True","reason":"E2EApproved"
            }))}),
            "Approved=True and Denied=True are mutually exclusive",
        )
        .await;
        let mut flipped = missing.conditions.clone();
        for condition in &mut flipped {
            if condition.condition_type == "Denied" {
                condition.condition_type = "Approved".into();
            }
        }
        assert_refused(
            &api,
            "une-missing",
            json!({"conditions": flipped}),
            "approval decisions are terminal",
        )
        .await;
    })
    .await;
}

#[tokio::test]
async fn an_escalated_request_waits_for_an_attested_approval_from_someone_else() {
    scenario(|s| async move {
        setup(&s).await;
        // Automatic for entitled requesters; that must not leak to this one.
        access_policy(
            &s,
            "une-escalate",
            "Automatic",
            Some("RequireApproval"),
            false,
        )
        .await;
        let name = "une-escalated";
        let api = s
            .create_request(request_object(
                name,
                "une-escalate",
                "stranger",
                Some("Unentitled"),
                "20s",
            ))
            .await;
        let pending = wait_phase(&s, &api, name, Phase::PendingApproval).await;
        assert_eq!(pending.approval_requirement, Some(Requirement::Escalated));
        assert!(pending.activated_at.is_none());
        assert!(!s.is_member(SUBJECT, EDITOR).await);

        // An approval that does not say it is approving an escalation.
        assert_refused(
            &api,
            name,
            json!({"conditions": approval(&pending, None),
                   "decidedBy":{"username":"e2e-reviewer","groups":[]}}),
            "an approval must attest the request's approvalRequirement",
        )
        .await;
        assert_refused(
            &api,
            name,
            json!({"conditions": approval(&pending, Some("Standard")),
                   "decidedBy":{"username":"e2e-reviewer","groups":[]}}),
            "an approval must attest the request's approvalRequirement",
        )
        .await;
        // The requester approving their own request.
        assert_refused(
            &api,
            name,
            json!({"conditions": approval(&pending, Some("Escalated")),
                   "decidedBy":{"username":"stranger","groups":[]}}),
            "a requester cannot approve their own escalated request",
        )
        .await;
        // Nothing above was recorded, so nothing was granted.
        s.reconcile(TARGET).await;
        assert!(!s.is_member(SUBJECT, EDITOR).await);

        assert_eq!(
            write_status(
                &api,
                name,
                json!({"conditions": approval(&pending, Some("Escalated")),
                       "decidedBy":{"username":"e2e-reviewer","groups":[]}}),
            )
            .await,
            None
        );
        let active = wait_phase(&s, &api, name, Phase::Active).await;
        assert_eq!(active.approval_requirement, Some(Requirement::Escalated));
        assert!(s.is_member(SUBJECT, EDITOR).await);
        // An ordinary reconcile of the target keeps the approved membership.
        s.reconcile(TARGET).await;
        assert!(s.is_member(SUBJECT, EDITOR).await);

        wait_phase(&s, &api, name, Phase::Ended).await;
        assert!(!s.is_member(SUBJECT, EDITOR).await);
    })
    .await;
}

#[tokio::test]
async fn declining_unentitled_requesters_cancels_a_pending_escalated_request() {
    scenario(|s| async move {
        setup(&s).await;
        let policies =
            access_policy(&s, "une-switch", "Required", Some("RequireApproval"), false).await;
        let api = request(
            &s,
            "une-waiting",
            "une-switch",
            "stranger",
            Some("Unentitled"),
        )
        .await;
        // An entitled request on the same policy is not disturbed by the change.
        request(&s, "une-entitled", "une-switch", "member", Some("Entitled")).await;
        let waiting = wait_phase(&s, &api, "une-waiting", Phase::PendingApproval).await;
        assert_eq!(waiting.approval_requirement, Some(Requirement::Escalated));
        let entitled = wait_phase(&s, &api, "une-entitled", Phase::PendingApproval).await;
        assert_eq!(entitled.approval_requirement, Some(Requirement::Standard));

        policies
            .patch(
                "une-switch",
                &PatchParams::default(),
                &Patch::Merge(json!({"spec":{"approval":{"unentitledRequesters":"Reject"}}})),
            )
            .await
            .unwrap();
        let cancelled = s
            .wait_for(&api, "une-waiting", "Cancelled", in_phase(Phase::Cancelled))
            .await;
        let events: Api<Event> = Api::namespaced(s.client.clone(), NAMESPACE);
        let uid = cancelled.uid().unwrap();
        let mut explained = false;
        for _ in 0..50 {
            explained = events
                .list(&ListParams::default())
                .await
                .unwrap()
                .items
                .iter()
                .any(|event| {
                    event.involved_object.uid.as_deref() == Some(uid.as_str())
                        && event.reason.as_deref() == Some("AccessPolicyChanged")
                });
            if explained {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        assert!(
            explained,
            "no AccessPolicyChanged Event on the cancelled request"
        );
        assert!(!s.is_member(SUBJECT, EDITOR).await);

        // The cancelled request can no longer be decided.
        let status = cancelled.status.unwrap();
        assert_refused(
            &api,
            "une-waiting",
            json!({"conditions": approval(&status, Some("Escalated")),
                   "decidedBy":{"username":"e2e-reviewer","groups":[]}}),
            "a decision is accepted only while the request is",
        )
        .await;

        let still = api.get("une-entitled").await.unwrap().status.unwrap();
        assert_eq!(still.phase, Phase::PendingApproval);
    })
    .await;
}

#[tokio::test]
async fn a_request_without_a_recorded_entitlement_is_handled_as_entitled() {
    scenario(|s| async move {
        setup(&s).await;
        access_policy(&s, "une-compat", "Automatic", None, false).await;
        let api = request(&s, "une-unrecorded", "une-compat", "member", None).await;
        let active = wait_phase(&s, &api, "une-unrecorded", Phase::Active).await;
        assert_eq!(active.approval_requirement, Some(Requirement::NotRequired));
        assert!(active.decided_by.is_none());
        assert!(s.is_member(SUBJECT, EDITOR).await);

        // A request that needed no approval does not accept a reviewer's.
        assert_refused(
            &api,
            "une-unrecorded",
            json!({"conditions": approval(&active, None),
                   "decidedBy":{"username":"e2e-reviewer","groups":[]}}),
            "accepts Approved=True only with reason AutoApproved",
        )
        .await;
        delete_and_wait(&api, "une-unrecorded").await;
        assert!(!s.is_member(SUBJECT, EDITOR).await);
    })
    .await;
}

/// A status a controller might write at resolution. The bundle hash is
/// deliberately not canonical, so the operator refuses to act on the request
/// and these writes stay the only thing moving it.
fn resolved(extra: Value) -> Value {
    let mut status = json!({
        "resolvedAccess": {
            "accessPolicyUid":"e2e", "accessPolicyGeneration":1,
            "targetPolicyUid":"e2e", "targetPolicyGeneration":1,
            "targetDatabaseFingerprint":"sha256:e2e", "grantedDuration":"1800s",
            "bundleEncoding":"pgroles.io/ephemeral-membership-bundle-v1",
            "bundleHash":"sha256:e2e-not-canonical",
            "memberships":[{"role":EDITOR,"member":SUBJECT,"inherit":true}]
        }
    });
    for (key, value) in extra.as_object().unwrap() {
        status[key] = value.clone();
    }
    status
}

/// A request the operator has looked at and left unresolved: its policy is
/// suspended, so the operator records that and does nothing further.
async fn parked(
    s: &Scenario,
    name: &str,
    requester: &str,
    entitlement: Option<&str>,
) -> Api<EphemeralAccessRequest> {
    let api = request(s, name, "une-parked", requester, entitlement).await;
    s.wait_for(&api, name, "Resolved=False/Suspended", |request| {
        request.status.as_ref().is_some_and(|status| {
            status.conditions.iter().any(|c| {
                c.condition_type == "Resolved"
                    && c.status == "False"
                    && c.reason.as_deref() == Some("Suspended")
            })
        })
    })
    .await;
    api
}

#[tokio::test]
async fn the_api_server_refuses_unsafe_status_for_an_unentitled_request() {
    scenario(|s| async move {
        setup(&s).await;
        access_policy(&s, "une-parked", "Automatic", Some("RequireApproval"), true).await;
        let name = "une-rules";
        let api = parked(&s, name, "stranger", Some("Unentitled")).await;

        // What a controller that predates the entitlement would write: resolve
        // and start applying, with no approval requirement.
        assert_refused(
            &api,
            name,
            resolved(json!({"phase":"Applying"})),
            "must record approvalRequirement Escalated",
        )
        .await;
        for requirement in ["NotRequired", "Standard"] {
            assert_refused(
                &api,
                name,
                resolved(json!({"approvalRequirement": requirement})),
                "must record approvalRequirement Escalated",
            )
            .await;
        }
        // A requirement with no resolved bundle.
        assert_refused(
            &api,
            name,
            json!({"approvalRequirement":"Escalated"}),
            "approvalRequirement is recorded only with resolvedAccess",
        )
        .await;
        // Resolved correctly, but activated without an approval.
        for activation in [
            json!({"approvalRequirement":"Escalated","phase":"Applying"}),
            json!({"approvalRequirement":"Escalated","phase":"Active"}),
            json!({"approvalRequirement":"Escalated","activatedAt":"2026-08-11T00:00:00Z"}),
        ] {
            assert_refused(
                &api,
                name,
                resolved(activation),
                "cannot activate without Approved=True",
            )
            .await;
        }

        assert_eq!(
            write_status(
                &api,
                name,
                resolved(json!({"approvalRequirement":"Escalated","phase":"PendingApproval"})),
            )
            .await,
            None
        );
        // Once recorded the requirement cannot be changed or removed.
        assert_refused(
            &api,
            name,
            json!({"approvalRequirement":"Standard"}),
            "approvalRequirement is write-once",
        )
        .await;
        assert_refused(
            &api,
            name,
            json!({"approvalRequirement":null}),
            "approvalRequirement is write-once",
        )
        .await;
        // Still no activation without an approval.
        assert_refused(
            &api,
            name,
            json!({"phase":"Applying"}),
            "cannot activate without Approved=True",
        )
        .await;
    })
    .await;
}

#[tokio::test]
async fn the_api_server_reserves_escalation_and_the_entitlement_denial_for_unentitled_requests() {
    scenario(|s| async move {
        setup(&s).await;
        access_policy(&s, "une-parked", "Automatic", Some("RequireApproval"), true).await;
        for (name, entitlement) in [("une-entitled-rules", Some("Entitled")), ("une-bare-rules", None)]
        {
            let api = parked(&s, name, "member", entitlement).await;
            assert_refused(
                &api,
                name,
                resolved(json!({"approvalRequirement":"Escalated","phase":"PendingApproval"})),
                "approvalRequirement Escalated is reserved for unentitled requesters",
            )
            .await;
            let current = api.get(name).await.unwrap().status.unwrap();
            assert_refused(
                &api,
                name,
                json!({"conditions": with_decision(&current, json!({
                           "type":"Denied","status":"True","reason":"RequesterNotEntitled"
                       })),
                       "decidedBy":{"username":ENTITLEMENT_DENIAL_ACTOR,"groups":[]}}),
                "Denied reason RequesterNotEntitled is valid only on a request from an unentitled requester",
            )
            .await;
            // A reviewer may still deny it before it resolves, for their own
            // reason, and the operator follows the decision.
            assert_eq!(
                write_status(
                    &api,
                    name,
                    json!({"conditions": with_decision(&current, json!({
                               "type":"Denied","status":"True","reason":"E2EDenied"
                           })),
                           "decidedBy":{"username":"e2e-reviewer","groups":[]}}),
                )
                .await,
                None
            );
            let denied = wait_phase(&s, &api, name, Phase::Denied).await;
            assert!(denied.resolved_access.is_none());
            assert_eq!(denied.decided_by.unwrap().username, "e2e-reviewer");
        }
    })
    .await;
}

fn retention_bound() -> usize {
    std::env::var("EPHEMERAL_REQUEST_RETENTION_UNENTITLED")
        .ok()
        .map(|value| value.parse().expect("a count"))
        .unwrap_or(5)
}

/// Runs against whatever bound the operator under test was started with; set
/// the same `EPHEMERAL_REQUEST_RETENTION_UNENTITLED` for this test process.
#[tokio::test]
async fn entitlement_denials_beyond_the_bound_are_deleted_oldest_first() {
    scenario(|s| async move {
        setup(&s).await;
        let bound = retention_bound();
        let policy = "une-no-such-policy";

        // Another requester's denial, and one the operator is told to keep.
        // Both are older than everything the flooding requester creates.
        let api = request(
            &s,
            "une-keep-other",
            policy,
            "bystander",
            Some("Unentitled"),
        )
        .await;
        wait_phase(&s, &api, "une-keep-other", Phase::Denied).await;
        let mut kept = request_object(
            "une-keep-label",
            policy,
            "flooder",
            Some("Unentitled"),
            "30m",
        );
        kept.metadata.labels = Some(BTreeMap::from([(
            "pgroles.io/keep".to_string(),
            "true".to_string(),
        )]));
        s.create_request(kept).await;
        wait_phase(&s, &api, "une-keep-label", Phase::Denied).await;

        // endedAt has one-second resolution, so space the denials out.
        let names: Vec<String> = (0..=bound)
            .map(|index| format!("une-flood-{index}"))
            .collect();
        for name in &names {
            request(&s, name, policy, "flooder", Some("Unentitled")).await;
            wait_phase(&s, &api, name, Phase::Denied).await;
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        }

        // The denial that exceeded the bound removed that requester's oldest.
        let oldest = api.get_opt(&names[0]).await.unwrap();
        if let Some(oldest) = oldest {
            let uid = oldest.uid().unwrap();
            tokio::time::timeout(
                std::time::Duration::from_secs(60),
                kube::runtime::wait::await_condition(
                    api.clone(),
                    &names[0],
                    kube::runtime::wait::conditions::is_deleted(&uid),
                ),
            )
            .await
            .expect("the oldest denial beyond the bound was not deleted")
            .unwrap();
        }
        for name in &names[1..] {
            assert!(
                api.get_opt(name).await.unwrap().is_some(),
                "{name} was deleted"
            );
        }
        assert!(api.get_opt("une-keep-other").await.unwrap().is_some());
        assert!(api.get_opt("une-keep-label").await.unwrap().is_some());
    })
    .await;
}

/// Retention selects from a cache that can lag. The delete it issues for a
/// selected copy must not remove a request that was labelled `keep` after the
/// copy was taken.
#[tokio::test]
async fn a_delete_pinned_to_a_stale_copy_spares_a_request_labelled_since() {
    scenario(|s| async move {
        setup(&s).await;
        let api = request(
            &s,
            "une-stale-copy",
            "une-no-such-policy",
            "latecomer",
            Some("Unentitled"),
        )
        .await;
        wait_phase(&s, &api, "une-stale-copy", Phase::Denied).await;
        // The copy retention would have selected from its cache.
        let selected = api.get("une-stale-copy").await.unwrap();
        let pinned = pgroles_operator::request_retention::eviction_delete_params(&selected)
            .expect("a stored request carries a UID and resourceVersion");

        api.patch(
            "une-stale-copy",
            &PatchParams::default(),
            &Patch::Merge(json!({"metadata":{"labels":{"pgroles.io/keep":"true"}}})),
        )
        .await
        .unwrap();

        match api.delete("une-stale-copy", &pinned).await {
            Err(kube::Error::Api(status)) => assert_eq!(status.code, 409, "{status:?}"),
            other => panic!("the stale delete was not refused: {other:?}"),
        }
        let kept = api.get("une-stale-copy").await.unwrap();
        assert!(kept.metadata.deletion_timestamp.is_none());

        // The same parameters built from the current copy do delete it, so the
        // refusal above came from the resourceVersion and nothing else.
        let current = pgroles_operator::request_retention::eviction_delete_params(&kept).unwrap();
        api.delete("une-stale-copy", &current).await.unwrap();
    })
    .await;
}

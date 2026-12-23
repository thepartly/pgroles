//! What the page shows, worked out from the objects in the cluster.
//!
//! Everything here is pure: objects in, JSON for the page out. The rules that
//! decide whether something waits for a person, and what a decision on it would
//! lead to, live here rather than in the page so they can be tested.

use std::collections::BTreeSet;

use pgroles_core::manifest::{ExpandedManifest, PolicyManifest, expand_manifest};
use serde_json::{Value, json};

use crate::candidate::{Condition, find_condition, string_at};

/// Whether the caller may do something: `None` when the API server was not able
/// to say, in which case the page offers it and lets the API server answer.
pub type Allowed = Option<bool>;

fn text(object: &Value, pointer: &str) -> Option<String> {
    object
        .pointer(pointer)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

fn flag(object: &Value, pointer: &str) -> bool {
    object
        .pointer(pointer)
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn name(object: &Value) -> String {
    text(object, "/metadata/name").unwrap_or_default()
}

fn true_condition(object: &Value, condition_type: &str) -> Option<Condition> {
    find_condition(object, condition_type).filter(|condition| condition.status == "True")
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

/// The terminal decision on a plan or a request, if there is one.
///
/// `Denied` wins if both are somehow recorded, as it does in the operator.
pub fn decision(object: &Value) -> Option<Value> {
    let (verb, condition) = [("Denied", "denied"), ("Approved", "approved")]
        .into_iter()
        .find_map(|(kind, verb)| true_condition(object, kind).map(|found| (verb, found)))?;
    Some(json!({
        "verb": verb,
        "by": string_at(object, "status.decidedBy.username"),
        "reason": condition.reason,
        "message": condition.message,
    }))
}

/// `decision` in words, for a refusal.
pub fn decision_in_words(object: &Value) -> Option<String> {
    let decision = decision(object)?;
    let verb = decision["verb"].as_str().unwrap_or_default();
    Some(match decision["by"].as_str() {
        Some(by) => format!("already {verb} by {by}"),
        None => format!("already {verb}"),
    })
}

/// `status.conditions` with any earlier decision entry replaced by a new one.
///
/// A plan is created with `Approved=False`. Appending next to it would leave two
/// `Approved` entries, and the CRD's terminality rule would then refuse the
/// operator's next status write.
pub fn conditions_with(object: &Value, decision: Value) -> Vec<Value> {
    let mut conditions: Vec<Value> = object
        .pointer("/status/conditions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|condition| !matches!(condition["type"].as_str(), Some("Approved" | "Denied")))
        .cloned()
        .collect();
    conditions.push(decision);
    conditions
}

// ---------------------------------------------------------------------------
// PostgresPolicy
// ---------------------------------------------------------------------------

/// `plan` is the deprecated spelling of `observe`.
fn never_executes(policy: &Value) -> bool {
    matches!(
        text(policy, "/spec/mode").as_deref(),
        Some("observe" | "plan")
    )
}

/// `spec.approval`, or what the operator infers from the mode without it.
fn approval(policy: &Value) -> String {
    text(policy, "/spec/approval").unwrap_or_else(|| {
        if never_executes(policy) {
            "manual".to_string()
        } else {
            "auto".to_string()
        }
    })
}

/// One line on a policy, with a tone for how it should stand out.
fn policy_state(policy: &Value) -> (&'static str, String) {
    if flag(policy, "/spec/suspend") {
        return ("quiet", "Suspended".to_string());
    }
    let Some(ready) = find_condition(policy, "Ready") else {
        return ("quiet", "Not reconciled yet".to_string());
    };
    if ready.status != "True" {
        let reason = ready.reason.unwrap_or_else(|| "Not ready".to_string());
        return ("bad", reason);
    }
    // The status describes the generation it was computed for, not this one.
    let generation = policy.pointer("/metadata/generation");
    if generation.is_some() && policy.pointer("/status/observed_generation") != generation {
        return ("quiet", "Reconciling a new version".to_string());
    }
    match find_condition(policy, "Drifted") {
        Some(drifted) if drifted.status == "True" => ("warn", "Changes pending".to_string()),
        Some(drifted) if drifted.status == "False" => {
            ("good", "No changes pending when last checked".to_string())
        }
        // Absence is not proof of anything: the operator drops the condition
        // while it reconciles.
        _ => ("quiet", "Drift not known".to_string()),
    }
}

/// Anything else the operator reports about a policy, such as a conflict or
/// access that no policy declares. Shown as the operator words it, so a
/// condition this version does not know is shown too.
fn notices(policy: &Value) -> Vec<Value> {
    policy
        .pointer("/status/conditions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|condition| condition["status"] == "True")
        .filter(|condition| {
            !matches!(
                condition["type"].as_str(),
                Some("Ready" | "Reconciling" | "Drifted" | "Paused")
            )
        })
        .map(|condition| json!({"type": condition["type"], "message": condition["message"]}))
        .collect()
}

pub fn policy(policy: &Value) -> Value {
    let (tone, state) = policy_state(policy);
    json!({
        "name": name(policy),
        "uid": policy["metadata"]["uid"],
        "generation": policy["metadata"]["generation"],
        "mode": if never_executes(policy) { "observe" } else { "apply" },
        "approval": approval(policy),
        "reconciliation": text(policy, "/spec/reconciliation_mode")
            .unwrap_or_else(|| "authoritative".to_string()),
        "tone": tone,
        "state": state,
        "message": find_condition(policy, "Ready")
            .filter(|ready| ready.status != "True")
            .and_then(|ready| ready.message),
        "notices": notices(policy),
        "reconciledAt": text(policy, "/status/last_successful_reconcile_time"),
        "warnings": policy.pointer("/status/plan_warnings").cloned().unwrap_or(json!([])),
    })
}

/// The policy's content as the operator reads it. A password source is the one
/// part that a manifest spells differently, so it is left out here.
fn content(spec: &Value) -> Result<(PolicyManifest, ExpandedManifest), String> {
    let mut spec = spec.clone();
    let roles = spec.pointer_mut("/roles").and_then(Value::as_array_mut);
    for role in roles.into_iter().flatten() {
        if let Some(role) = role.as_object_mut() {
            role.remove("password");
        }
    }
    let manifest: PolicyManifest =
        serde_json::from_value(spec).map_err(|error| error.to_string())?;
    let expanded = expand_manifest(&manifest).map_err(|error| error.to_string())?;
    Ok((manifest, expanded))
}

/// What a policy declares, with its profiles worked out into roles and grants.
pub fn declared(policy: &Value) -> Value {
    let spec = &policy["spec"];
    let secrets: BTreeSet<&str> = [&spec["connection"]["secretRef"]]
        .into_iter()
        .chain(
            spec["connection"]["params"]
                .as_object()
                .into_iter()
                .flat_map(|params| params.values()),
        )
        .filter_map(|reference| reference["name"].as_str())
        .collect();
    let mut shown = json!({
        "uid": policy["metadata"]["uid"],
        "generation": policy["metadata"]["generation"],
        "interval": text(policy, "/spec/interval").unwrap_or_else(|| "5m".to_string()),
        "secrets": secrets,
        "transfersOwners": flag(policy, "/spec/allow_schema_owner_transfers"),
    });
    let (manifest, expanded) = match content(spec) {
        Ok(content) => content,
        Err(error) => {
            shown["error"] = json!(error);
            return shown;
        }
    };
    let defaults: Vec<Value> = expanded
        .default_privileges
        .iter()
        .map(|rule| {
            let scope = rule.resolved_scope().ok();
            json!({
                "owner": rule.owner.as_ref().or(manifest.default_owner.as_ref()),
                "schema": scope.as_ref().and_then(|scope| scope.schema()),
                "grant": rule.grant,
            })
        })
        .collect();
    let schemas: Vec<Value> = expanded
        .schemas
        .iter()
        .map(|schema| json!({"name": schema.name, "owner": schema.owner}))
        .collect();
    shown["schemas"] = json!(schemas);
    shown["roles"] = json!(expanded.roles);
    shown["memberships"] = json!(expanded.memberships);
    shown["grants"] = json!(expanded.grants);
    shown["defaults"] = json!(defaults);
    shown["retirements"] = json!(manifest.retirements);
    shown
}

// ---------------------------------------------------------------------------
// PostgresPolicyPlan
// ---------------------------------------------------------------------------

/// Plans that the ephemeral access controller made for a request. They are
/// decided through the request, never on their own.
pub fn is_scoped(plan: &Value) -> bool {
    plan.pointer("/spec/scope")
        .is_some_and(|scope| !scope.is_null())
        || text(plan, "/spec/origin/kind").as_deref() == Some("EphemeralAccessRequest")
}

/// Whether the plan has not been decided and can still be.
pub fn is_open(plan: &Value) -> bool {
    text(plan, "/status/phase").as_deref() == Some("Pending")
        && text(plan, "/status/changeDigest").is_some()
        && decision(plan).is_none()
}

fn candidate_of(plan: &Value) -> Option<String> {
    (text(plan, "/spec/origin/kind").as_deref() == Some("PostgresPolicyCandidate"))
        .then(|| text(plan, "/spec/origin/name"))
        .flatten()
}

/// Where a plan stands, and what approving it leads to.
///
/// `policy` is `None` when it cannot be read: the reference approver role grants
/// `approve` on policies but not `get`.
fn standing(plan: &Value, policy: Option<&Value>) -> (&'static str, String) {
    if !is_open(plan) {
        return ("past", String::new());
    }
    let parent = text(plan, "/spec/policyRef/name").unwrap_or_default();

    if let Some(candidate) = candidate_of(plan) {
        let mut effect = format!(
            "This is a proposal, {candidate}. Approving it runs nothing yet. The operator runs \
             it once the same content is merged into {parent}, if {parent} hasn't changed \
             in between."
        );
        if policy.is_some_and(never_executes) {
            effect.push_str(&format!(
                " {parent} only observes, so it would not run even then."
            ));
        }
        return ("waiting", effect);
    }

    let Some(policy) = policy else {
        return (
            "waiting",
            format!(
                "If you approve, the operator checks that the changes are still the same and \
                 then runs them. You may not read {parent}, so this page can't tell whether \
                 it is suspended or only observes."
            ),
        );
    };
    if never_executes(policy) {
        return (
            "preview",
            format!("{parent} only observes. The operator never runs this, approved or not."),
        );
    }
    if approval(policy) == "auto" {
        let why = find_condition(policy, "Ready")
            .filter(|ready| ready.status != "True")
            .and_then(|ready| ready.message)
            .map(|message| format!(" Now: {message}"))
            .unwrap_or_default();
        return (
            "operator",
            format!("{parent} approves its own plans. The operator runs this when it can.{why}"),
        );
    }
    if flag(policy, "/spec/suspend") {
        return (
            "waiting",
            format!("{parent} is suspended. If you approve, nothing runs until it is resumed."),
        );
    }
    (
        "waiting",
        "If you approve, the operator checks that the changes are still the same and then runs \
         them right away."
            .to_string(),
    )
}

/// The counters of `status.changeSummary`, what one of them is called, and
/// whether it gives access, takes it away, or neither.
const CHANGES: &[(&str, &str, &str, &str)] = &[
    ("roles_dropped", "role dropped", "roles dropped", "takes"),
    ("grants_revoked", "grant revoked", "grants revoked", "takes"),
    (
        "members_removed",
        "membership removed",
        "memberships removed",
        "takes",
    ),
    (
        "default_privileges_revoked",
        "default privilege revoked",
        "default privileges revoked",
        "takes",
    ),
    (
        "sessions_terminated",
        "session termination",
        "session terminations",
        "takes",
    ),
    (
        "schema_owners_altered",
        "schema owner changed",
        "schema owners changed",
        "takes",
    ),
    ("roles_created", "role created", "roles created", "gives"),
    ("grants_added", "grant added", "grants added", "gives"),
    (
        "members_added",
        "membership added",
        "memberships added",
        "gives",
    ),
    (
        "default_privileges_set",
        "default privilege set",
        "default privileges set",
        "gives",
    ),
    ("roles_altered", "role changed", "roles changed", "changes"),
    (
        "members_options_changed",
        "membership option changed",
        "membership options changed",
        "changes",
    ),
    (
        "schemas_created",
        "schema created",
        "schemas created",
        "changes",
    ),
    ("passwords_set", "password set", "passwords set", "changes"),
];

fn changes(plan: &Value) -> Vec<Value> {
    let count = |field: &str| {
        plan.pointer(&format!("/status/changeSummary/{field}"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
    };
    let mut shown: Vec<Value> = CHANGES
        .iter()
        .filter(|(field, ..)| count(field) > 0)
        .map(|(field, one, many, kind)| {
            let n = count(field);
            let what = if n == 1 { one } else { many };
            json!({"count": n, "what": what, "kind": kind})
        })
        .collect();
    // A newer operator may count something this version has no name for. A plan
    // must not look smaller than it is.
    let named: i64 = CHANGES.iter().map(|(field, ..)| count(field)).sum();
    let other = count("total") - named;
    if other > 0 {
        shown.push(json!({"count": other, "what": "other", "kind": "changes"}));
    }
    shown
}

/// What would refuse a candidate's SQL if it ran, as the operator last saw it.
fn blockers(candidate: Option<&Value>) -> Vec<Value> {
    candidate
        .and_then(|candidate| candidate.pointer("/status/executionPreflight/issues"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|issue| issue.get("message").cloned())
        .collect()
}

pub fn plan(
    plan: &Value,
    policy: Option<&Value>,
    candidate: Option<&Value>,
    may_decide: Allowed,
) -> Value {
    let (state, effect) = standing(plan, policy);
    let parent = text(plan, "/spec/policyRef/name").unwrap_or_default();
    let refused = (may_decide == Some(false)).then(|| {
        format!("You need the approve verb on postgrespolicies/{parent}, and patch on postgrespolicyplans/status.")
    });
    // Only the reason a plan was retired tells why it vanished from review.
    let superseded = true_condition(plan, "Superseded").and_then(|found| found.message);
    json!({
        "name": name(plan),
        "uid": text(plan, "/metadata/uid"),
        "policy": parent,
        "candidate": candidate_of(plan),
        "phase": text(plan, "/status/phase").unwrap_or_else(|| "Pending".to_string()),
        "state": state,
        "effect": effect,
        "created": text(plan, "/metadata/creationTimestamp"),
        "computedAt": text(plan, "/status/computedAt"),
        "revalidatedAt": text(plan, "/status/revalidatedAt"),
        "appliedAt": text(plan, "/status/appliedAt"),
        "changeDigest": text(plan, "/status/changeDigest"),
        "sqlHash": text(plan, "/status/redactedSqlHash"),
        "statements": plan.pointer("/status/sqlStatements"),
        "changes": changes(plan),
        "reconciliation": text(plan, "/spec/reconciliationMode"),
        "decision": decision(plan),
        "error": text(plan, "/status/lastError"),
        "superseded": superseded,
        "blockers": blockers(candidate),
        "refused": refused,
    })
}

// ---------------------------------------------------------------------------
// EphemeralAccessPolicy
// ---------------------------------------------------------------------------

pub fn access_policy(policy: &Value, target: Option<&Value>, may_use: Allowed) -> Value {
    let accepted = find_condition(policy, "Accepted");
    let unavailable = if flag(policy, "/spec/suspend") {
        Some("It is suspended.".to_string())
    } else {
        match accepted {
            Some(accepted) if accepted.status == "True" => None,
            Some(accepted) => Some(
                accepted
                    .message
                    .or(accepted.reason)
                    .unwrap_or_else(|| "The operator did not accept it.".to_string()),
            ),
            None => Some("The operator has not accepted it yet.".to_string()),
        }
    };
    // Suggestions only. Any role the operator accepts can be typed.
    let roles: Vec<&Value> = target
        .and_then(|target| target.pointer("/spec/roles"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|role| role.get("name"))
        .collect();
    json!({
        "name": name(policy),
        "uid": text(policy, "/metadata/uid"),
        "generation": policy.pointer("/metadata/generation"),
        "displayName": text(policy, "/spec/displayName"),
        "description": text(policy, "/spec/description"),
        "database": text(policy, "/spec/postgresPolicyRef/name"),
        "memberships": policy.pointer("/spec/memberships").cloned().unwrap_or(json!([])),
        "maximumDuration": text(policy, "/spec/maximumDuration"),
        "defaultDuration": text(policy, "/spec/defaultDuration"),
        "needsJustification": flag(policy, "/spec/justification/required"),
        "needsApproval": text(policy, "/spec/approval/mode").as_deref() == Some("Required"),
        "escalates": text(policy, "/spec/approval/unentitledRequesters").as_deref()
            == Some("RequireApproval"),
        "mayUse": may_use,
        "subjects": roles,
        "unavailable": unavailable,
    })
}

// ---------------------------------------------------------------------------
// EphemeralAccessRequest
// ---------------------------------------------------------------------------

/// The approval a request needs. An unentitled one is always escalated, as in
/// the operator. A request from before the field existed has no requirement.
pub fn requirement(request: &Value) -> Option<String> {
    if text(request, "/spec/entitlement").as_deref() == Some("Unentitled") {
        return Some("Escalated".to_string());
    }
    text(request, "/status/approvalRequirement")
}

/// The logical verb that a decision on this request takes.
pub fn deciding_verb(request: &Value) -> &'static str {
    if requirement(request).as_deref() == Some("Escalated") {
        "approve-unentitled"
    } else {
        "approve"
    }
}

/// Whether a person can still decide the request.
pub fn awaits_decision(request: &Value) -> bool {
    text(request, "/status/phase").as_deref() == Some("PendingApproval")
        && decision(request).is_none()
}

/// What the request was resolved to, which is what an approval attests to.
///
/// `policies` are found by UID: another policy may have taken the name since.
/// Not everyone who asks or approves may list them. The version of the access
/// policy that was resolved says the same name.
fn bundle(request: &Value, policies: &[Value], access_policies: &[Value]) -> Option<Value> {
    let resolved = request
        .pointer("/status/resolvedAccess")
        .filter(|resolved| resolved.is_object())?;
    let uid = text(resolved, "/targetPolicyUid");
    let target = policies
        .iter()
        .find(|policy| uid.is_some() && text(policy, "/metadata/uid") == uid);
    let source = access_policies.iter().find(|policy| {
        let is_same = |at, recorded| {
            let recorded = resolved.get(recorded);
            recorded.is_some() && policy.pointer(at) == recorded
        };
        is_same("/metadata/uid", "accessPolicyUid")
            && is_same("/metadata/generation", "accessPolicyGeneration")
    });
    let database = target
        .map(name)
        .or_else(|| text(source?, "/spec/postgresPolicyRef/name"));
    Some(json!({
        "database": database,
        "databaseUid": uid,
        "fingerprint": text(resolved, "/targetDatabaseFingerprint"),
        "existingLogin": text(resolved, "/subjectMode").as_deref() == Some("ExistingLogin"),
        "subjectOid": resolved.get("subjectOid"),
        "memberships": resolved.get("memberships").cloned().unwrap_or(json!([])),
        "hash": text(resolved, "/bundleHash"),
    }))
}

/// Other requests that give one of the same memberships right now. Ending this
/// one leaves those memberships in place.
fn also_given_by(request: &Value, requests: &[Value]) -> Vec<String> {
    let edges = |request: &Value| -> Vec<(String, String)> {
        request
            .pointer("/status/resolvedAccess/memberships")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|edge| Some((text(edge, "/role")?, text(edge, "/member")?)))
            .collect()
    };
    let target = |request: &Value| text(request, "/status/resolvedAccess/targetPolicyUid");
    let own = edges(request);
    requests
        .iter()
        .filter(|other| other.pointer("/metadata/uid") != request.pointer("/metadata/uid"))
        .filter(|other| {
            matches!(
                text(other, "/status/phase").as_deref(),
                Some("Active" | "Applying")
            )
        })
        .filter(|other| target(other) == target(request))
        .filter(|other| edges(other).iter().any(|edge| own.contains(edge)))
        .map(name)
        .collect()
}

pub fn request(
    request: &Value,
    policies: &[Value],
    access_policies: &[Value],
    requests: &[Value],
    me: &str,
    may_decide: Allowed,
    may_delete: Allowed,
) -> Value {
    let requested_by = text(request, "/spec/requestedBy/username").unwrap_or_default();
    let policy = text(request, "/spec/accessPolicyRef/name").unwrap_or_default();
    let mine = requested_by == me;
    let phase = text(request, "/status/phase").unwrap_or_else(|| "Pending".to_string());
    let escalated = requirement(request).as_deref() == Some("Escalated");
    let decided = decision(request);
    let is_denied = decided
        .as_ref()
        .is_some_and(|found| found["verb"] == "denied");
    let state = match phase.as_str() {
        // The operator has yet to act on it.
        "PendingApproval" | "Pending" | "Applying" if is_denied => "denied",
        "PendingApproval" if decided.is_none() => "waiting",
        "PendingApproval" | "Pending" | "Applying" => "starting",
        "Active" => "active",
        "Revoking" => "ending",
        _ => "past",
    };
    let refused = if escalated && mine {
        Some("You asked for this without the use verb, so someone else must approve it.".into())
    } else if may_decide == Some(false) {
        let verb = deciding_verb(request);
        Some(format!(
            "You need the {verb} verb on ephemeralaccesspolicies/{policy}, and patch on \
             ephemeralaccessrequests/status."
        ))
    } else {
        None
    };
    let unresolved = find_condition(request, "Resolved")
        .filter(|resolved| resolved.status == "False")
        .and_then(|resolved| resolved.message);
    json!({
        "name": name(request),
        "uid": text(request, "/metadata/uid"),
        "policy": policy,
        "subject": text(request, "/spec/subject/role"),
        "requestedBy": requested_by,
        "mine": mine,
        "justification": text(request, "/spec/justification"),
        "duration": text(request, "/status/resolvedAccess/grantedDuration")
            .or_else(|| text(request, "/spec/requestedDuration")),
        "bundle": bundle(request, policies, access_policies),
        "retained": request
            .pointer("/status/retainedMemberships")
            .cloned()
            .unwrap_or(json!([])),
        "alsoGivenBy": also_given_by(request, requests),
        // The operator changes the database before it records that here, and
        // may stop in between.
        "mayBeInEffect": phase == "Applying",
        "phase": phase,
        "state": state,
        "escalated": escalated,
        "created": text(request, "/metadata/creationTimestamp"),
        "approvalExpiresAt": text(request, "/status/approvalExpiresAt"),
        "activatedAt": text(request, "/status/activatedAt"),
        "expiresAt": text(request, "/status/expiresAt"),
        "endedAt": text(request, "/status/endedAt"),
        "decision": decision(request),
        "error": text(request, "/status/lastError").or(unresolved),
        "deleting": text(request, "/metadata/deletionTimestamp").is_some(),
        "refused": refused,
        "mayDelete": may_delete != Some(false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_plan() -> Value {
        json!({
            "metadata": {"name": "orders-plan-1", "uid": "u1"},
            "spec": {"policyRef": {"name": "orders"}},
            "status": {
                "phase": "Pending",
                "changeDigest": "sha256:aa",
                "conditions": [{"type": "Approved", "status": "False"}],
            },
        })
    }

    fn policy_with(spec: Value) -> Value {
        json!({"metadata": {"name": "orders", "generation": 2}, "spec": spec})
    }

    fn standing_of(plan: &Value, policy: Option<&Value>) -> &'static str {
        standing(plan, policy).0
    }

    #[test]
    fn only_a_manual_policy_that_applies_waits_for_a_person() {
        let plan = open_plan();
        let manual = policy_with(json!({"mode": "apply", "approval": "manual"}));
        assert_eq!(standing_of(&plan, Some(&manual)), "waiting");
        assert!(standing(&plan, Some(&manual)).1.contains("right away"));

        for mode in ["observe", "plan"] {
            let observes = policy_with(json!({"mode": mode, "approval": "manual"}));
            assert_eq!(standing_of(&plan, Some(&observes)), "preview");
        }
        // Without spec.approval, `apply` implies `auto`.
        let inferred = policy_with(json!({"mode": "apply"}));
        assert_eq!(standing_of(&plan, Some(&inferred)), "operator");
        assert_eq!(standing_of(&plan, None), "waiting");
    }

    #[test]
    fn approving_under_a_suspended_policy_does_not_promise_execution() {
        let suspended =
            policy_with(json!({"mode": "apply", "approval": "manual", "suspend": true}));
        let (state, effect) = standing(&open_plan(), Some(&suspended));
        assert_eq!(state, "waiting");
        assert!(effect.contains("nothing runs until it is resumed"));
    }

    #[test]
    fn a_candidate_plan_waits_whatever_the_parent_approves() {
        let mut plan = open_plan();
        plan["spec"]["origin"] = json!({"kind": "PostgresPolicyCandidate", "name": "orders-x"});
        let auto = policy_with(json!({"mode": "apply", "approval": "auto"}));
        let (state, effect) = standing(&plan, Some(&auto));
        assert_eq!(state, "waiting");
        assert!(effect.contains("runs nothing yet"), "{effect}");
    }

    #[test]
    fn a_decided_or_superseded_plan_is_past() {
        let manual = policy_with(json!({"mode": "apply", "approval": "manual"}));
        let mut decided = open_plan();
        decided["status"]["conditions"] = json!([{"type": "Approved", "status": "True"}]);
        decided["status"]["decidedBy"] = json!({"username": "ana"});
        assert_eq!(standing_of(&decided, Some(&manual)), "past");
        assert_eq!(
            decision_in_words(&decided).as_deref(),
            Some("already approved by ana")
        );

        let mut superseded = open_plan();
        superseded["status"]["phase"] = json!("Superseded");
        assert_eq!(standing_of(&superseded, Some(&manual)), "past");
    }

    #[test]
    fn a_denial_outranks_an_approval() {
        let both = json!({"status": {"conditions": [
            {"type": "Approved", "status": "True"},
            {"type": "Denied", "status": "True"},
        ]}});
        assert_eq!(decision(&both).expect("a decision")["verb"], "denied");
    }

    #[test]
    fn a_new_decision_replaces_the_undecided_entry_and_keeps_the_rest() {
        let object = json!({"status": {"conditions": [
            {"type": "Computed", "status": "True"},
            {"type": "Approved", "status": "False"},
        ]}});
        let conditions = conditions_with(&object, json!({"type": "Approved", "status": "True"}));
        assert_eq!(
            conditions,
            [
                json!({"type": "Computed", "status": "True"}),
                json!({"type": "Approved", "status": "True"}),
            ]
        );
    }

    #[test]
    fn changes_without_a_name_here_are_still_counted() {
        let plan = json!({"status": {"changeSummary": {
            "grants_revoked": 1, "grants_added": 2, "row_policies": 4, "total": 7,
        }}});
        let shown = changes(&plan);
        assert_eq!(
            shown[0],
            json!({"count": 1, "what": "grant revoked", "kind": "takes"})
        );
        assert_eq!(
            shown[1],
            json!({"count": 2, "what": "grants added", "kind": "gives"})
        );
        assert_eq!(
            shown[2],
            json!({"count": 4, "what": "other", "kind": "changes"})
        );
    }

    #[test]
    fn a_policy_is_only_called_unchanged_when_the_operator_says_so() {
        let mut policy = policy_with(json!({"mode": "apply"}));
        policy["status"] = json!({
            "observed_generation": 2,
            "conditions": [{"type": "Ready", "status": "True"}],
        });
        assert_eq!(policy_state(&policy).1, "Drift not known");
        policy["status"]["conditions"] = json!([
            {"type": "Ready", "status": "True"},
            {"type": "Drifted", "status": "False"},
        ]);
        assert_eq!(policy_state(&policy).0, "good");
        policy["metadata"]["generation"] = json!(3);
        assert_eq!(policy_state(&policy).1, "Reconciling a new version");
    }

    #[test]
    fn conditions_this_version_does_not_know_are_shown() {
        let policy = json!({"status": {"conditions": [
            {"type": "Ready", "status": "True"},
            {"type": "Conflict", "status": "False", "message": "no"},
            {"type": "SomethingNew", "status": "True", "message": "look here"},
        ]}});
        assert_eq!(
            notices(&policy),
            [json!({"type": "SomethingNew", "message": "look here"})]
        );
    }

    #[test]
    fn an_unentitled_requester_cannot_approve_their_own_request() {
        let object = json!({
            "metadata": {"name": "r"},
            "spec": {
                "accessPolicyRef": {"name": "incident"},
                "requestedBy": {"username": "ana"},
                "entitlement": "Unentitled",
            },
            "status": {"phase": "PendingApproval"},
        });
        assert_eq!(deciding_verb(&object), "approve-unentitled");
        let refused = |me, may| request(&object, &[], &[], &[], me, may, None)["refused"].clone();
        assert!(refused("ana", Some(true)).is_string());
        assert!(refused("ben", Some(true)).is_null());
        assert!(refused("ben", Some(false)).is_string());
    }

    fn resolved(name: &str, phase: &str, target: &str, inherit: bool) -> Value {
        json!({
            "metadata": {"name": name, "uid": format!("uid-{name}")},
            "spec": {"accessPolicyRef": {"name": "incident"}, "subject": {"role": "ben"}},
            "status": {"phase": phase, "resolvedAccess": {
                "targetPolicyUid": target,
                "targetDatabaseFingerprint": "sha256:db",
                "bundleHash": "sha256:bb",
                "memberships": [{"role": "editor", "member": "ben", "inherit": inherit}],
            }},
        })
    }

    #[test]
    fn access_may_work_before_the_request_is_active() {
        let shown = |phase| {
            let object = resolved("r", phase, "b", true);
            let shown = request(&object, &[], &[], &[], "ana", None, None);
            (shown["state"].clone(), shown["mayBeInEffect"].clone())
        };
        assert_eq!(shown("Pending"), (json!("starting"), json!(false)));
        assert_eq!(shown("Applying"), (json!("starting"), json!(true)));
        assert_eq!(shown("Active"), (json!("active"), json!(false)));
    }

    #[test]
    fn a_denied_request_never_looks_approved() {
        for phase in ["Pending", "PendingApproval", "Applying"] {
            let mut object = resolved("r", phase, "b", true);
            object["status"]["conditions"] = json!([{"type": "Denied", "status": "True"}]);
            let shown = request(&object, &[], &[], &[], "ana", None, None);
            assert_eq!(shown["state"], "denied", "{phase}");
        }
    }

    #[test]
    fn the_database_has_a_name_without_reading_its_policy() {
        let mut object = resolved("r", "Active", "b", true);
        object["status"]["resolvedAccess"]["accessPolicyUid"] = json!("incident-1");
        object["status"]["resolvedAccess"]["accessPolicyGeneration"] = json!(3);
        let database = |uid: &str, generation: i64| {
            let access = json!({
                "metadata": {"name": "incident", "uid": uid, "generation": generation},
                "spec": {"postgresPolicyRef": {"name": "billing"}},
            });
            let shown = request(&object, &[], &[access], &[], "ana", None, None);
            shown["bundle"]["database"].clone()
        };
        assert_eq!(database("incident-1", 3), "billing");
        // Another version may be about another database.
        assert!(database("incident-1", 4).is_null());
        assert!(database("incident-2", 3).is_null());
    }

    #[test]
    fn requests_for_different_bundles_do_not_look_the_same() {
        let named = |name: &str, uid: &str| json!({"metadata": {"name": name, "uid": uid}});
        // The policy that was resolved is gone, and another has its name.
        let policies = [named("orders", "new"), named("billing", "b")];
        let shown = |target, inherit| {
            let object = resolved("r", "PendingApproval", target, inherit);
            request(&object, &policies, &[], &[], "ana", None, None)["bundle"].clone()
        };
        assert_eq!(shown("b", true)["database"], "billing");
        assert!(shown("old", true)["database"].is_null());
        assert_ne!(shown("b", true), shown("old", true));
        assert_ne!(shown("b", true), shown("b", false));
        assert_eq!(shown("b", true)["fingerprint"], "sha256:db");
        assert_eq!(shown("b", true)["memberships"][0]["member"], "ben");
    }

    #[test]
    fn access_that_another_request_also_gives_is_named() {
        let requests = [
            resolved("mine", "Active", "a", true),
            resolved("same", "Active", "a", true),
            resolved("elsewhere", "Active", "b", true),
            resolved("over", "Ended", "a", true),
        ];
        let shown = request(&requests[0], &[], &[], &requests, "ana", None, None);
        assert_eq!(shown["alsoGivenBy"], json!(["same"]));
    }
}

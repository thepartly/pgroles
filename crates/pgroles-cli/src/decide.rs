//! Recording a decision on a plan or a temporary access request.
//!
//! The decision is a write to the object's status with the caller's own
//! credentials, so RBAC, the CRD rules and the admission policies judge it.
//! What is added here is that the caller decides what they saw: a decision
//! carries the UID and digest they were shown, and is only written to an object
//! that still has them.

use kube::Api;
use kube::api::{DynamicObject, Patch, PatchParams};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::candidate::string_at;
use crate::cluster::{Caller, Refused, SqlCheck, sha256_hex, whole};
use crate::ui::view;

/// How often a decision is tried again when the operator wrote the object
/// between reading and writing it.
pub(crate) const ATTEMPTS: usize = 5;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PlanDecision {
    pub approved: bool,
    #[serde(default)]
    pub message: String,
    /// The plan and the effects that were shown.
    pub uid: String,
    pub change_digest: String,
    /// The hash of the SQL that was shown, if there was any.
    #[serde(default)]
    pub sql_hash: Option<String>,
    /// The caller was told that not all of the SQL could be shown, or not
    /// checked, and decides all the same.
    #[serde(default)]
    pub without_sql: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequestDecision {
    pub approved: bool,
    #[serde(default)]
    pub message: String,
    /// The request and the access that were shown.
    pub uid: String,
    #[serde(default)]
    pub bundle_hash: Option<String>,
    #[serde(default)]
    pub duration: Option<String>,
    #[serde(default)]
    pub escalated: bool,
}

/// The condition that records a decision.
fn decision_condition(approved: bool, reasons: (&str, &str), message: &str) -> Value {
    let (kind, reason) = if approved {
        ("Approved", reasons.0)
    } else {
        ("Denied", reasons.1)
    };
    json!({
        "type": kind,
        "status": "True",
        "reason": reason,
        "message": message.trim(),
        "lastTransitionTime": jiff::Timestamp::now().to_string(),
    })
}

/// Read the object, check it against what was shown, and write the
/// decision. The write only succeeds on the version that was checked. Returns
/// who the decision was recorded as.
pub(crate) async fn write_decision(
    api: &Api<DynamicObject>,
    name: &str,
    user: &str,
    shown: Shown<'_>,
) -> Result<Option<String>, Refused> {
    let mut attempt = 1;
    loop {
        let object = whole(api.get(name).await?);
        let condition = shown.check(&object).await?;
        let patch = json!({
            "metadata": {"resourceVersion": object.pointer("/metadata/resourceVersion")},
            "status": {
                "conditions": view::conditions_with(&object, condition),
                "decidedBy": {"username": user},
            },
        });
        let written = api
            .patch_status(name, &PatchParams::default(), &Patch::Merge(&patch))
            .await;
        match written {
            Ok(written) => {
                let written = whole(written);
                return Ok(string_at(&written, "status.decidedBy.username"));
            }
            Err(kube::Error::Api(status)) if status.reason == "Conflict" && attempt < ATTEMPTS => {
                attempt += 1;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// A decision with what the caller saw when they made it.
pub(crate) enum Shown<'a> {
    Plan {
        caller: &'a Caller,
        namespace: &'a str,
        decision: &'a PlanDecision,
    },
    Request(&'a RequestDecision),
}

impl Shown<'_> {
    /// The condition to record, if the object is still what was shown and is
    /// still open.
    async fn check(&self, object: &Value) -> Result<Value, Refused> {
        match self {
            Self::Plan {
                caller,
                namespace,
                decision,
            } => {
                check_plan(object, decision)?;
                if decision.approved {
                    check_sql_was_seen(caller, namespace, object, decision).await?;
                }
                Ok(decision_condition(
                    decision.approved,
                    ("ApprovedByReviewer", "DeniedByReviewer"),
                    &decision.message,
                ))
            }
            Self::Request(decision) => {
                check_uid(object, &decision.uid)?;
                if let Some(why) = view::decision_in_words(object) {
                    return Err(Refused::changed(format!("This request is {why}.")));
                }
                let mut condition = decision_condition(
                    decision.approved,
                    ("ApprovedByAccessReview", "DeniedByAccessReview"),
                    &decision.message,
                );
                if decision.approved {
                    attest(object, decision, &mut condition)?;
                }
                Ok(condition)
            }
        }
    }
}

fn check_uid(object: &Value, uid: &str) -> Result<(), Refused> {
    if string_at(object, "metadata.uid").as_deref() != Some(uid) {
        return Err(Refused::changed(
            "This is no longer the object you looked at. Nothing was decided.",
        ));
    }
    Ok(())
}

fn check_plan(plan: &Value, decision: &PlanDecision) -> Result<(), Refused> {
    check_uid(plan, &decision.uid)?;
    if string_at(plan, "status.changeDigest").as_deref() != Some(&decision.change_digest) {
        return Err(Refused::changed(
            "The changes in this plan are not the ones you looked at. Nothing was decided.",
        ));
    }
    if view::is_scoped(plan) {
        return Err(Refused::changed(
            "This plan belongs to a temporary access request. Decide the request instead.",
        ));
    }
    if !view::is_open(plan) {
        let why = view::decision_in_words(plan).unwrap_or_else(|| {
            let phase = string_at(plan, "status.phase").unwrap_or_default();
            format!("now {}", phase.to_lowercase())
        });
        return Err(Refused::changed(format!("This plan is {why}.")));
    }
    Ok(())
}

/// An approval is of what the caller read. An altered preview is never that.
/// Without a full preview that can be checked, they must have said that they know.
async fn check_sql_was_seen(
    caller: &Caller,
    namespace: &str,
    plan: &Value,
    decision: &PlanDecision,
) -> Result<(), Refused> {
    match caller.sql(namespace, plan).await {
        Ok(found) if found.check == SqlCheck::Altered => Err(Refused::changed(
            "The stored SQL is not what the operator recorded for this plan, so it can't be \
             approved here.",
        )),
        // The preview and its recorded hash can both change under one digest,
        // so matching each other does not make them what the caller read.
        Ok(found)
            if decision
                .sql_hash
                .as_ref()
                .is_some_and(|shown| *shown != sha256_hex(&found.sql)) =>
        {
            Err(Refused::changed(
                "The SQL of this plan is not what you looked at. Nothing was decided.",
            ))
        }
        _ if decision.without_sql => Ok(()),
        Ok(_) if decision.sql_hash.is_none() => Err(Refused::changed(
            "The SQL of this plan was not shown. Nothing was decided.",
        )),
        Ok(found) if !found.complete => Err(Refused::changed(
            "Only the start of this plan's SQL could be shown. Nothing was decided.",
        )),
        Ok(found) if found.check == SqlCheck::Unknown => Err(Refused::changed(
            "The operator recorded no hash for this plan's SQL, so it could not be checked. \
             Nothing was decided.",
        )),
        Ok(_) => Ok(()),
        Err(refused) => Err(Refused::changed(format!(
            "The SQL of this plan could not be read: {}",
            refused.message
        ))),
    }
}

/// Bind an approval to the exact access, taken from what was shown rather than
/// from the object, so approving something else than what was shown is impossible.
fn attest(
    request: &Value,
    decision: &RequestDecision,
    condition: &mut Value,
) -> Result<(), Refused> {
    let resolved = |field: &str| string_at(request, &format!("status.resolvedAccess.{field}"));
    let hash = resolved("bundleHash")
        .ok_or_else(|| Refused::changed("The operator has not worked out this access yet."))?;
    if decision.bundle_hash.as_ref() != Some(&hash)
        || decision.duration != resolved("grantedDuration")
    {
        return Err(Refused::changed(
            "The access in this request is not what you looked at. Nothing was decided.",
        ));
    }
    let requirement = view::requirement(request);
    if (requirement.as_deref() == Some("Escalated")) != decision.escalated {
        return Err(Refused::changed(
            "This request needs a different approval than was shown. Nothing was decided.",
        ));
    }
    condition["bundleHash"] = json!(hash);
    condition["grantedDuration"] = json!(decision.duration);
    if let Some(requirement) = requirement {
        condition["approvalRequirement"] = json!(requirement);
    }
    Ok(())
}

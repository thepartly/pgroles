//! Ephemeral PostgreSQL membership access reconciliation.
//!
//! Durable database policy remains in `PostgresPolicy`. These controllers
//! resolve immutable, bounded membership bundles and apply only the scoped
//! membership edges while sharing the ordinary database locks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use kube::api::{DeleteParams, ListParams, Patch, PatchParams, PostParams};
use kube::runtime::controller::Action;
use kube::runtime::finalizer::{self, Event as FinalizerEvent};
use kube::{Api, Resource, ResourceExt};
use tracing::Instrument;

use crate::context::{ContextError, OperatorContext};
use crate::crd::{
    ChangeSummary, DatabaseIdentity, DecisionActor, ENTITLEMENT_DENIAL_ACTOR,
    EPHEMERAL_BUNDLE_ENCODING_V1, EphemeralAccessCondition, EphemeralAccessPolicy,
    EphemeralAccessPolicyStatus, EphemeralAccessRequest, EphemeralAccessRequestPhase,
    EphemeralAccessRequestStatus, EphemeralApprovalMode, EphemeralApprovalPolicy,
    EphemeralApprovalRequirement, EphemeralSubjectMode, LABEL_ACCESS_POLICY_UID, LABEL_POLICY,
    LABEL_TARGET_POLICY_UID, PlanOrigin, PlanPhase, PlanScope, PolicyCondition, PolicyPlanRef,
    PostgresPolicy, PostgresPolicyPlan, PostgresPolicyPlanSpec, PostgresPolicyPlanStatus,
    REASON_REQUESTER_NOT_ENTITLED, RequesterEntitlement, ResolvedEphemeralAccess,
    ResolvedEphemeralMembership, ScopedPlanOperation, UnentitledRequesterHandling,
};
use crate::k8s_names::LabelValue;
use crate::reconciler::ReconcileError;

const ACCESS_POLICY_FINALIZER: &str = "ephemeralaccesspolicy.pgroles.io/finalizer";
const ACCESS_REQUEST_FINALIZER: &str = "ephemeralaccessrequest.pgroles.io/finalizer";
const DEFAULT_CLUSTER_MAXIMUM: &str = "24h";
const DEFAULT_CLUSTER_PENDING_MAXIMUM: &str = "1h";
const RETRY_DELAY: Duration = Duration::from_secs(5);
const REASON_ESCALATED_APPROVAL_REQUIRED: &str = "EscalatedApprovalRequired";
/// One message for every entitlement denial. It must not say
/// whether the referenced policy exists: a requester without `use` could
/// otherwise enumerate policy names by reading their own rejections.
const ENTITLEMENT_DENIAL_MESSAGE: &str = "The requester does not hold the use verb on the referenced access policy, and the policy does not exist or does not accept such requests";

/// Delete every ephemeral access policy attached to a target policy.
///
/// Called from the target's finalizer so the target remains available while
/// access-policy and request finalizers perform scoped revocation.
pub(crate) async fn delete_access_policies_for_target(
    target: &PostgresPolicy,
    ctx: &OperatorContext,
) -> Result<usize, ReconcileError> {
    let namespace = target.namespace().ok_or(ReconcileError::NoNamespace)?;
    let access_policies: Api<EphemeralAccessPolicy> =
        Api::namespaced(ctx.kube_client.clone(), &namespace);
    let target_name = target.name_any();
    let attached: Vec<_> = access_policies
        .list(&ListParams::default())
        .await?
        .into_iter()
        .filter(|policy| policy.spec.postgres_policy_ref.name == target_name)
        .collect();

    for policy in &attached {
        if policy.meta().deletion_timestamp.is_none() {
            match access_policies
                .delete(&policy.name_any(), &DeleteParams::default())
                .await
            {
                Ok(_) => {}
                Err(kube::Error::Api(error)) if error.code == 404 => {}
                Err(error) => return Err(error.into()),
            }
        }
    }

    Ok(attached.len())
}

#[derive(Debug, thiserror::Error)]
pub enum EphemeralError {
    #[error("Kubernetes API error: {0}")]
    Kube(#[from] kube::Error),
    #[error("database/controller error: {0}")]
    Reconcile(#[from] ReconcileError),
    #[error("context error: {0}")]
    Context(#[from] Box<ContextError>),
    #[error("invalid ephemeral access resource: {0}")]
    Invalid(String),
    #[error("subject role {0} is not in the expanded target policy")]
    UndeclaredSubject(String),
    #[error("waiting for {0} request(s) to be revoked")]
    PendingCleanup(usize),
    #[error("ephemeral request index unavailable: {0}")]
    RequestIndexNotReady(#[from] crate::request_index::IndexNotReady),
}

pub async fn reconcile_access_policy(
    resource: Arc<EphemeralAccessPolicy>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, finalizer::Error<EphemeralError>> {
    let _metrics = ctx
        .observability
        .start_ephemeral_reconcile("access_policy", ctx.request_index.len());
    let namespace = resource
        .namespace()
        .unwrap_or_else(|| "default".to_string());
    let api: Api<EphemeralAccessPolicy> = Api::namespaced(ctx.kube_client.clone(), &namespace);
    let span = crate::telemetry::reconcile_span(&*resource);
    async {
        let result = finalizer::finalizer(&api, ACCESS_POLICY_FINALIZER, resource, |event| async {
            match event {
                FinalizerEvent::Apply(policy) => reconcile_access_policy_apply(&policy, &ctx).await,
                FinalizerEvent::Cleanup(policy) => {
                    reconcile_access_policy_cleanup(&policy, &ctx).await
                }
            }
        })
        .await;
        log_reconcile_end(&result);
        result
    }
    .instrument(span)
    .await
}

/// Record an ephemeral reconcile's outcome, and log its error if it failed.
///
/// Waiting for a lock or for requests to be revoked is normal operation.
fn log_reconcile_end(result: &Result<Action, finalizer::Error<EphemeralError>>) {
    match result {
        Ok(_) => crate::telemetry::record_outcome("success", "Reconciled"),
        Err(error) if is_lock_contention(error) => {
            crate::telemetry::record_outcome("contention", "LockContention");
            tracing::info!(%error, "reconcile deferred");
        }
        Err(error @ finalizer::Error::CleanupFailed(EphemeralError::PendingCleanup(_))) => {
            crate::telemetry::record_outcome("waiting", "PendingCleanup");
            tracing::info!(%error, "reconcile deferred");
        }
        Err(error) => {
            crate::telemetry::record_outcome("error", "ReconcileFailed");
            tracing::error!(%error, "reconcile failed");
        }
    }
}

fn is_lock_contention(error: &finalizer::Error<EphemeralError>) -> bool {
    matches!(
        error,
        finalizer::Error::ApplyFailed(EphemeralError::Reconcile(ReconcileError::LockContention(
            _,
            _
        ))) | finalizer::Error::CleanupFailed(EphemeralError::Reconcile(
            ReconcileError::LockContention(_, _)
        ))
    )
}

pub fn access_policy_error_policy(
    _resource: Arc<EphemeralAccessPolicy>,
    _error: &finalizer::Error<EphemeralError>,
    _ctx: Arc<OperatorContext>,
) -> Action {
    Action::requeue(RETRY_DELAY)
}

async fn reconcile_access_policy_apply(
    policy: &EphemeralAccessPolicy,
    ctx: &OperatorContext,
) -> Result<Action, EphemeralError> {
    let namespace = policy
        .namespace()
        .ok_or_else(|| EphemeralError::Invalid("resource has no namespace".to_string()))?;
    let maximum = match parse_duration(&policy.spec.maximum_duration) {
        Ok(duration) => duration,
        Err(error) => {
            return update_access_policy_failure(
                policy,
                ctx,
                "InvalidDuration",
                &error.to_string(),
            )
            .await;
        }
    };
    let cluster_maximum =
        cluster_duration("EPHEMERAL_ACCESS_MAXIMUM_DURATION", DEFAULT_CLUSTER_MAXIMUM)?;
    if maximum > cluster_maximum {
        return update_access_policy_failure(
            policy,
            ctx,
            "DurationExceedsClusterMaximum",
            &format!(
                "maximumDuration {} exceeds cluster maximum {}",
                policy.spec.maximum_duration,
                format_duration(cluster_maximum)
            ),
        )
        .await;
    }
    let pending_ttl = match parse_duration(&policy.spec.pending_request_ttl) {
        Ok(duration) => duration,
        Err(error) => {
            return update_access_policy_failure(
                policy,
                ctx,
                "InvalidDuration",
                &error.to_string(),
            )
            .await;
        }
    };
    let cluster_pending_maximum = cluster_duration(
        "EPHEMERAL_ACCESS_MAX_PENDING_TTL",
        DEFAULT_CLUSTER_PENDING_MAXIMUM,
    )?;
    if pending_ttl > cluster_pending_maximum {
        return update_access_policy_failure(
            policy,
            ctx,
            "DurationExceedsClusterMaximum",
            "pendingRequestTTL exceeds the cluster maximum",
        )
        .await;
    }
    if let Some(default_duration) = &policy.spec.default_duration {
        let default_duration = match parse_duration(default_duration) {
            Ok(duration) => duration,
            Err(error) => {
                return update_access_policy_failure(
                    policy,
                    ctx,
                    "InvalidDuration",
                    &error.to_string(),
                )
                .await;
            }
        };
        if default_duration > maximum {
            return update_access_policy_failure(
                policy,
                ctx,
                "InvalidDuration",
                "defaultDuration must not exceed maximumDuration",
            )
            .await;
        }
    }
    if policy.spec.memberships.is_empty() {
        return update_access_policy_failure(
            policy,
            ctx,
            "EmptyBundle",
            "at least one membership is required",
        )
        .await;
    }

    let policies: Api<PostgresPolicy> = Api::namespaced(ctx.kube_client.clone(), &namespace);
    let target = match policies.get(&policy.spec.postgres_policy_ref.name).await {
        Ok(target) => target,
        Err(kube::Error::Api(error)) if error.code == 404 => {
            return update_access_policy_failure(
                policy,
                ctx,
                "TargetNotFound",
                "referenced PostgresPolicy does not exist",
            )
            .await;
        }
        Err(error) => return Err(error.into()),
    };
    if target.spec.mode.never_executes() {
        return update_access_policy_failure(
            policy,
            ctx,
            "TargetNotApplyMode",
            "ephemeral access requires a PostgresPolicy in apply mode",
        )
        .await;
    }

    let expanded = pgroles_core::manifest::expand_manifest(&target.spec.to_policy_manifest())
        .map_err(ReconcileError::from)?;
    let roles: BTreeMap<_, _> = expanded
        .roles
        .iter()
        .map(|role| (role.name.as_str(), role))
        .collect();
    let mut resolved_roles = BTreeSet::new();
    for membership in &policy.spec.memberships {
        let Some(role) = roles.get(membership.role.as_str()) else {
            return update_access_policy_failure(
                policy,
                ctx,
                "RoleNotFound",
                &format!(
                    "role {} is not in the expanded target policy",
                    membership.role
                ),
            )
            .await;
        };
        if role.external {
            return update_access_policy_failure(
                policy,
                ctx,
                "ExternalTargetRole",
                &format!("role {} is externally managed", membership.role),
            )
            .await;
        }
        if !resolved_roles.insert(membership.role.clone()) {
            return update_access_policy_failure(
                policy,
                ctx,
                "DuplicateMembership",
                &format!("role {} appears more than once", membership.role),
            )
            .await;
        }
    }

    let mut status = policy.status.clone().unwrap_or_default();
    status.observed_generation = policy.metadata.generation;
    status.resolved_roles = resolved_roles.into_iter().collect();
    set_condition(
        &mut status.conditions,
        access_condition("Accepted", true, "Accepted", "Access policy is valid"),
    );
    set_condition(
        &mut status.conditions,
        access_condition("ResolvedRefs", true, "Resolved", "Target roles resolved"),
    );
    let suspended = policy.spec.suspend || target.spec.suspend;
    set_condition(
        &mut status.conditions,
        access_condition(
            "Suspended",
            suspended,
            if policy.spec.suspend {
                "AccessPolicySuspended"
            } else if target.spec.suspend {
                "TargetPolicySuspended"
            } else {
                "Active"
            },
            if suspended {
                "New ephemeral access activation is suspended"
            } else {
                "Ephemeral access activation is enabled"
            },
        ),
    );
    patch_access_policy_status(policy, ctx, &status).await?;
    Ok(Action::requeue(Duration::from_secs(300)))
}

async fn update_access_policy_failure(
    policy: &EphemeralAccessPolicy,
    ctx: &OperatorContext,
    reason: &str,
    message: &str,
) -> Result<Action, EphemeralError> {
    let mut status = policy.status.clone().unwrap_or_default();
    status.observed_generation = policy.metadata.generation;
    status.resolved_roles.clear();
    set_condition(
        &mut status.conditions,
        access_condition("Accepted", false, reason, message),
    );
    patch_access_policy_status(policy, ctx, &status).await?;
    Ok(Action::requeue(Duration::from_secs(60)))
}

async fn patch_access_policy_status(
    policy: &EphemeralAccessPolicy,
    ctx: &OperatorContext,
    status: &EphemeralAccessPolicyStatus,
) -> Result<(), kube::Error> {
    patch_access_policy_status_with_client(policy, &ctx.kube_client, status).await
}

async fn patch_access_policy_status_with_client(
    policy: &EphemeralAccessPolicy,
    client: &kube::Client,
    status: &EphemeralAccessPolicyStatus,
) -> Result<(), kube::Error> {
    let namespace = policy.namespace().unwrap_or_else(|| "default".to_string());
    let api: Api<EphemeralAccessPolicy> = Api::namespaced(client.clone(), &namespace);
    api.patch_status(
        &policy.name_any(),
        &PatchParams::apply("pgroles-operator"),
        &Patch::Merge(serde_json::json!({
            "metadata": { "resourceVersion": policy.resource_version() },
            "status": status,
        })),
    )
    .await?;
    Ok(())
}

async fn reconcile_access_policy_cleanup(
    policy: &EphemeralAccessPolicy,
    ctx: &OperatorContext,
) -> Result<Action, EphemeralError> {
    let namespace = policy
        .namespace()
        .ok_or_else(|| EphemeralError::Invalid("resource has no namespace".to_string()))?;
    let policy_uid = policy.uid().unwrap_or_default();
    let mut indexed = ctx
        .request_index
        .for_access_policy_name(&namespace, &policy.name_any())
        .await?;
    indexed.extend(
        ctx.request_index
            .for_access_policy_uid(&namespace, &policy_uid)
            .await?,
    );
    indexed.sort_by_key(|request| request.uid().unwrap_or_default());
    indexed.dedup_by_key(|request| request.uid().unwrap_or_default());
    ctx.observability
        .record_ephemeral_relevant_requests("access_policy_cleanup", indexed.len());
    let requests: Api<EphemeralAccessRequest> =
        Api::namespaced(ctx.kube_client.clone(), &namespace);
    let mut remaining = 0usize;
    for request in indexed {
        let resolved_match = request
            .status
            .as_ref()
            .and_then(|status| status.resolved_access.as_ref())
            .is_some_and(|resolved| resolved.access_policy_uid == policy_uid);
        let unresolved_match = request
            .status
            .as_ref()
            .and_then(|status| status.resolved_access.as_ref())
            .is_none()
            && request.spec.access_policy_ref.name == policy.name_any();
        if resolved_match || unresolved_match {
            remaining += 1;
            if request.meta().deletion_timestamp.is_none() {
                match requests
                    .delete(&request.name_any(), &DeleteParams::default())
                    .await
                {
                    Ok(_) => {}
                    Err(kube::Error::Api(error)) if error.code == 404 => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }
    if remaining > 0 {
        return Err(EphemeralError::PendingCleanup(remaining));
    }
    Ok(Action::await_change())
}

fn access_condition(
    condition_type: &str,
    status: bool,
    reason: &str,
    message: &str,
) -> EphemeralAccessCondition {
    EphemeralAccessCondition {
        condition_type: condition_type.to_string(),
        status: if status { "True" } else { "False" }.to_string(),
        reason: Some(reason.to_string()),
        message: Some(truncate_utf8(message, 2048)),
        last_transition_time: Some(crate::crd::now_rfc3339()),
        bundle_hash: None,
        granted_duration: None,
        approval_requirement: None,
    }
}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn set_condition(
    conditions: &mut Vec<EphemeralAccessCondition>,
    mut condition: EphemeralAccessCondition,
) {
    if let Some(existing) = conditions
        .iter()
        .find(|existing| existing.condition_type == condition.condition_type)
        && existing.status == condition.status
        && existing.reason == condition.reason
        && existing.message == condition.message
        && existing.bundle_hash == condition.bundle_hash
        && existing.granted_duration == condition.granted_duration
    {
        condition.last_transition_time = existing.last_transition_time.clone();
    }
    conditions.retain(|existing| existing.condition_type != condition.condition_type);
    conditions.push(condition);
}

pub(crate) fn parse_duration(value: &str) -> Result<Duration, EphemeralError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(EphemeralError::Invalid(
            "duration must not be empty".to_string(),
        ));
    }
    let mut total = 0u64;
    let mut number = String::new();
    for character in value.chars() {
        if character.is_ascii_digit() {
            number.push(character);
            continue;
        }
        let amount: u64 = number
            .parse()
            .map_err(|_| EphemeralError::Invalid(format!("invalid duration {value:?}")))?;
        number.clear();
        let multiplier = match character {
            'h' => 3600,
            'm' => 60,
            's' => 1,
            _ => {
                return Err(EphemeralError::Invalid(format!(
                    "invalid duration unit {character:?}"
                )));
            }
        };
        let seconds = amount
            .checked_mul(multiplier)
            .ok_or_else(|| EphemeralError::Invalid("duration is too large".to_string()))?;
        total = total
            .checked_add(seconds)
            .ok_or_else(|| EphemeralError::Invalid("duration is too large".to_string()))?;
    }
    if !number.is_empty() {
        return Err(EphemeralError::Invalid(format!(
            "duration {value:?} must end in s, m, or h"
        )));
    }
    if total == 0 {
        return Err(EphemeralError::Invalid(
            "duration must be greater than zero".to_string(),
        ));
    }
    Ok(Duration::from_secs(total))
}

fn cluster_duration(variable: &str, default: &str) -> Result<Duration, EphemeralError> {
    parse_duration(&std::env::var(variable).unwrap_or_else(|_| default.to_string()))
}

fn format_duration(duration: Duration) -> String {
    format!("{}s", duration.as_secs())
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn timestamp_from_epoch(seconds: u64) -> Result<String, EphemeralError> {
    let seconds = i64::try_from(seconds)
        .map_err(|_| EphemeralError::Invalid("timestamp exceeds the supported range".into()))?;
    jiff::Timestamp::from_second(seconds)
        .map(|timestamp| timestamp.to_string())
        .map_err(|error| EphemeralError::Invalid(format!("invalid timestamp: {error}")))
}

fn parse_timestamp(value: &str) -> Option<u64> {
    value
        .parse::<jiff::Timestamp>()
        .ok()
        .and_then(|timestamp| u64::try_from(timestamp.as_second()).ok())
}

pub async fn reconcile_access_request(
    resource: Arc<EphemeralAccessRequest>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, finalizer::Error<EphemeralError>> {
    let _metrics = ctx
        .observability
        .start_ephemeral_reconcile("access_request", ctx.request_index.len());
    let namespace = resource
        .namespace()
        .unwrap_or_else(|| "default".to_string());
    let api: Api<EphemeralAccessRequest> = Api::namespaced(ctx.kube_client.clone(), &namespace);
    let span = crate::telemetry::reconcile_span(&*resource);
    async {
        let result =
            finalizer::finalizer(&api, ACCESS_REQUEST_FINALIZER, resource, |event| async {
                match event {
                    FinalizerEvent::Apply(request) => {
                        match reconcile_access_request_apply(&request, &ctx).await {
                            Err(error @ EphemeralError::UndeclaredSubject(_)) => {
                                update_request_validation_error(&request, &ctx, &error.to_string())
                                    .await
                            }
                            Err(EphemeralError::Invalid(message)) => {
                                update_request_validation_error(&request, &ctx, &message).await
                            }
                            result => result,
                        }
                    }
                    FinalizerEvent::Cleanup(request) => {
                        reconcile_access_request_cleanup(&request, &ctx).await
                    }
                }
            })
            .await;
        log_reconcile_end(&result);
        result
    }
    .instrument(span)
    .await
}

pub fn access_request_error_policy(
    resource: Arc<EphemeralAccessRequest>,
    error: &finalizer::Error<EphemeralError>,
    _ctx: Arc<OperatorContext>,
) -> Action {
    if is_lock_contention(error) {
        let delay = ephemeral_lock_retry_delay();
        crate::telemetry::requeue_span(&*resource).in_scope(|| {
            tracing::debug!(
                delay_millis = delay.as_millis(),
                "requeuing ephemeral access after lock contention with jitter"
            );
        });
        return Action::requeue(delay);
    }
    Action::requeue(RETRY_DELAY)
}

fn ephemeral_lock_retry_delay() -> Duration {
    // A short, sub-second component prevents phase-locking with target policies
    // that reconcile on whole-second intervals without consuming a material
    // part of a short access grant's lifetime.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    Duration::from_millis(750 + u64::from(nanos % 2_251))
}

async fn reconcile_access_request_apply(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
) -> Result<Action, EphemeralError> {
    let mut status = request.status.clone().unwrap_or_default();

    if status.resolved_access.is_none() {
        if status.phase == EphemeralAccessRequestPhase::Cancelled {
            return Ok(Action::await_change());
        }
        // A denial needs no resolved bundle: the operator records one for an
        // unentitled requester, and an approver may deny before resolution.
        if let Some(denied) = decision_condition(&status, "Denied") {
            let entitlement_denial =
                denied.reason.as_deref() == Some(REASON_REQUESTER_NOT_ENTITLED);
            if status.phase != EphemeralAccessRequestPhase::Denied {
                transition_request(
                    request,
                    ctx,
                    &mut status,
                    EphemeralAccessRequestPhase::Denied,
                    "Denied",
                )
                .await?;
            }
            // Run here, not straight after the denial is written: this
            // reconcile is the one the watch delivers once the request cache
            // holds that denial.
            if entitlement_denial {
                prune_entitlement_denials(request, ctx).await?;
            }
            return Ok(Action::await_change());
        }
        let maximum = cluster_duration(
            "EPHEMERAL_ACCESS_MAX_PENDING_TTL",
            DEFAULT_CLUSTER_PENDING_MAXIMUM,
        )?;
        if let Some(created) = &request.metadata.creation_timestamp
            && now_epoch_secs().saturating_sub(created.0.as_second().max(0) as u64)
                >= maximum.as_secs()
        {
            return cancel_unresolved(
                request,
                ctx,
                &mut status,
                "ResolutionExpired",
                "The request exceeded the cluster pending limit before resolution",
            )
            .await;
        }
        // An unentitled request is decided from the policy's declared handling
        // alone, before any other validation and before any database work, so a
        // caller without `use` learns nothing about a policy that does not
        // accept them and costs no database connection.
        if is_unentitled(request) {
            let namespace = request
                .namespace()
                .ok_or_else(|| EphemeralError::Invalid("resource has no namespace".to_string()))?;
            let policies: Api<EphemeralAccessPolicy> =
                Api::namespaced(ctx.kube_client.clone(), &namespace);
            let policy = policies
                .get_opt(&request.spec.access_policy_ref.name)
                .await?;
            match unentitled_disposition(policy.as_ref().map(|policy| &policy.spec.approval)) {
                Disposition::Deny => return deny_unentitled(request, ctx, &mut status).await,
                Disposition::Proceed(_) => {
                    if !has_justification(request) {
                        return update_request_resolution_failure(
                            request,
                            ctx,
                            "InvalidRequest",
                            "justification is required for a request from an unentitled requester",
                        )
                        .await;
                    }
                }
            }
        }
        let Resolution {
            resolved,
            approval_deadline,
            approval,
            suspended,
        } = match resolve_request(request, ctx).await {
            Ok(resolution) => resolution,
            // The policy was deleted between the handling check above and this
            // read. Treat it as that check would have.
            Err(EphemeralError::Kube(kube::Error::Api(error)))
                if error.code == 404 && is_unentitled(request) =>
            {
                return deny_unentitled(request, ctx, &mut status).await;
            }
            Err(EphemeralError::Invalid(message)) => {
                return update_request_resolution_failure(request, ctx, "InvalidRequest", &message)
                    .await;
            }
            Err(error @ EphemeralError::UndeclaredSubject(_)) => {
                return update_request_resolution_failure(
                    request,
                    ctx,
                    "SubjectNotDeclared",
                    &error.to_string(),
                )
                .await;
            }
            Err(error) => return Err(error),
        };
        // Decided from the same policy read that produced the bundle, so the
        // recorded requirement and the resolved bundle cannot disagree.
        let requirement = match request_disposition(request.spec.entitlement, &approval) {
            Disposition::Deny => return deny_unentitled(request, ctx, &mut status).await,
            Disposition::Proceed(requirement) => requirement,
        };
        if suspended {
            return update_request_resolution_failure(
                request,
                ctx,
                "Suspended",
                "access policy or target PostgresPolicy is suspended",
            )
            .await;
        }
        // A retry does not pass through CREATE admission again. In particular,
        // a rejected Declared request must not become a new login lease.
        if resolved.subject_mode == EphemeralSubjectMode::ExistingLogin
            && previously_undeclared(request)
        {
            return cancel_unresolved(
                request,
                ctx,
                &mut status,
                "ResubmissionRequired",
                "Submit a fresh ExistingLogin request after a Declared subject rejection",
            )
            .await;
        }
        status.resolved_access = Some(resolved.clone());
        status.last_error = None;
        status.approval_expires_at = Some(timestamp_from_epoch(approval_deadline)?);
        status.approval_requirement = Some(requirement);
        status.phase = phase_after_resolution(requirement);
        set_condition(
            &mut status.conditions,
            access_condition(
                "Resolved",
                true,
                "AccessPolicyResolved",
                "Immutable access bundle resolved",
            ),
        );
        set_condition(
            &mut status.conditions,
            access_condition("Ready", true, "Resolved", "Request is ready to progress"),
        );
        if requirement == EphemeralApprovalRequirement::NotRequired {
            persist_activation_deadline(&mut status, &resolved)?;
        }
        let reason = resolution_reason(requirement);
        patch_request_index_labels(request, ctx, &resolved).await;
        let status = patch_request_status(request, ctx, &status).await?;
        audit_transition(request, ctx, None, &status, reason);
        publish_request_event_best_effort(request, ctx, &status, reason).await;
        return Ok(Action::requeue(Duration::ZERO));
    }

    let resolved = status
        .resolved_access
        .clone()
        .ok_or_else(|| EphemeralError::Invalid("resolved access disappeared".to_string()))?;
    if !resolved.has_valid_bundle_hash() {
        return Err(EphemeralError::Invalid(
            "resolved bundle hash does not match its canonical payload".to_string(),
        ));
    }

    if matches!(
        status.phase,
        EphemeralAccessRequestPhase::Ended
            | EphemeralAccessRequestPhase::Revoked
            | EphemeralAccessRequestPhase::Cancelled
            | EphemeralAccessRequestPhase::Denied
            | EphemeralAccessRequestPhase::ApprovalExpired
            | EphemeralAccessRequestPhase::Failed
    ) {
        return Ok(Action::await_change());
    }

    if decision_condition(&status, "Denied").is_some() {
        if status.phase == EphemeralAccessRequestPhase::Active
            || (status.phase == EphemeralAccessRequestPhase::Applying
                && request_has_scoped_activation_plan(&ctx.kube_client, request, &resolved, true)
                    .await?)
        {
            status.retained_memberships =
                apply_scoped_memberships(request, ctx, &resolved, ScopedPlanOperation::Revoke)
                    .await?;
            ctx.observability
                .record_ephemeral_retained_memberships(status.retained_memberships.len());
            status.ended_at = Some(crate::crd::now_rfc3339());
        }
        transition_request(
            request,
            ctx,
            &mut status,
            EphemeralAccessRequestPhase::Denied,
            "Denied",
        )
        .await?;
        return Ok(Action::await_change());
    }

    let requirement = snapshot_requirement(request, &status);
    let suspended = if matches!(
        status.phase,
        EphemeralAccessRequestPhase::PendingApproval | EphemeralAccessRequestPhase::Applying
    ) {
        let Resolution {
            resolved: current_resolved,
            approval,
            suspended,
            ..
        } = resolve_request(request, ctx).await?;
        let changed = current_resolved.access_policy_uid != resolved.access_policy_uid
            || current_resolved.target_policy_uid != resolved.target_policy_uid
            || current_resolved.compute_bundle_hash() != resolved.bundle_hash
            || current_resolved.granted_duration != resolved.granted_duration
            || requirement_changed(request.spec.entitlement, &approval, requirement);
        if changed || (suspended && status.phase == EphemeralAccessRequestPhase::Applying) {
            if status.phase == EphemeralAccessRequestPhase::Applying
                && request_has_scoped_activation_plan(&ctx.kube_client, request, &resolved, true)
                    .await?
            {
                status.retained_memberships =
                    apply_scoped_memberships(request, ctx, &resolved, ScopedPlanOperation::Revoke)
                        .await?;
                ctx.observability
                    .record_ephemeral_retained_memberships(status.retained_memberships.len());
                status.ended_at = Some(crate::crd::now_rfc3339());
            }
            transition_request(
                request,
                ctx,
                &mut status,
                EphemeralAccessRequestPhase::Cancelled,
                if changed {
                    "AccessPolicyChanged"
                } else {
                    "AccessPolicySuspended"
                },
            )
            .await?;
            return Ok(Action::await_change());
        }
        suspended
    } else {
        false
    };

    if status.phase == EphemeralAccessRequestPhase::PendingApproval {
        let approval_deadline = status
            .approval_expires_at
            .as_deref()
            .and_then(parse_timestamp)
            .ok_or_else(|| EphemeralError::Invalid("invalid approval deadline".to_string()))?;
        if now_epoch_secs() >= approval_deadline {
            transition_request(
                request,
                ctx,
                &mut status,
                EphemeralAccessRequestPhase::ApprovalExpired,
                "ApprovalExpired",
            )
            .await?;
            return Ok(Action::await_change());
        }
        if suspended {
            return Ok(Action::requeue(Duration::from_secs(
                approval_deadline
                    .saturating_sub(now_epoch_secs())
                    .min(RETRY_DELAY.as_secs())
                    .max(1),
            )));
        }
        if decision_condition(&status, "Approved").is_none() {
            return Ok(Action::requeue(Duration::from_secs(
                approval_deadline
                    .saturating_sub(now_epoch_secs())
                    .min(RETRY_DELAY.as_secs())
                    .max(1),
            )));
        }
        if requirement == EphemeralApprovalRequirement::NotRequired {
            return Err(EphemeralError::Invalid(
                "a request that needs no approval cannot be pending approval".to_string(),
            ));
        }
        verify_approval(request, &status, &resolved, requirement)?;
        persist_activation_deadline(&mut status, &resolved)?;
        transition_request(
            request,
            ctx,
            &mut status,
            EphemeralAccessRequestPhase::Applying,
            "ApprovedBundleApplying",
        )
        .await?;
        return Ok(Action::requeue(Duration::ZERO));
    }

    if status.phase == EphemeralAccessRequestPhase::Applying
        && requirement != EphemeralApprovalRequirement::NotRequired
    {
        verify_approval(request, &status, &resolved, requirement)?;
    }

    match status.phase {
        EphemeralAccessRequestPhase::Applying => {
            let expires_at = status
                .expires_at
                .as_deref()
                .and_then(parse_timestamp)
                .ok_or_else(|| EphemeralError::Invalid("invalid access expiry".to_string()))?;
            if expires_at <= now_epoch_secs() {
                ctx.observability
                    .record_ephemeral_expiry_lag(Duration::from_secs(
                        now_epoch_secs().saturating_sub(expires_at),
                    ));
                let activation_started =
                    request_has_scoped_activation_plan(&ctx.kube_client, request, &resolved, true)
                        .await?;
                if activation_started {
                    status.retained_memberships = apply_scoped_memberships(
                        request,
                        ctx,
                        &resolved,
                        ScopedPlanOperation::Revoke,
                    )
                    .await?;
                    status.ended_at = Some(crate::crd::now_rfc3339());
                }
                transition_request(
                    request,
                    ctx,
                    &mut status,
                    if activation_started {
                        EphemeralAccessRequestPhase::Ended
                    } else {
                        EphemeralAccessRequestPhase::Cancelled
                    },
                    if activation_started {
                        "ExpiredDuringActivation"
                    } else {
                        "ExpiredBeforeActivation"
                    },
                )
                .await?;
                return Ok(Action::await_change());
            }
            apply_scoped_memberships(request, ctx, &resolved, ScopedPlanOperation::Activate)
                .await?;
            set_condition(
                &mut status.conditions,
                access_condition(
                    "Applied",
                    true,
                    "MembershipsGranted",
                    "Ephemeral memberships are active",
                ),
            );
            transition_request(
                request,
                ctx,
                &mut status,
                EphemeralAccessRequestPhase::Active,
                "MembershipsGranted",
            )
            .await?;
            let expires_at = status
                .expires_at
                .as_deref()
                .and_then(parse_timestamp)
                .unwrap_or_else(now_epoch_secs);
            Ok(Action::requeue(Duration::from_secs(
                expires_at.saturating_sub(now_epoch_secs()).max(1),
            )))
        }
        EphemeralAccessRequestPhase::Active => {
            let expires_at = status
                .expires_at
                .as_deref()
                .and_then(parse_timestamp)
                .ok_or_else(|| EphemeralError::Invalid("invalid access expiry".to_string()))?;
            if now_epoch_secs() < expires_at {
                return Ok(Action::requeue(Duration::from_secs(
                    expires_at.saturating_sub(now_epoch_secs()).max(1),
                )));
            }
            transition_request(
                request,
                ctx,
                &mut status,
                EphemeralAccessRequestPhase::Revoking,
                "AccessExpired",
            )
            .await?;
            Ok(Action::requeue(Duration::ZERO))
        }
        EphemeralAccessRequestPhase::Revoking => {
            if let Some(expires_at) = status.expires_at.as_deref().and_then(parse_timestamp) {
                ctx.observability
                    .record_ephemeral_expiry_lag(Duration::from_secs(
                        now_epoch_secs().saturating_sub(expires_at),
                    ));
            }
            let retained =
                apply_scoped_memberships(request, ctx, &resolved, ScopedPlanOperation::Revoke)
                    .await?;
            status.retained_memberships = retained;
            ctx.observability
                .record_ephemeral_retained_memberships(status.retained_memberships.len());
            status.ended_at = Some(crate::crd::now_rfc3339());
            let reason = if status.retained_memberships.is_empty() {
                "MembershipsRevoked"
            } else {
                "MembershipBecamePermanent"
            };
            transition_request(
                request,
                ctx,
                &mut status,
                EphemeralAccessRequestPhase::Ended,
                reason,
            )
            .await?;
            Ok(Action::await_change())
        }
        _ => Ok(Action::requeue(RETRY_DELAY)),
    }
}

/// Stamp the resolved UIDs onto the request as labels, for server-side routing
/// and `kubectl` inspection.
///
/// Best-effort by design. These labels are never consulted for authorization or
/// ownership — every such decision reads the immutable UIDs in
/// `status.resolvedAccess`, and the index is keyed from that same status rather
/// than from the labels. Failing activation because a cosmetic patch was
/// rejected would make a convenience feature load-bearing, so a failure is
/// logged and the reconcile continues.
async fn patch_request_index_labels(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    resolved: &ResolvedEphemeralAccess,
) {
    let namespace = request.namespace().unwrap_or_else(|| "default".to_string());
    let api: Api<EphemeralAccessRequest> = Api::namespaced(ctx.kube_client.clone(), &namespace);
    let patched = api
        .patch(
            &request.name_any(),
            &PatchParams::apply("pgroles-operator"),
            &Patch::Merge(serde_json::json!({
                "metadata": {
                    "labels": {
                        (LABEL_ACCESS_POLICY_UID): resolved.access_policy_uid,
                        (LABEL_TARGET_POLICY_UID): resolved.target_policy_uid,
                    }
                }
            })),
        )
        .await;
    if let Err(error) = patched {
        tracing::warn!(
            %error,
            %namespace,
            request = %request.name_any(),
            "could not label request with resolved UIDs; routing falls back to the status index",
        );
    }
}

fn persist_activation_deadline(
    status: &mut EphemeralAccessRequestStatus,
    resolved: &ResolvedEphemeralAccess,
) -> Result<(), EphemeralError> {
    if status.activated_at.is_some() && status.expires_at.is_some() {
        return Ok(());
    }
    let now = now_epoch_secs();
    let duration = parse_duration(&resolved.granted_duration)?;
    let expiry = now.checked_add(duration.as_secs()).ok_or_else(|| {
        EphemeralError::Invalid("access expiry exceeds the supported range".to_string())
    })?;
    status.activated_at = Some(timestamp_from_epoch(now)?);
    status.expires_at = Some(timestamp_from_epoch(expiry)?);
    Ok(())
}

fn decision_condition<'a>(
    status: &'a EphemeralAccessRequestStatus,
    condition_type: &str,
) -> Option<&'a EphemeralAccessCondition> {
    status
        .conditions
        .iter()
        .find(|condition| condition.condition_type == condition_type && condition.status == "True")
}

/// One read of the access policy and its target, resolved for a request.
struct Resolution {
    resolved: ResolvedEphemeralAccess,
    /// Epoch seconds after which a pending approval is no longer actionable.
    approval_deadline: u64,
    /// The policy's approval handling, from the same read as `resolved`.
    approval: EphemeralApprovalPolicy,
    suspended: bool,
}

/// What the controller does with an unresolved request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disposition {
    /// Record `Denied=True` with reason `RequesterNotEntitled`.
    Deny,
    /// Resolve it and record this approval requirement.
    Proceed(EphemeralApprovalRequirement),
}

/// The only place the entitlement table lives.
///
/// An absent `entitlement` means no admission layer recorded one; such a
/// request is handled as entitled, which is what a cluster without the
/// admission profile has always done.
fn request_disposition(
    entitlement: Option<RequesterEntitlement>,
    approval: &EphemeralApprovalPolicy,
) -> Disposition {
    match entitlement {
        Some(RequesterEntitlement::Unentitled) => match approval.unentitled_requesters {
            UnentitledRequesterHandling::Reject => Disposition::Deny,
            UnentitledRequesterHandling::RequireApproval => {
                Disposition::Proceed(EphemeralApprovalRequirement::Escalated)
            }
        },
        Some(RequesterEntitlement::Entitled) | None => match approval.mode {
            EphemeralApprovalMode::Automatic => {
                Disposition::Proceed(EphemeralApprovalRequirement::NotRequired)
            }
            EphemeralApprovalMode::Required => {
                Disposition::Proceed(EphemeralApprovalRequirement::Standard)
            }
        },
    }
}

/// Disposition of an unentitled request from the policy's handling alone. A
/// missing policy is indistinguishable from one that does not accept them.
fn unentitled_disposition(approval: Option<&EphemeralApprovalPolicy>) -> Disposition {
    match approval {
        Some(approval) => request_disposition(Some(RequesterEntitlement::Unentitled), approval),
        None => Disposition::Deny,
    }
}

fn is_unentitled(request: &EphemeralAccessRequest) -> bool {
    request.spec.entitlement == Some(RequesterEntitlement::Unentitled)
}

fn has_justification(request: &EphemeralAccessRequest) -> bool {
    request
        .spec
        .justification
        .as_deref()
        .is_some_and(|justification| !justification.trim().is_empty())
}

/// Only a request that needs no approval may start applying at resolution.
fn phase_after_resolution(
    requirement: EphemeralApprovalRequirement,
) -> EphemeralAccessRequestPhase {
    match requirement {
        EphemeralApprovalRequirement::NotRequired => EphemeralAccessRequestPhase::Applying,
        EphemeralApprovalRequirement::Standard | EphemeralApprovalRequirement::Escalated => {
            EphemeralAccessRequestPhase::PendingApproval
        }
    }
}

fn resolution_reason(requirement: EphemeralApprovalRequirement) -> &'static str {
    match requirement {
        EphemeralApprovalRequirement::Escalated => REASON_ESCALATED_APPROVAL_REQUIRED,
        EphemeralApprovalRequirement::NotRequired | EphemeralApprovalRequirement::Standard => {
            "Resolved"
        }
    }
}

/// The approval requirement a resolved request was resolved under.
///
/// An unentitled request is always escalated, whatever status says: the CRD
/// refuses any other recorded value, and reading it this way keeps the
/// controller fail-closed if that rule is ever absent. A request resolved by a
/// controller that predates the field carries no requirement; for those the
/// requirement is inferred from the phase and decision, as it was then.
fn snapshot_requirement(
    request: &EphemeralAccessRequest,
    status: &EphemeralAccessRequestStatus,
) -> EphemeralApprovalRequirement {
    if is_unentitled(request) {
        return EphemeralApprovalRequirement::Escalated;
    }
    status.approval_requirement.unwrap_or_else(|| {
        if status.phase == EphemeralAccessRequestPhase::PendingApproval
            || decision_condition(status, "Approved").is_some()
            || decision_condition(status, "Denied").is_some()
        {
            EphemeralApprovalRequirement::Standard
        } else {
            EphemeralApprovalRequirement::NotRequired
        }
    })
}

/// Whether the policy now disposes of this request differently from the
/// requirement it was resolved under, including by no longer accepting it.
fn requirement_changed(
    entitlement: Option<RequesterEntitlement>,
    approval: &EphemeralApprovalPolicy,
    snapshot: EphemeralApprovalRequirement,
) -> bool {
    request_disposition(entitlement, approval) != Disposition::Proceed(snapshot)
}

/// Check the recorded approval for a request that needs one.
///
/// The approval must attest to the resolved bundle and duration. An escalated
/// request must also carry an approval that attests the escalation and was
/// recorded by someone other than its requester.
fn verify_approval(
    request: &EphemeralAccessRequest,
    status: &EphemeralAccessRequestStatus,
    resolved: &ResolvedEphemeralAccess,
    requirement: EphemeralApprovalRequirement,
) -> Result<(), EphemeralError> {
    let approved = decision_condition(status, "Approved").ok_or_else(|| {
        EphemeralError::Invalid(
            "a request that requires approval cannot apply without Approved=True".to_string(),
        )
    })?;
    if approved.bundle_hash.as_deref() != Some(resolved.bundle_hash.as_str())
        || approved.granted_duration.as_deref() != Some(resolved.granted_duration.as_str())
    {
        return Err(EphemeralError::Invalid(
            "approval does not attest to the resolved bundle hash and duration".to_string(),
        ));
    }
    if requirement == EphemeralApprovalRequirement::Escalated {
        if approved.approval_requirement != Some(EphemeralApprovalRequirement::Escalated) {
            return Err(EphemeralError::Invalid(
                "approval of an escalated request must attest approvalRequirement Escalated"
                    .to_string(),
            ));
        }
        if status
            .decided_by
            .as_ref()
            .is_none_or(|actor| actor.username == request.spec.requested_by.username)
        {
            return Err(EphemeralError::Invalid(
                "an escalated request must be approved by an identity other than its requester"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

/// Whether a request that is applying or active may contribute memberships.
///
/// This is the last gate before SQL. A request from an unentitled requester,
/// or one resolved as needing approval, contributes nothing unless it carries
/// an approval that passes [`verify_approval`] for its resolved bundle.
fn activation_is_approved(
    request: &EphemeralAccessRequest,
    status: &EphemeralAccessRequestStatus,
    resolved: &ResolvedEphemeralAccess,
) -> bool {
    let requirement = if is_unentitled(request) {
        Some(EphemeralApprovalRequirement::Escalated)
    } else {
        status.approval_requirement
    };
    match requirement {
        None | Some(EphemeralApprovalRequirement::NotRequired) => true,
        Some(requirement) => verify_approval(request, status, resolved, requirement).is_ok(),
    }
}

/// Record the operator's denial of an unentitled request.
///
/// The decision vocabulary is the plan lifecycle's: a terminal condition and
/// the actor that decided, written together. No bundle is resolved, so nothing
/// about the policy is disclosed.
fn mark_entitlement_denied(status: &mut EphemeralAccessRequestStatus, ended_at: String) {
    set_condition(
        &mut status.conditions,
        access_condition(
            "Denied",
            true,
            REASON_REQUESTER_NOT_ENTITLED,
            ENTITLEMENT_DENIAL_MESSAGE,
        ),
    );
    status.decided_by = Some(DecisionActor {
        username: ENTITLEMENT_DENIAL_ACTOR.to_string(),
        uid: None,
        groups: Vec::new(),
    });
    status.ended_at = Some(ended_at);
}

/// Deny an unentitled request in one status write, then audit it.
///
/// Every entitlement denial takes this path with the same reason and message,
/// whether the policy is missing or declines such requests.
async fn deny_unentitled(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    status: &mut EphemeralAccessRequestStatus,
) -> Result<Action, EphemeralError> {
    mark_entitlement_denied(status, crate::crd::now_rfc3339());
    transition_request(
        request,
        ctx,
        status,
        EphemeralAccessRequestPhase::Denied,
        REASON_REQUESTER_NOT_ENTITLED,
    )
    .await?;
    Ok(Action::await_change())
}

/// Delete entitlement denials beyond the retention bounds in this request's
/// namespace, reading the request cache.
async fn prune_entitlement_denials(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
) -> Result<(), EphemeralError> {
    let namespace = request.namespace().unwrap_or_else(|| "default".to_string());
    let cached = ctx.request_index.in_namespace(&namespace).await?;
    let evict = crate::request_retention::entitlement_denials_to_evict(
        &cached,
        ctx.entitlement_denial_retention,
    );
    if evict.is_empty() {
        return Ok(());
    }
    let api: Api<EphemeralAccessRequest> = Api::namespaced(ctx.kube_client.clone(), &namespace);
    for stale in evict {
        // Selection read the cache. Pinning the delete to that exact copy
        // makes the API server refuse when the request changed since (for
        // example, it gained the keep label); the next pass judges it afresh.
        let Some(params) = crate::request_retention::eviction_delete_params(&stale) else {
            continue;
        };
        match api.delete(&stale.name_any(), &params).await {
            Ok(_) => {}
            Err(kube::Error::Api(error)) if error.code == 404 || error.code == 409 => continue,
            Err(error) => return Err(error.into()),
        }
        ctx.observability.record_ephemeral_retention_deletion();
        tracing::info!(
            audit_event = "pgroles.ephemeral_access.retention",
            request_name = %stale.name_any(),
            request_uid = %stale.uid().unwrap_or_default(),
            requester = %stale.spec.requested_by.username,
            reason = REASON_REQUESTER_NOT_ENTITLED,
            "deleted an entitlement denial beyond the retention bound"
        );
    }
    Ok(())
}

async fn resolve_request(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
) -> Result<Resolution, EphemeralError> {
    let namespace = request
        .namespace()
        .ok_or_else(|| EphemeralError::Invalid("resource has no namespace".to_string()))?;
    let policies: Api<EphemeralAccessPolicy> = Api::namespaced(ctx.kube_client.clone(), &namespace);
    let policy = policies.get(&request.spec.access_policy_ref.name).await?;
    let accepted = policy.status.as_ref().is_some_and(|status| {
        status.observed_generation == policy.metadata.generation
            && ["Accepted", "ResolvedRefs"].iter().all(|condition_type| {
                status.conditions.iter().any(|condition| {
                    condition.condition_type == *condition_type && condition.status == "True"
                })
            })
    });
    if !accepted {
        return Err(EphemeralError::Invalid(
            "access policy current generation is not Accepted and Resolved".to_string(),
        ));
    }
    if policy.spec.justification.required
        && request
            .spec
            .justification
            .as_deref()
            .is_none_or(|justification| justification.trim().is_empty())
    {
        return Err(EphemeralError::Invalid(
            "justification is required".to_string(),
        ));
    }

    let target_api: Api<PostgresPolicy> = Api::namespaced(ctx.kube_client.clone(), &namespace);
    let target = target_api
        .get(&policy.spec.postgres_policy_ref.name)
        .await?;
    if target.spec.mode.never_executes() {
        return Err(EphemeralError::Invalid(
            "target PostgresPolicy must be in apply mode".to_string(),
        ));
    }
    let expanded_target =
        pgroles_core::manifest::expand_manifest(&target.spec.to_policy_manifest())
            .map_err(ReconcileError::from)?;
    let target_roles: BTreeMap<_, _> = expanded_target
        .roles
        .iter()
        .map(|role| (role.name.as_str(), role))
        .collect();
    let mut unique_memberships = BTreeSet::new();
    for membership in &policy.spec.memberships {
        let Some(role) = target_roles.get(membership.role.as_str()) else {
            return Err(EphemeralError::Invalid(format!(
                "access policy role {} is not in the current expanded target policy",
                membership.role
            )));
        };
        if role.external {
            return Err(EphemeralError::Invalid(format!(
                "access policy role {} is externally managed",
                membership.role
            )));
        }
        if !unique_memberships.insert(membership.role.as_str()) {
            return Err(EphemeralError::Invalid(format!(
                "access policy role {} appears more than once",
                membership.role
            )));
        }
    }
    let resolving_existing_login = request
        .status
        .as_ref()
        .and_then(|status| status.resolved_access.as_ref())
        .is_some_and(|resolved| resolved.subject_mode == EphemeralSubjectMode::ExistingLogin);
    // Allow an already resolved login to reach the bundle-change check when
    // switching back to Declared, so an in-flight activation can clean up.
    if policy.spec.subject_mode == EphemeralSubjectMode::Declared
        && !resolving_existing_login
        && !target_roles.contains_key(request.spec.subject.role.as_str())
    {
        return Err(EphemeralError::UndeclaredSubject(
            request.spec.subject.role.clone(),
        ));
    }
    let requested = match request
        .spec
        .requested_duration
        .as_ref()
        .or(policy.spec.default_duration.as_ref())
    {
        Some(duration) => parse_duration(duration)?,
        None => {
            return Err(EphemeralError::Invalid(
                "requestedDuration or defaultDuration is required".to_string(),
            ));
        }
    };
    if requested > parse_duration(&policy.spec.maximum_duration)? {
        return Err(EphemeralError::Invalid(
            "requested duration exceeds policy maximum".to_string(),
        ));
    }

    let target_database_fingerprint = ctx
        .resolve_database_target_fingerprint(&namespace, &target.spec.connection)
        .await
        .map_err(Box::new)?;
    let memberships = policy
        .spec
        .memberships
        .iter()
        .map(|membership| ResolvedEphemeralMembership {
            role: membership.role.clone(),
            member: request.spec.subject.role.clone(),
            inherit: membership.inherit,
        })
        .collect::<Vec<_>>();
    // Bind approvals to the database identity before recording a decision.
    // A disappeared login changes an existing snapshot, so cancellation and
    // cleanup must still be reachable on the second resolution.
    let subject_oid = if policy.spec.subject_mode == EphemeralSubjectMode::ExistingLogin {
        let pool = ctx
            .get_or_create_pool(&namespace, &target.spec.connection)
            .await
            .map_err(Box::new)?;
        let row = sqlx::query_as::<_, (i64, bool)>(
            "SELECT oid::bigint, rolcanlogin FROM pg_catalog.pg_roles WHERE rolname::text = $1",
        )
        .bind(&request.spec.subject.role)
        .fetch_optional(&pool)
        .await
        .map_err(ReconcileError::from)?;
        match row {
            Some((oid, true)) => Some(oid),
            _ if resolving_existing_login => None,
            None => {
                return Err(EphemeralError::Invalid(
                    "subject must already exist in PostgreSQL".into(),
                ));
            }
            _ => {
                return Err(EphemeralError::Invalid(
                    "subject must be an existing PostgreSQL login".into(),
                ));
            }
        }
    } else {
        None
    };
    let mut resolved = ResolvedEphemeralAccess {
        subject_oid,
        access_policy_uid: policy.uid().unwrap_or_default(),
        access_policy_generation: policy.metadata.generation.unwrap_or(0),
        target_policy_uid: target.uid().unwrap_or_default(),
        target_policy_generation: target.metadata.generation.unwrap_or(0),
        target_database_fingerprint,
        granted_duration: format_duration(requested),
        bundle_encoding: EPHEMERAL_BUNDLE_ENCODING_V1.to_string(),
        bundle_hash: String::new(),
        subject_mode: policy.spec.subject_mode,
        memberships,
    };
    resolved.bundle_hash = resolved.compute_bundle_hash();
    let pending_deadline = request
        .status
        .as_ref()
        .and_then(|status| status.approval_expires_at.as_deref())
        .and_then(parse_timestamp)
        .unwrap_or(now_epoch_secs() + parse_duration(&policy.spec.pending_request_ttl)?.as_secs());
    Ok(Resolution {
        resolved,
        approval_deadline: pending_deadline,
        approval: policy.spec.approval.clone(),
        suspended: policy.spec.suspend || target.spec.suspend,
    })
}

async fn patch_request_status(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    status: &EphemeralAccessRequestStatus,
) -> Result<EphemeralAccessRequestStatus, kube::Error> {
    let namespace = request.namespace().unwrap_or_else(|| "default".to_string());
    let api: Api<EphemeralAccessRequest> = Api::namespaced(ctx.kube_client.clone(), &namespace);
    let status_patch = request_status_patch_value(status);
    let stored = api
        .patch_status(
            &request.name_any(),
            &PatchParams::apply("pgroles-operator"),
            &Patch::Merge(serde_json::json!({
                "metadata": { "resourceVersion": request.resource_version() },
                "status": status_patch,
            })),
        )
        .await?;
    Ok(stored_status(stored, status))
}

/// The status the API server stored for a write, which is what audit records
/// and Events must describe.
///
/// Admission may change what was sent: the reference policy replaces
/// `decidedBy` with the authenticated writer, so the operator's reserved actor
/// name becomes its ServiceAccount. `sent` is used only if the response
/// carries no status at all.
fn stored_status(
    stored: EphemeralAccessRequest,
    sent: &EphemeralAccessRequestStatus,
) -> EphemeralAccessRequestStatus {
    stored.status.unwrap_or_else(|| sent.clone())
}

fn request_status_patch_value(status: &EphemeralAccessRequestStatus) -> serde_json::Value {
    let mut status_patch = serde_json::json!(status);
    // Merge Patch treats an omitted field as "leave unchanged". The status
    // schema omits None values for clean reads, so explicitly send null when a
    // successful reconcile clears a previously surfaced validation error.
    if status.last_error.is_none()
        && let Some(fields) = status_patch.as_object_mut()
    {
        fields.insert("lastError".to_string(), serde_json::Value::Null);
    }
    status_patch
}

async fn cancel_unresolved(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    status: &mut EphemeralAccessRequestStatus,
    reason: &str,
    message: &str,
) -> Result<Action, EphemeralError> {
    set_condition(
        &mut status.conditions,
        access_condition("Resolved", false, reason, message),
    );
    transition_request(
        request,
        ctx,
        status,
        EphemeralAccessRequestPhase::Cancelled,
        reason,
    )
    .await?;
    Ok(Action::await_change())
}

fn previously_undeclared(request: &EphemeralAccessRequest) -> bool {
    let Some(condition) = request.status.as_ref().and_then(|status| {
        status
            .conditions
            .iter()
            .find(|c| c.condition_type == "Resolved" && c.status == "False")
    }) else {
        return false;
    };
    match condition.reason.as_deref() {
        Some("SubjectNotDeclared") => true,
        // Older controllers used InvalidRequest for every resolution error.
        Some("InvalidRequest") => {
            let rejection = EphemeralError::UndeclaredSubject(request.spec.subject.role.clone());
            condition.message.as_deref() == Some(rejection.to_string().as_str())
        }
        _ => false,
    }
}

async fn update_request_resolution_failure(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    reason: &str,
    message: &str,
) -> Result<Action, EphemeralError> {
    let mut status = request.status.clone().unwrap_or_default();
    status.last_error = Some(truncate_utf8(message, 4096));
    // Keep the admission boundary across intermediate retries, including
    // the window before the new policy generation has been accepted.
    let reason = if previously_undeclared(request) {
        "SubjectNotDeclared"
    } else {
        reason
    };
    set_condition(
        &mut status.conditions,
        access_condition("Resolved", false, reason, message),
    );
    patch_request_status(request, ctx, &status).await?;
    Ok(Action::requeue(Duration::from_secs(60)))
}

async fn update_request_validation_error(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    message: &str,
) -> Result<Action, EphemeralError> {
    let mut status = request.status.clone().unwrap_or_default();
    status.last_error = Some(truncate_utf8(message, 4096));
    set_condition(
        &mut status.conditions,
        access_condition("Ready", false, "InvalidRequestState", message),
    );
    patch_request_status(request, ctx, &status).await?;
    Ok(Action::requeue(Duration::from_secs(60)))
}

async fn transition_request(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    status: &mut EphemeralAccessRequestStatus,
    phase: EphemeralAccessRequestPhase,
    reason: &str,
) -> Result<(), EphemeralError> {
    let previous = enter_phase(status, phase);
    // Audit what was stored, not what was sent: admission can rewrite it.
    *status = patch_request_status(request, ctx, status).await?;
    audit_transition(request, ctx, Some(previous), status, reason);
    publish_request_event_best_effort(request, ctx, status, reason).await;
    Ok(())
}

/// Move `status` into `phase`, returning the phase it left.
fn enter_phase(
    status: &mut EphemeralAccessRequestStatus,
    phase: EphemeralAccessRequestPhase,
) -> EphemeralAccessRequestPhase {
    let previous = status.phase;
    status.phase = phase;
    if !matches!(
        phase,
        EphemeralAccessRequestPhase::Active | EphemeralAccessRequestPhase::Applying
    ) {
        status.conditions.retain(|c| c.condition_type != CONFLICT);
    }
    status.last_error = None;
    set_condition(
        &mut status.conditions,
        access_condition(
            "Ready",
            true,
            &phase.to_string(),
            "Request lifecycle is progressing normally",
        ),
    );
    previous
}

fn audit_transition(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    previous: Option<EphemeralAccessRequestPhase>,
    status: &EphemeralAccessRequestStatus,
    reason: &str,
) {
    ctx.observability
        .record_ephemeral_transition(&status.phase.to_string(), reason);
    let resolved = status.resolved_access.as_ref();
    let decision = ["Approved", "Denied"]
        .into_iter()
        .find(|condition_type| decision_condition(status, condition_type).is_some())
        .unwrap_or("");
    let decided_by = status.decided_by.as_ref();
    tracing::info!(
        audit_event = "pgroles.ephemeral_access.lifecycle",
        request_name = %request.name_any(),
        request_uid = %request.uid().unwrap_or_default(),
        access_policy_uid = %resolved.map(|value| value.access_policy_uid.as_str()).unwrap_or(""),
        target_policy_uid = %resolved.map(|value| value.target_policy_uid.as_str()).unwrap_or(""),
        bundle_hash = %resolved.map(|value| value.bundle_hash.as_str()).unwrap_or(""),
        subject = %request.spec.subject.role,
        requester = %request.spec.requested_by.username,
        requester_uid = %request.spec.requested_by.uid.as_deref().unwrap_or(""),
        requester_groups = ?request.spec.requested_by.groups,
        entitlement = %request.spec.entitlement.map(|value| value.to_string()).unwrap_or_default(),
        approval_requirement = %status.approval_requirement.map(|value| value.to_string()).unwrap_or_default(),
        decision,
        decision_maker = %decided_by.map(|actor| actor.username.as_str()).unwrap_or(""),
        decision_maker_uid = %decided_by.and_then(|actor| actor.uid.as_deref()).unwrap_or(""),
        decision_maker_groups = ?decided_by.map(|actor| actor.groups.as_slice()).unwrap_or(&[]),
        previous_phase = %previous.map(|value| value.to_string()).unwrap_or_default(),
        phase = %status.phase,
        reason,
        activated_at = %status.activated_at.as_deref().unwrap_or(""),
        expires_at = %status.expires_at.as_deref().unwrap_or(""),
        ended_at = %status.ended_at.as_deref().unwrap_or(""),
        "ephemeral access lifecycle transition"
    );
}

async fn publish_request_event_best_effort(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    status: &EphemeralAccessRequestStatus,
    reason: &str,
) {
    let note = format!(
        "Request {} entered {} ({reason})",
        request.name_any(),
        status.phase
    );
    if let Err(error) = crate::events::publish_ephemeral_request_event(
        &ctx.event_recorder,
        request,
        status.phase,
        reason,
        note,
    )
    .await
    {
        tracing::warn!(request = %request.name_any(), %error, "failed to publish ephemeral access Event");
    }
}

async fn reconcile_access_request_cleanup(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
) -> Result<Action, EphemeralError> {
    if let Some(status) = request.status.as_ref()
        && let Some(resolved) = status.resolved_access.as_ref()
        && matches!(
            status.phase,
            EphemeralAccessRequestPhase::Applying
                | EphemeralAccessRequestPhase::Active
                | EphemeralAccessRequestPhase::Revoking
        )
    {
        if !resolved.has_valid_bundle_hash() {
            return Err(EphemeralError::Invalid(
                "refusing finalizer cleanup for a non-canonical resolved bundle".to_string(),
            ));
        }
        let activation_started =
            request_has_scoped_activation_plan(&ctx.kube_client, request, resolved, true).await?;
        let retained = if activation_started {
            apply_scoped_memberships(request, ctx, resolved, ScopedPlanOperation::Revoke).await?
        } else {
            tracing::warn!(
                request = %request.name_any(),
                request_uid = %request.uid().unwrap_or_default(),
                "request cleanup skipped SQL because no request-owned activation plan exists"
            );
            Vec::new()
        };
        ctx.observability
            .record_ephemeral_retained_memberships(retained.len());
        let mut ended = status.clone();
        ended.phase = EphemeralAccessRequestPhase::Revoked;
        ended.ended_at = Some(crate::crd::now_rfc3339());
        ended.retained_memberships = retained;
        // Deletion is the initial early-revocation API. This phase is emitted
        // to the durable audit stream but deliberately is not persisted to an
        // object whose finalizer is about to be removed.
        audit_transition(request, ctx, Some(status.phase), &ended, "RequestDeleted");
        publish_request_event_best_effort(request, ctx, &ended, "RequestDeleted").await;
    }
    Ok(Action::await_change())
}

type MembershipKey = (String, String);

fn membership_key(membership: &ResolvedEphemeralMembership) -> MembershipKey {
    (membership.role.clone(), membership.member.clone())
}

fn graph_membership_key(membership: &pgroles_core::model::MembershipEdge) -> MembershipKey {
    (membership.role.clone(), membership.member.clone())
}

/// An external login can disappear or be replaced independently of pgroles.
/// Preserve its live edge during ordinary reconciliation, but leave all
/// writes for that edge to the request controller.
pub(crate) fn retain_live_unmanaged_memberships(
    desired: &mut pgroles_core::model::RoleGraph,
    current: &pgroles_core::model::RoleGraph,
    overlays: &BTreeSet<pgroles_core::model::MembershipEdge>,
) -> MembershipConflicts {
    let mut conflicts = MembershipConflicts::default();
    if overlays.is_empty() {
        return conflicts;
    }
    let live: BTreeMap<_, _> = current
        .memberships
        .iter()
        .map(|edge| ((edge.role.as_str(), edge.member.as_str()), edge))
        .collect();
    for edge in overlays {
        if !desired.memberships.contains(edge) {
            continue;
        }
        match live.get(&(edge.role.as_str(), edge.member.as_str())) {
            None => {
                desired.memberships.remove(edge);
            }
            Some(actual) if *actual != edge => {
                conflicts.0.insert(graph_membership_key(edge), format!(
                    "ExistingLogin membership {} -> {} conflicts with approved options: expected ADMIN {}, INHERIT {}; found ADMIN {}, INHERIT {}",
                    edge.member, edge.role, edge.admin, edge.inherit, actual.admin, actual.inherit
                ));
            }
            Some(_) => {}
        }
    }
    conflicts
}

const CONFLICT: &str = "EphemeralMembershipConflict";

#[derive(Default)]
pub(crate) struct MembershipConflicts(BTreeMap<MembershipKey, String>);

impl MembershipConflicts {
    // Keep the real catalog graph for authority checks. Omitting just the
    // desired edge would schedule a revoke in authoritative mode.
    pub(crate) fn exclude_changes(&self, changes: &mut Vec<pgroles_core::diff::Change>) {
        use pgroles_core::diff::Change;
        if self.0.is_empty() {
            return;
        }
        changes.retain(|change| match change {
            Change::AddMember { role, member, .. }
            | Change::RemoveMember { role, member, .. }
            | Change::UpdateMemberOptions { role, member, .. } => {
                !self.0.contains_key(&(role.clone(), member.clone()))
            }
            _ => true,
        });
    }

    pub(crate) fn needs_update(&self, conditions: &[PolicyCondition]) -> bool {
        conditions
            .iter()
            .find(|c| c.condition_type == CONFLICT)
            .and_then(|c| c.message.as_ref())
            != self.0.values().next()
    }

    pub(crate) fn report(&self, conditions: &mut Vec<PolicyCondition>) {
        if let Some(message) = self.0.values().next() {
            crate::crd::set_condition_in(
                conditions,
                PolicyCondition {
                    condition_type: CONFLICT.into(),
                    status: "True".into(),
                    reason: Some("OptionsMismatch".into()),
                    message: Some(message.clone()),
                    last_transition_time: Some(crate::crd::now_rfc3339()),
                },
            );
        } else {
            conditions.retain(|c| c.condition_type != CONFLICT);
        }
    }

    pub(crate) async fn report_requests(&self, ctx: &OperatorContext, overlay: &EphemeralOverlay) {
        for (request, keys) in &overlay.owners {
            let Some(status) = request.status.as_ref() else {
                continue;
            };
            let message = keys.iter().find_map(|key| self.0.get(key));
            let previous = status
                .conditions
                .iter()
                .find(|c| c.condition_type == CONFLICT);
            if previous.and_then(|c| c.message.as_ref()) == message {
                continue;
            }
            let mut status = status.clone();
            if let Some(message) = message {
                set_condition(
                    &mut status.conditions,
                    access_condition(CONFLICT, true, "OptionsMismatch", message),
                );
            } else {
                status.conditions.retain(|c| c.condition_type != CONFLICT);
            }
            if let Err(error) = patch_request_status(request, ctx, &status).await {
                tracing::warn!(request = %request.name_any(), %error, "failed to report ephemeral membership conflict");
            }
        }
    }
}

#[derive(Default)]
pub struct EphemeralOverlay {
    owners: Vec<(EphemeralAccessRequest, Vec<MembershipKey>)>,
    pub additional_roles: BTreeSet<String>,
    pub existing_logins: BTreeSet<pgroles_core::model::MembershipEdge>,
}

/// Merge currently owned ephemeral edges into an ordinary policy's desired
/// graph. Callers must hold both the in-process and PostgreSQL advisory locks.
#[tracing::instrument(name = "compose_ephemeral_access", skip_all)]
pub async fn compose_effective_graph(
    ctx: &OperatorContext,
    pool: &sqlx::PgPool,
    policy: &PostgresPolicy,
    desired: &mut pgroles_core::model::RoleGraph,
) -> Result<EphemeralOverlay, ReconcileError> {
    let namespace = policy.namespace().ok_or(ReconcileError::NoNamespace)?;
    // An absent UID must not degrade to an empty-string lookup key. That key
    // matches nothing, so the overlay would come back empty and authoritative
    // reconciliation would revoke every active ephemeral membership as drift.
    // A persisted object always carries a UID, so failing here is strictly
    // better than silently composing an incomplete graph.
    let policy_uid = policy.uid().ok_or_else(|| {
        ReconcileError::InvalidSpec(
            "target policy has no metadata.uid; refusing to compose an ephemeral overlay that \
             could not be scoped to it"
                .to_string(),
        )
    })?;
    let indexed = ctx
        .request_index
        .for_target_policy_uid(&namespace, &policy_uid)
        .await?;
    ctx.observability
        .record_ephemeral_relevant_requests("effective_graph", indexed.len());
    let requests: Vec<_> = indexed
        .iter()
        .map(|request| request.as_ref().clone())
        .collect();
    let scoped_plans = list_scoped_plans(&ctx.kube_client, &namespace, &policy.name_any()).await?;
    let target_database_fingerprint = ctx
        .resolve_database_target_fingerprint(&namespace, &policy.spec.connection)
        .await
        .map_err(Box::new)?;
    compose_effective_graph_from_resources(
        ctx,
        pool,
        policy,
        desired,
        &requests,
        &scoped_plans,
        &target_database_fingerprint,
    )
    .await
}

async fn compose_effective_graph_from_resources(
    ctx: &OperatorContext,
    pool: &sqlx::PgPool,
    policy: &PostgresPolicy,
    desired: &mut pgroles_core::model::RoleGraph,
    requests: &[EphemeralAccessRequest],
    scoped_plans: &[PostgresPolicyPlan],
    target_database_fingerprint: &str,
) -> Result<EphemeralOverlay, ReconcileError> {
    let policy_uid = policy.uid().unwrap_or_default();
    let mut overlay = EphemeralOverlay::default();
    let mut overlays: BTreeMap<MembershipKey, pgroles_core::model::MembershipEdge> =
        BTreeMap::new();

    // The immutable bundle records the name at approval. Only the OID
    // follows a rename and distinguishes a replacement with the old name.
    let oids: Vec<_> = requests
        .iter()
        .filter_map(|request| request.status.as_ref())
        .filter(|status| {
            matches!(
                status.phase,
                EphemeralAccessRequestPhase::Applying | EphemeralAccessRequestPhase::Active
            )
        })
        .filter_map(|status| status.resolved_access.as_ref()?.subject_oid)
        .collect();
    let names: BTreeMap<i64, String> = if oids.is_empty() {
        BTreeMap::new()
    } else {
        sqlx::query_as::<_, (i64, String)>(
            "SELECT oid::bigint, rolname::text FROM pg_catalog.pg_roles WHERE oid::bigint = ANY($1)",
        )
        .bind(&oids)
        .fetch_all(pool)
        .await?
        .into_iter()
        .collect()
    };

    for request in requests {
        let Some(status) = request.status.as_ref() else {
            continue;
        };
        if !matches!(
            status.phase,
            EphemeralAccessRequestPhase::Applying | EphemeralAccessRequestPhase::Active
        ) {
            continue;
        }
        let Some(resolved) = status.resolved_access.as_ref() else {
            continue;
        };
        // Status is mutable control-plane data; a request-owned activation
        // plan is the durable provenance anchor proving the operator began
        // this exact bundle for this request UID. Require it for both Applying
        // and Active so a forged phase/snapshot can never enter the graph.
        if !scoped_plans
            .iter()
            .any(|plan| plan_authorizes_activation(plan, request, resolved, true))
        {
            continue;
        }
        if resolved.target_policy_uid != policy_uid || !resolved.has_valid_bundle_hash() {
            continue;
        }
        if resolved.target_database_fingerprint != target_database_fingerprint {
            return Err(ReconcileError::InvalidSpec(format!(
                "active ephemeral request {} ({}) targets a different resolved database; restore the original target before reconciliation",
                request.name_any(),
                request.uid().unwrap_or_default(),
            )));
        }
        let mut memberships = resolved.memberships.clone();
        if let Some(oid) = resolved.subject_oid {
            let Some(name) = names.get(&oid) else {
                overlay.owners.push((request.clone(), Vec::new()));
                continue;
            };
            for membership in &mut memberships {
                membership.member.clone_from(name);
            }
        }
        let mut owned = Vec::new();
        for membership in &memberships {
            let missing_granted_role = !desired.roles.contains_key(&membership.role);
            let declared_subject = desired.roles.contains_key(&membership.member);
            let retiring_subject = policy
                .spec
                .retirements
                .iter()
                .any(|retirement| retirement.role == membership.member);
            let missing_subject = retiring_subject
                || (!declared_subject && resolved.subject_mode == EphemeralSubjectMode::Declared);
            if missing_granted_role || missing_subject {
                let relationship = match (missing_granted_role, missing_subject) {
                    (true, true) => "granted role and subject",
                    (true, false) => "granted role",
                    (false, true) => "subject",
                    (false, false) => unreachable!(),
                };
                ctx.observability.record_ephemeral_role_retirement_blocked();
                set_role_retirement_blocked(
                    &ctx.kube_client,
                    request,
                    resolved,
                    membership,
                    relationship,
                )
                .await?;
                return Err(ReconcileError::InvalidSpec(format!(
                    "active ephemeral request {} ({}) blocks removal of {}: membership {} -> {}",
                    request.name_any(),
                    request.uid().unwrap_or_default(),
                    relationship,
                    membership.member,
                    membership.role
                )));
            }
            overlay.additional_roles.insert(membership.role.clone());
            // Membership inspection starts from the granted role. Adding an
            // undeclared login to the role scope would also inspect its ACLs
            // and lifecycle, which this grant does not manage.
            if declared_subject {
                overlay.additional_roles.insert(membership.member.clone());
            }
            let edge = pgroles_core::model::MembershipEdge {
                role: membership.role.clone(),
                member: membership.member.clone(),
                inherit: membership.inherit,
                admin: false,
            };
            let key = membership_key(membership);
            if let Some(durable) = desired
                .memberships
                .iter()
                .find(|candidate| graph_membership_key(candidate) == key)
            {
                if durable.inherit != edge.inherit || durable.admin {
                    tracing::warn!(
                        role = %edge.role,
                        member = %edge.member,
                        "durable membership now owns an ephemeral key with different options"
                    );
                }
                continue;
            }
            if let Some(existing) = overlays.get(&key)
                && existing != &edge
            {
                return Err(ReconcileError::InvalidSpec(format!(
                    "active ephemeral requests conflict on membership {} -> {}",
                    edge.member, edge.role
                )));
            }
            if resolved.subject_mode == EphemeralSubjectMode::ExistingLogin {
                owned.push(key.clone());
                overlay.existing_logins.insert(edge.clone());
            }
            overlays.insert(key, edge);
        }
        if resolved.subject_mode == EphemeralSubjectMode::ExistingLogin {
            overlay.owners.push((request.clone(), owned));
        }
    }
    clear_role_retirement_blocked(&ctx.kube_client, policy).await?;
    desired.memberships.extend(overlays.into_values());
    Ok(overlay)
}

async fn list_scoped_plans(
    client: &kube::Client,
    namespace: &str,
    target_policy_name: &str,
) -> Result<Vec<PostgresPolicyPlan>, kube::Error> {
    let plans: Api<PostgresPolicyPlan> = Api::namespaced(client.clone(), namespace);
    let label_value = LabelValue::sanitize(target_policy_name).into_string();
    Ok(plans
        .list(&ListParams::default().labels(&format!("{LABEL_POLICY}={label_value}")))
        .await?
        .items)
}

async fn set_role_retirement_blocked(
    client: &kube::Client,
    request: &EphemeralAccessRequest,
    resolved: &ResolvedEphemeralAccess,
    membership: &ResolvedEphemeralMembership,
    relationship: &str,
) -> Result<(), kube::Error> {
    let namespace = request.namespace().unwrap_or_else(|| "default".to_string());
    let policies: Api<EphemeralAccessPolicy> = Api::namespaced(client.clone(), &namespace);
    let Ok(policy) = policies.get(&request.spec.access_policy_ref.name).await else {
        return Ok(());
    };
    if policy.uid().as_deref() != Some(resolved.access_policy_uid.as_str()) {
        return Ok(());
    }
    let mut status = policy.status.clone().unwrap_or_default();
    let previous = status.conditions.clone();
    set_condition(
        &mut status.conditions,
        access_condition(
            "RoleRetirementBlocked",
            true,
            "ActiveRequest",
            &format!(
                "request {} ({}) references {} as {}; membership {} -> {}",
                request.name_any(),
                request.uid().unwrap_or_default(),
                if relationship == "subject" {
                    &membership.member
                } else {
                    &membership.role
                },
                relationship,
                membership.member,
                membership.role
            ),
        ),
    );
    if status.conditions != previous {
        patch_access_policy_status_with_client(&policy, client, &status).await?;
    }
    Ok(())
}

async fn clear_role_retirement_blocked(
    client: &kube::Client,
    target: &PostgresPolicy,
) -> Result<(), kube::Error> {
    let namespace = target.namespace().unwrap_or_else(|| "default".to_string());
    let policies: Api<EphemeralAccessPolicy> = Api::namespaced(client.clone(), &namespace);
    for policy in policies.list(&ListParams::default()).await? {
        if policy.spec.postgres_policy_ref.name != target.name_any() {
            continue;
        }
        let Some(existing_status) = policy.status.as_ref() else {
            continue;
        };
        if !existing_status
            .conditions
            .iter()
            .any(|condition| condition.condition_type == "RoleRetirementBlocked")
        {
            continue;
        }
        let mut status = existing_status.clone();
        let previous = status.conditions.clone();
        set_condition(
            &mut status.conditions,
            access_condition(
                "RoleRetirementBlocked",
                false,
                "NoBlockingRequests",
                "No active request blocks role retirement",
            ),
        );
        if status.conditions != previous {
            patch_access_policy_status_with_client(&policy, client, &status).await?;
        }
    }
    Ok(())
}

async fn apply_scoped_memberships(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    resolved: &ResolvedEphemeralAccess,
    operation: ScopedPlanOperation,
) -> Result<Vec<ResolvedEphemeralMembership>, EphemeralError> {
    if !resolved.has_valid_bundle_hash() {
        return Err(EphemeralError::Invalid(
            "resolved bundle hash does not match its canonical payload".to_string(),
        ));
    }
    if operation == ScopedPlanOperation::Revoke
        && !request_has_scoped_activation_plan(&ctx.kube_client, request, resolved, true).await?
    {
        return Err(EphemeralError::Invalid(
            "refusing scoped revocation without a matching request-owned activation plan"
                .to_string(),
        ));
    }
    let namespace = request
        .namespace()
        .ok_or_else(|| EphemeralError::Invalid("resource has no namespace".to_string()))?;
    let access_policies: Api<EphemeralAccessPolicy> =
        Api::namespaced(ctx.kube_client.clone(), &namespace);
    let access_policy = access_policies
        .get(&request.spec.access_policy_ref.name)
        .await?;
    if access_policy.uid().as_deref() != Some(resolved.access_policy_uid.as_str()) {
        return Err(EphemeralError::Invalid(
            "access policy UID no longer matches resolved access".to_string(),
        ));
    }
    let policies: Api<PostgresPolicy> = Api::namespaced(ctx.kube_client.clone(), &namespace);
    let target = policies
        .get(&access_policy.spec.postgres_policy_ref.name)
        .await?;
    if target.uid().as_deref() != Some(resolved.target_policy_uid.as_str()) {
        return Err(EphemeralError::Invalid(
            "target policy UID no longer matches resolved access".to_string(),
        ));
    }
    let target_database_fingerprint = ctx
        .resolve_database_target_fingerprint(&namespace, &target.spec.connection)
        .await
        .map_err(Box::new)?;
    if target_database_fingerprint != resolved.target_database_fingerprint {
        return Err(EphemeralError::Invalid(
            "target database changed after request resolution; restore the original host, port, and database before activation or revocation"
                .to_string(),
        ));
    }
    let identity = DatabaseIdentity::from_connection(&namespace, &target.spec.connection);
    let pool = ctx
        .get_or_create_pool(&namespace, &target.spec.connection)
        .await
        .map_err(Box::new)?;
    let _database_lock = ctx
        .try_lock_database(identity.as_str())
        .await
        .ok_or_else(|| {
            ReconcileError::LockContention(
                identity.as_str().to_string(),
                "in-process lock held by another reconcile".to_string(),
            )
        })?;
    let mut advisory_lock = crate::advisory::try_acquire(&pool, identity.as_str())
        .await
        .map_err(ReconcileError::from)?
        .acquired()
        .ok_or_else(|| {
            ReconcileError::LockContention(
                identity.as_str().to_string(),
                "PostgreSQL advisory lock held by another reconcile".to_string(),
            )
        })?;

    let result = apply_scoped_memberships_under_lock(
        request,
        ctx,
        resolved,
        operation,
        &target,
        ScopedDatabase {
            pool: &pool,
            lock: &mut advisory_lock,
            lock_identity: identity.as_str(),
            target_fingerprint: &target_database_fingerprint,
        },
    )
    .await;
    advisory_lock.release().await;
    result
}

struct ScopedDatabase<'a> {
    pool: &'a sqlx::PgPool,
    lock: &'a mut crate::advisory::AdvisoryLock,
    lock_identity: &'a str,
    target_fingerprint: &'a str,
}

#[tracing::instrument(name = "apply_scoped_memberships", skip_all, fields(operation = ?operation))]
async fn apply_scoped_memberships_under_lock(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    resolved: &ResolvedEphemeralAccess,
    operation: ScopedPlanOperation,
    target: &PostgresPolicy,
    database: ScopedDatabase<'_>,
) -> Result<Vec<ResolvedEphemeralMembership>, EphemeralError> {
    let manifest = target.spec.to_policy_manifest();
    let expanded =
        pgroles_core::manifest::expand_manifest(&manifest).map_err(ReconcileError::from)?;
    let mut durable =
        pgroles_core::model::RoleGraph::from_expanded(&expanded, manifest.default_owner.as_deref())
            .map_err(ReconcileError::from)?;
    let durable_memberships = durable.memberships.clone();
    let namespace = target.namespace().ok_or(ReconcileError::NoNamespace)?;
    // Keep Kubernetes API calls bounded while the database locks are held:
    // one indexed request snapshot and one server-side narrowed plan LIST feed
    // every ownership and provenance check below.
    let indexed = ctx
        .request_index
        .for_target_policy_uid(&namespace, &resolved.target_policy_uid)
        .await?;
    ctx.observability
        .record_ephemeral_relevant_requests("scoped_membership", indexed.len());
    let requests: Vec<_> = indexed
        .iter()
        .map(|request| request.as_ref().clone())
        .collect();
    let scoped_plans = list_scoped_plans(&ctx.kube_client, &namespace, &target.name_any()).await?;
    // Retirement blocks durable reconciliation and new activations. It must
    // never prevent cleanup, including cleanup of other requests on this target.
    let mut additional_roles = if operation == ScopedPlanOperation::Activate {
        compose_effective_graph_from_resources(
            ctx,
            database.pool,
            target,
            &mut durable,
            &requests,
            &scoped_plans,
            database.target_fingerprint,
        )
        .await?
        .additional_roles
    } else {
        BTreeSet::new()
    };
    let mut memberships = resolved.memberships.clone();
    if let Some(oid) = resolved.subject_oid {
        let name = sqlx::query_scalar::<_, String>(
            "SELECT rolname::text FROM pg_catalog.pg_roles WHERE oid::bigint = $1",
        )
        .bind(oid)
        .fetch_optional(database.pool)
        .await
        .map_err(ReconcileError::from)?;
        match operation {
            ScopedPlanOperation::Activate
                if name.as_deref() != Some(&request.spec.subject.role) =>
            {
                return Err(EphemeralError::Invalid(
                    "login changed after resolution".into(),
                ));
            }
            ScopedPlanOperation::Revoke => {
                // DROP ROLE removes its memberships. Never revoke from a
                // replacement. Follow the original role across a rename.
                let Some(name) = name else {
                    return Ok(Vec::new());
                };
                for membership in &mut memberships {
                    membership.member.clone_from(&name);
                }
            }
            _ => {}
        }
    }
    for membership in &memberships {
        additional_roles.insert(membership.role.clone());
        additional_roles.insert(membership.member.clone());
    }
    let has_database_grants = expanded
        .grants
        .iter()
        .any(|grant| grant.object.object_type == pgroles_core::manifest::ObjectType::Database);
    let inspect_config =
        pgroles_inspect::InspectConfig::from_expanded(&expanded, has_database_grants)
            .with_additional_roles(additional_roles)
            .for_memberships();
    let inspection = pgroles_inspect::inspect_with_diagnostics(database.pool, &inspect_config)
        .await
        .map_err(ReconcileError::from)?;
    let current = inspection.graph;

    let subject = &memberships
        .first()
        .ok_or_else(|| EphemeralError::Invalid("empty access bundle".into()))?
        .member;
    let request_keys: BTreeSet<_> = memberships.iter().map(membership_key).collect();
    let current_by_key: BTreeMap<_, _> = current
        .memberships
        .iter()
        .map(|edge| (graph_membership_key(edge), edge))
        .collect();
    let durable_by_key: BTreeMap<_, _> = durable_memberships
        .iter()
        .map(|edge| (graph_membership_key(edge), edge))
        .collect();
    let other_owners = active_owner_keys_from_resources(
        target,
        &requests,
        &scoped_plans,
        Some(request.uid().unwrap_or_default().as_str()),
        resolved.subject_oid.map(|oid| (oid, subject.as_str())),
    );
    let request_has_activation_plan = scoped_plans
        .iter()
        .any(|plan| plan_authorizes_activation(plan, request, resolved, true));

    let mut changes = Vec::new();
    let mut retained = Vec::new();
    match operation {
        ScopedPlanOperation::Activate => {
            for membership in &memberships {
                let key = membership_key(membership);
                if !current.roles.contains_key(&membership.role)
                    || !current.roles.contains_key(&membership.member)
                {
                    return Err(EphemeralError::Invalid(format!(
                        "membership roles {} and {} must already exist in PostgreSQL",
                        membership.member, membership.role
                    )));
                }
                if resolved.subject_mode == EphemeralSubjectMode::ExistingLogin {
                    if !current
                        .roles
                        .get(&membership.member)
                        .is_some_and(|role| role.login)
                    {
                        return Err(EphemeralError::Invalid(format!(
                            "ephemeral access subject {} must be an existing PostgreSQL login",
                            membership.member
                        )));
                    }
                    if manifest
                        .retirements
                        .iter()
                        .any(|retirement| retirement.role == membership.member)
                    {
                        return Err(EphemeralError::Invalid(format!(
                            "ephemeral access subject {} is scheduled for retirement",
                            membership.member
                        )));
                    }
                }
                if durable_by_key.contains_key(&key) {
                    return Err(EphemeralError::Invalid(format!(
                        "membership {} -> {} is already durable",
                        membership.member, membership.role
                    )));
                }
                if let Some(existing) = current_by_key.get(&key) {
                    if (other_owners.contains(&key) || request_has_activation_plan)
                        && existing.inherit == membership.inherit
                        && !existing.admin
                    {
                        continue;
                    }
                    return Err(EphemeralError::Invalid(format!(
                        "membership {} -> {} already exists without matching ephemeral ownership",
                        membership.member, membership.role
                    )));
                }
                changes.push(pgroles_core::diff::Change::AddMember {
                    role: membership.role.clone(),
                    member: membership.member.clone(),
                    inherit: membership.inherit,
                    admin: false,
                });
            }
        }
        ScopedPlanOperation::Revoke => {
            for membership in &memberships {
                let key = membership_key(membership);
                if durable_by_key.contains_key(&key) {
                    retained.push(membership.clone());
                    continue;
                }
                if other_owners.contains(&key) {
                    continue;
                }
                if current_by_key.contains_key(&key) {
                    // Ephemeral edges are granted by the operator's own
                    // executor, so its plain REVOKE is attributed correctly;
                    // no grantor targeting needed.
                    changes.push(pgroles_core::diff::Change::RemoveMember {
                        role: membership.role.clone(),
                        member: membership.member.clone(),
                        grantor: None,
                    });
                }
            }
        }
    }

    for change in &changes {
        let key = match change {
            pgroles_core::diff::Change::AddMember { role, member, .. }
            | pgroles_core::diff::Change::RemoveMember { role, member, .. } => {
                (role.clone(), member.clone())
            }
            _ => {
                return Err(EphemeralError::Invalid(
                    "scoped plan contained a non-membership change".to_string(),
                ));
            }
        };
        if !request_keys.contains(&key) {
            return Err(EphemeralError::Invalid(
                "scoped plan escaped the approved bundle".to_string(),
            ));
        }
    }

    let sql_context = crate::reconciler::detect_sql_context(database.pool, &inspect_config).await?;
    if operation == ScopedPlanOperation::Activate {
        validate_membership_semantics(&sql_context, &current, resolved)?;
    }
    let plan = create_scoped_plan(
        request,
        ctx,
        target,
        resolved,
        operation,
        ScopedPlanExecution {
            database_identity: database.lock_identity,
            changes: &changes,
            sql_context: &sql_context,
        },
    )
    .await?;
    if plan
        .status
        .as_ref()
        .is_some_and(|status| status.phase == PlanPhase::Applied)
    {
        return Ok(retained);
    }
    let result = execute_scoped_changes(
        database.pool,
        database.lock,
        &changes,
        &sql_context,
        resolved.subject_oid.map(|oid| (oid, subject.as_str())),
        operation,
    )
    .await;
    match result {
        Ok(statements) => {
            finish_scoped_plan(ctx, &plan, PlanPhase::Applied, None).await?;
            tracing::info!(
                request_uid = %request.uid().unwrap_or_default(),
                bundle_hash = %resolved.bundle_hash,
                operation = ?operation,
                statements,
                "scoped ephemeral membership plan applied"
            );
        }
        Err(error) => {
            finish_scoped_plan(ctx, &plan, PlanPhase::Failed, Some(error.to_string())).await?;
            return Err(error.into());
        }
    }
    Ok(retained)
}

/// Grant or revoke a request's memberships in one transaction, committing only
/// if `login` still names the same role and `lock` still makes other operators
/// wait.
async fn execute_scoped_changes(
    pool: &sqlx::PgPool,
    lock: &mut crate::advisory::AdvisoryLock,
    changes: &[pgroles_core::diff::Change],
    sql_context: &pgroles_core::sql::SqlContext,
    login: Option<(i64, &str)>,
    operation: ScopedPlanOperation,
) -> Result<usize, ReconcileError> {
    let mut tx = pool.begin().await?;
    let count = crate::plan::execute_statements(&mut tx, changes, sql_context).await?;
    // Provider DDL does not take the operator's advisory lock. Roll back
    // a name-based GRANT or REVOKE if it targeted a different login.
    if let Some((oid, name)) = login {
        let valid = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_catalog.pg_roles
                 WHERE oid::bigint = $1 AND rolname::text = $2 AND (rolcanlogin OR $3))",
        )
        .bind(oid)
        .bind(name)
        .bind(operation == ScopedPlanOperation::Revoke)
        .fetch_one(tx.as_mut())
        .await?;
        if !valid {
            return Err(ReconcileError::InvalidSpec(
                "ephemeral login changed during execution".into(),
            ));
        }
    }
    lock.ensure_peer().await?;
    tx.commit().await?;
    Ok(count)
}

fn active_owner_keys_from_resources(
    target: &PostgresPolicy,
    requests: &[EphemeralAccessRequest],
    scoped_plans: &[PostgresPolicyPlan],
    exclude_request_uid: Option<&str>,
    login: Option<(i64, &str)>,
) -> BTreeSet<MembershipKey> {
    let target_uid = target.uid().unwrap_or_default();
    let mut keys = BTreeSet::new();
    for request in requests {
        if exclude_request_uid.is_some_and(|uid| request.uid().as_deref() == Some(uid)) {
            continue;
        }
        let Some(status) = request.status.as_ref() else {
            continue;
        };
        if !matches!(
            status.phase,
            EphemeralAccessRequestPhase::Applying | EphemeralAccessRequestPhase::Active
        ) {
            continue;
        }
        let Some(resolved) = status.resolved_access.as_ref() else {
            continue;
        };
        if !scoped_plans
            .iter()
            .any(|plan| plan_authorizes_activation(plan, request, resolved, true))
        {
            continue;
        }
        if resolved.target_policy_uid != target_uid || !resolved.has_valid_bundle_hash() {
            continue;
        }
        if !activation_is_approved(request, status, resolved) {
            continue;
        }
        match (login, resolved.subject_oid) {
            (Some((oid, name)), Some(owner_oid)) => {
                if oid == owner_oid {
                    keys.extend(
                        resolved
                            .memberships
                            .iter()
                            .map(|edge| (edge.role.clone(), name.to_owned())),
                    );
                }
            }
            _ => keys.extend(resolved.memberships.iter().map(membership_key)),
        }
    }
    keys
}

fn validate_membership_semantics(
    sql_context: &pgroles_core::sql::SqlContext,
    current: &pgroles_core::model::RoleGraph,
    resolved: &ResolvedEphemeralAccess,
) -> Result<(), EphemeralError> {
    if sql_context.supports_grant_with_options() {
        return Ok(());
    }
    for membership in &resolved.memberships {
        let subject = current.roles.get(&membership.member).ok_or_else(|| {
            EphemeralError::Invalid(format!(
                "subject role {} is not present in PostgreSQL",
                membership.member
            ))
        })?;
        if subject.inherit != membership.inherit {
            return Err(EphemeralError::Invalid(format!(
                "PostgreSQL {} cannot encode per-membership INHERIT {}; subject role {} has global INHERIT {}",
                sql_context.pg_major_version,
                membership.inherit,
                membership.member,
                subject.inherit,
            )));
        }
    }
    Ok(())
}

fn plan_authorizes_activation(
    plan: &PostgresPolicyPlan,
    request: &EphemeralAccessRequest,
    resolved: &ResolvedEphemeralAccess,
    include_applying: bool,
) -> bool {
    let request_uid = request.uid().unwrap_or_default();
    let owned_by_request = plan
        .metadata
        .owner_references
        .as_ref()
        .is_some_and(|owners| {
            owners.iter().any(|owner| {
                owner.controller == Some(true)
                    && owner.kind == "EphemeralAccessRequest"
                    && owner.uid == request_uid
            })
        });
    let matching_origin =
        plan.spec.origin.as_ref().is_some_and(|origin| {
            origin.kind == "EphemeralAccessRequest" && origin.uid == request_uid
        });
    let matching_scope = plan.spec.scope.as_ref().is_some_and(|scope| {
        scope.operation == ScopedPlanOperation::Activate
            && scope.bundle_hash == resolved.bundle_hash
    });
    let usable_phase = plan.status.as_ref().map_or(include_applying, |status| {
        status.phase == PlanPhase::Applied
            || (include_applying && status.phase == PlanPhase::Applying)
    });
    owned_by_request && matching_origin && matching_scope && usable_phase
}

async fn request_has_scoped_activation_plan(
    client: &kube::Client,
    request: &EphemeralAccessRequest,
    resolved: &ResolvedEphemeralAccess,
    include_applying: bool,
) -> Result<bool, kube::Error> {
    let namespace = request.namespace().unwrap_or_else(|| "default".to_string());
    let plans: Api<PostgresPolicyPlan> = Api::namespaced(client.clone(), &namespace);
    Ok(plans
        .list(&ListParams::default())
        .await?
        .items
        .iter()
        .any(|plan| plan_authorizes_activation(plan, request, resolved, include_applying)))
}

struct ScopedPlanExecution<'a> {
    database_identity: &'a str,
    changes: &'a [pgroles_core::diff::Change],
    sql_context: &'a pgroles_core::sql::SqlContext,
}

async fn create_scoped_plan(
    request: &EphemeralAccessRequest,
    ctx: &OperatorContext,
    target: &PostgresPolicy,
    resolved: &ResolvedEphemeralAccess,
    operation: ScopedPlanOperation,
    execution: ScopedPlanExecution<'_>,
) -> Result<PostgresPolicyPlan, EphemeralError> {
    let namespace = request.namespace().unwrap_or_else(|| "default".to_string());
    let operation_name = match operation {
        ScopedPlanOperation::Activate => "activate",
        ScopedPlanOperation::Revoke => "revoke",
    };
    let bundle_digest = resolved
        .bundle_hash
        .strip_prefix("sha256:")
        .ok_or_else(|| {
            EphemeralError::Invalid("bundle hash must use the sha256 encoding".to_string())
        })?;
    let suffix = bundle_digest.get(..12).ok_or_else(|| {
        EphemeralError::Invalid("bundle hash is too short for a scoped plan name".to_string())
    })?;
    let request_uid = request.uid().filter(|uid| !uid.is_empty()).ok_or_else(|| {
        EphemeralError::Invalid("request has no UID for scoped plan ownership".to_string())
    })?;
    let uid_suffix = request_uid
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .take(8)
        .collect::<String>();
    if uid_suffix.len() != 8 {
        return Err(EphemeralError::Invalid(
            "request UID is too short for a scoped plan name".to_string(),
        ));
    }
    let prefix = crate::k8s_names::sanitize_dns_label_segment(&request.name_any(), "request");
    let max_prefix =
        253usize.saturating_sub(uid_suffix.len() + operation_name.len() + suffix.len() + 3);
    let prefix = crate::k8s_names::truncate_name_prefix(&prefix, max_prefix);
    let name = format!("{prefix}-{uid_suffix}-{operation_name}-{suffix}");
    let mut plan = PostgresPolicyPlan::new(
        &name,
        PostgresPolicyPlanSpec {
            policy_ref: PolicyPlanRef {
                name: target.name_any(),
            },
            policy_generation: target.metadata.generation.unwrap_or(0),
            reconciliation_mode: target.spec.reconciliation_mode,
            owned_roles: resolved
                .memberships
                .iter()
                .flat_map(|membership| [membership.role.clone(), membership.member.clone()])
                .collect(),
            owned_schemas: Vec::new(),
            managed_database_identity: execution.database_identity.to_string(),
            origin: Some(PlanOrigin {
                kind: "EphemeralAccessRequest".to_string(),
                name: request.name_any(),
                uid: request.uid().unwrap_or_default(),
                content_digest: None,
                content_digest_encoding: None,
                policy_uid: None,
                base_content_digest: None,
            }),
            scope: Some(PlanScope {
                kind: "MembershipBundle".to_string(),
                operation,
                bundle_hash: resolved.bundle_hash.clone(),
            }),
        },
    );
    plan.metadata.namespace = Some(namespace.clone());
    plan.metadata.owner_references = request.controller_owner_ref(&()).map(|owner| vec![owner]);
    plan.metadata.labels = Some(BTreeMap::from([(
        LABEL_POLICY.to_string(),
        LabelValue::sanitize(&target.name_any()).into_string(),
    )]));
    let initial_status = PostgresPolicyPlanStatus {
        phase: PlanPhase::Applying,
        conditions: vec![PolicyCondition {
            condition_type: "Scoped".to_string(),
            status: "True".to_string(),
            reason: Some(operation_name.to_string()),
            message: Some("Authorized by EphemeralAccessRequest lifecycle".to_string()),
            last_transition_time: Some(crate::crd::now_rfc3339()),
        }],
        change_summary: Some(scoped_change_summary(execution.changes)),
        sql_inline: Some(
            pgroles_core::sql::render_all_with_context(execution.changes, execution.sql_context)
                .map_err(ReconcileError::from)?,
        ),
        computed_at: Some(crate::crd::now_rfc3339()),
        applying_since: Some(crate::crd::now_rfc3339()),
        sql_hash: Some(crate::plan::compute_sql_hash(
            &pgroles_core::sql::render_all_with_context(execution.changes, execution.sql_context)
                .map_err(ReconcileError::from)?,
        )),
        sql_statements: Some(execution.changes.len() as i64),
        ..Default::default()
    };
    let plans: Api<PostgresPolicyPlan> = Api::namespaced(ctx.kube_client.clone(), &namespace);
    match plans.create(&PostParams::default(), &plan).await {
        Ok(created) => Ok(plans
            .patch_status(
                &created.name_any(),
                &PatchParams::apply("pgroles-operator"),
                &Patch::Merge(serde_json::json!({ "status": initial_status })),
            )
            .await?),
        Err(kube::Error::Api(error)) if error.code == 409 => {
            let existing = plans.get(&name).await?;
            validate_existing_scoped_plan(
                &existing,
                request,
                &target.name_any(),
                resolved,
                operation,
                execution.database_identity,
            )?;
            Ok(existing)
        }
        Err(error) => Err(error.into()),
    }
}

fn validate_existing_scoped_plan(
    plan: &PostgresPolicyPlan,
    request: &EphemeralAccessRequest,
    target_name: &str,
    resolved: &ResolvedEphemeralAccess,
    operation: ScopedPlanOperation,
    database_identity: &str,
) -> Result<(), EphemeralError> {
    let request_uid = request.uid().unwrap_or_default();
    let owned_by_request = plan
        .metadata
        .owner_references
        .as_deref()
        .unwrap_or_default()
        .iter()
        .any(|owner| {
            owner.controller == Some(true)
                && owner.kind == "EphemeralAccessRequest"
                && owner.uid == request_uid
        });
    let origin_matches = plan.spec.origin.as_ref().is_some_and(|origin| {
        origin.kind == "EphemeralAccessRequest"
            && origin.name == request.name_any()
            && origin.uid == request_uid
    });
    let scope_matches = plan.spec.scope.as_ref().is_some_and(|scope| {
        scope.kind == "MembershipBundle"
            && scope.operation == operation
            && scope.bundle_hash == resolved.bundle_hash
    });
    if !owned_by_request
        || !origin_matches
        || !scope_matches
        || plan.spec.policy_ref.name != target_name
        || plan.spec.managed_database_identity != database_identity
    {
        return Err(EphemeralError::Invalid(format!(
            "existing scoped plan {} does not belong to request UID {} and its resolved scope",
            plan.name_any(),
            request_uid
        )));
    }
    Ok(())
}

fn scoped_change_summary(changes: &[pgroles_core::diff::Change]) -> ChangeSummary {
    let mut summary = ChangeSummary::default();
    for change in changes {
        match change {
            pgroles_core::diff::Change::UpdateMemberOptions { .. } => {
                summary.members_options_changed += 1
            }
            pgroles_core::diff::Change::AddMember { .. } => summary.members_added += 1,
            pgroles_core::diff::Change::RemoveMember { .. } => summary.members_removed += 1,
            _ => {}
        }
    }
    summary.total = changes.len() as i32;
    summary
}

async fn finish_scoped_plan(
    ctx: &OperatorContext,
    plan: &PostgresPolicyPlan,
    phase: PlanPhase,
    error: Option<String>,
) -> Result<(), kube::Error> {
    let namespace = plan.namespace().unwrap_or_else(|| "default".to_string());
    let plans: Api<PostgresPolicyPlan> = Api::namespaced(ctx.kube_client.clone(), &namespace);
    let mut status = plan.status.clone().unwrap_or_default();
    status.phase = phase.clone();
    status.last_error = error;
    if phase == PlanPhase::Applied {
        status.applied_at = Some(crate::crd::now_rfc3339());
    } else if phase == PlanPhase::Failed {
        status.failed_at = Some(crate::crd::now_rfc3339());
    }
    plans
        .patch_status(
            &plan.name_any(),
            &PatchParams::apply("pgroles-operator"),
            &Patch::Merge(serde_json::json!({ "status": status })),
        )
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Neither a grant nor a revoke may commit once other operators have stopped
    /// waiting for this one. Both must go through when the login has its role back.
    #[tokio::test]
    #[ignore = "requires live PostgreSQL"]
    async fn scoped_changes_roll_back_when_the_login_loses_its_role() {
        use pgroles_core::diff::Change;
        use sqlx::Executor;
        let url = std::env::var("DATABASE_URL").expect("DATABASE_URL");
        let admin = sqlx::PgPool::connect(&url).await.unwrap();
        admin
            .execute(
                "DROP ROLE IF EXISTS scoped_login, scoped_exec, scoped_app, scoped_user;
                 CREATE ROLE scoped_login LOGIN PASSWORD 'batch_password';
                 CREATE ROLE scoped_exec;
                 CREATE ROLE scoped_app;
                 CREATE ROLE scoped_user LOGIN;
                 GRANT scoped_exec TO scoped_login;",
            )
            .await
            .unwrap();
        let oid: i64 = sqlx::query_scalar("SELECT 'scoped_user'::regrole::oid::bigint")
            .fetch_one(&admin)
            .await
            .unwrap();
        let has_access = async || {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT FROM pg_auth_members
                 WHERE roleid = 'scoped_app'::regrole AND member = 'scoped_user'::regrole)",
            )
            .fetch_one(&admin)
            .await
            .unwrap()
        };
        let ctx = pgroles_core::sql::SqlContext::default();
        let mut lock =
            crate::advisory::test_support::hold_reconcile_lock(&url, "scoped_login", "scoped_exec")
                .await;

        let grant = Change::AddMember {
            role: "scoped_app".into(),
            member: "scoped_user".into(),
            inherit: true,
            admin: false,
        };
        let revoke = Change::RemoveMember {
            role: "scoped_app".into(),
            member: "scoped_user".into(),
            grantor: None,
        };
        for (operation, change, before) in [
            (ScopedPlanOperation::Activate, grant, false),
            (ScopedPlanOperation::Revoke, revoke, true),
        ] {
            let changes = [change];
            let login = Some((oid, "scoped_user"));
            admin
                .execute("REVOKE scoped_exec FROM scoped_login")
                .await
                .unwrap();
            let result =
                execute_scoped_changes(&admin, &mut lock, &changes, &ctx, login, operation).await;
            assert!(
                matches!(result, Err(ReconcileError::LockStandingLost)),
                "{operation:?}: {result:?}"
            );
            assert_eq!(has_access().await, before, "{operation:?} must roll back");

            admin
                .execute("GRANT scoped_exec TO scoped_login")
                .await
                .unwrap();
            execute_scoped_changes(&admin, &mut lock, &changes, &ctx, login, operation)
                .await
                .expect("a login that has its role back must commit");
            assert_eq!(has_access().await, !before, "{operation:?} must commit");
        }

        lock.release().await;
        admin
            .execute("DROP ROLE scoped_login, scoped_exec, scoped_app, scoped_user")
            .await
            .unwrap();
    }

    #[test]
    fn duration_parser_accepts_compound_values_and_canonicalizes() {
        let duration = parse_duration("1h30m15s").expect("duration should parse");
        assert_eq!(duration, Duration::from_secs(5_415));
        assert_eq!(format_duration(duration), "5415s");
    }

    #[test]
    fn duration_parser_rejects_zero_and_unknown_units() {
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("5d").is_err());
        assert!(parse_duration("").is_err());
        assert!(parse_duration("18446744073709551615h").is_err());
        assert!(parse_duration("30").is_err());
    }

    #[test]
    fn request_status_patch_explicitly_clears_last_error() {
        let mut status = EphemeralAccessRequestStatus {
            last_error: Some("invalid request".to_string()),
            ..Default::default()
        };
        assert_eq!(
            request_status_patch_value(&status)["lastError"],
            "invalid request"
        );

        status.last_error = None;
        assert!(request_status_patch_value(&status)["lastError"].is_null());
    }

    #[test]
    fn ephemeral_lock_retry_uses_short_bounded_jitter() {
        for _ in 0..32 {
            let delay = ephemeral_lock_retry_delay();
            assert!(delay >= Duration::from_millis(750));
            assert!(delay <= Duration::from_millis(3_000));
        }
    }

    #[test]
    fn timestamp_round_trips_epoch_seconds() {
        let timestamp = timestamp_from_epoch(1_735_689_845).expect("valid timestamp");
        assert_eq!(parse_timestamp(&timestamp), Some(1_735_689_845));
    }

    fn membership_semantics_fixture(inherit: bool) -> ResolvedEphemeralAccess {
        ResolvedEphemeralAccess {
            access_policy_uid: "access-uid".into(),
            access_policy_generation: 1,
            target_policy_uid: "target-uid".into(),
            target_policy_generation: 1,
            target_database_fingerprint: "sha256:database".into(),
            granted_duration: "30s".into(),
            bundle_encoding: crate::crd::EPHEMERAL_BUNDLE_ENCODING_V1.into(),
            subject_mode: EphemeralSubjectMode::Declared,
            subject_oid: None,
            bundle_hash: String::new(),
            memberships: vec![ResolvedEphemeralMembership {
                role: "editor".into(),
                member: "alice".into(),
                inherit,
            }],
        }
    }

    #[test]
    fn postgres_15_rejects_unrepresentable_membership_inherit() {
        let mut current = pgroles_core::model::RoleGraph::default();
        current.roles.insert(
            "alice".into(),
            pgroles_core::model::RoleState {
                inherit: true,
                ..Default::default()
            },
        );
        let resolved = membership_semantics_fixture(false);
        let context = pgroles_core::sql::SqlContext::from_version_num(150_000);

        let error = validate_membership_semantics(&context, &current, &resolved)
            .expect_err("PG15 cannot represent per-membership NOINHERIT");
        assert!(error.to_string().contains("global INHERIT true"));
    }

    #[test]
    fn postgres_15_accepts_matching_global_inherit_and_pg16_accepts_either() {
        let mut current = pgroles_core::model::RoleGraph::default();
        current.roles.insert(
            "alice".into(),
            pgroles_core::model::RoleState {
                inherit: false,
                ..Default::default()
            },
        );
        let noinherit = membership_semantics_fixture(false);
        assert!(
            validate_membership_semantics(
                &pgroles_core::sql::SqlContext::from_version_num(150_000),
                &current,
                &noinherit,
            )
            .is_ok()
        );
        assert!(
            validate_membership_semantics(
                &pgroles_core::sql::SqlContext::from_version_num(160_000),
                &current,
                &membership_semantics_fixture(true),
            )
            .is_ok()
        );
    }

    #[test]
    fn setting_lifecycle_condition_preserves_decision_condition() {
        let mut conditions = vec![EphemeralAccessCondition {
            condition_type: "Approved".into(),
            status: "True".into(),
            reason: Some("ApprovedByTest".into()),
            message: None,
            last_transition_time: Some("2026-08-11T00:00:00Z".into()),
            bundle_hash: Some("sha256:test".into()),
            granted_duration: Some("1800s".into()),
            approval_requirement: None,
        }];
        set_condition(
            &mut conditions,
            access_condition("Applied", true, "Applied", "done"),
        );
        assert!(
            conditions
                .iter()
                .any(|condition| condition.condition_type == "Approved")
        );
        assert!(
            conditions
                .iter()
                .any(|condition| condition.condition_type == "Applied")
        );
    }

    #[test]
    fn applying_overlay_requires_request_owned_activation_plan() {
        let mut request = EphemeralAccessRequest::new(
            "request",
            crate::crd::EphemeralAccessRequestSpec {
                access_policy_ref: crate::crd::LocalObjectReference {
                    name: "access".into(),
                },
                subject: crate::crd::EphemeralAccessSubject {
                    role: "alice".into(),
                },
                requested_by: crate::crd::DecisionActor {
                    username: "requester@example.com".into(),
                    uid: Some("requester-uid".into()),
                    groups: vec!["developers".into()],
                },
                requested_duration: Some("30m".into()),
                justification: Some("test".into()),
                entitlement: None,
            },
        );
        request.metadata.namespace = Some("default".into());
        request.metadata.uid = Some("request-uid".into());
        let resolved = ResolvedEphemeralAccess {
            access_policy_uid: "access-uid".into(),
            access_policy_generation: 1,
            target_policy_uid: "target-uid".into(),
            target_policy_generation: 1,
            target_database_fingerprint: "sha256:database".into(),
            granted_duration: "1800s".into(),
            bundle_encoding: crate::crd::EPHEMERAL_BUNDLE_ENCODING_V1.into(),
            subject_mode: EphemeralSubjectMode::Declared,
            subject_oid: None,
            bundle_hash: "sha256:bundle".into(),
            memberships: Vec::new(),
        };
        let mut plan = PostgresPolicyPlan::new(
            "activation",
            PostgresPolicyPlanSpec {
                policy_ref: PolicyPlanRef {
                    name: "target".into(),
                },
                policy_generation: 1,
                reconciliation_mode: crate::crd::CrdReconciliationMode::Authoritative,
                owned_roles: Vec::new(),
                owned_schemas: Vec::new(),
                managed_database_identity: "default/database".into(),
                origin: Some(PlanOrigin {
                    kind: "EphemeralAccessRequest".into(),
                    name: "request".into(),
                    uid: "request-uid".into(),
                    content_digest: None,
                    content_digest_encoding: None,
                    policy_uid: None,
                    base_content_digest: None,
                }),
                scope: Some(PlanScope {
                    kind: "MembershipBundle".into(),
                    operation: ScopedPlanOperation::Activate,
                    bundle_hash: "sha256:bundle".into(),
                }),
            },
        );

        assert!(!plan_authorizes_activation(
            &plan, &request, &resolved, true
        ));
        plan.metadata.owner_references = request.controller_owner_ref(&()).map(|owner| vec![owner]);
        assert!(plan_authorizes_activation(&plan, &request, &resolved, true));
        assert!(
            validate_existing_scoped_plan(
                &plan,
                &request,
                "target",
                &resolved,
                ScopedPlanOperation::Activate,
                "default/database",
            )
            .is_ok()
        );
        plan.spec.origin.as_mut().expect("origin").uid = "stale-request-uid".into();
        assert!(
            validate_existing_scoped_plan(
                &plan,
                &request,
                "target",
                &resolved,
                ScopedPlanOperation::Activate,
                "default/database",
            )
            .is_err()
        );
        plan.spec.origin.as_mut().expect("origin").uid = "request-uid".into();
        assert!(!plan_authorizes_activation(
            &plan, &request, &resolved, false
        ));

        plan.status = Some(PostgresPolicyPlanStatus {
            phase: PlanPhase::Applied,
            ..Default::default()
        });
        assert!(plan_authorizes_activation(
            &plan, &request, &resolved, false
        ));
        plan.spec.scope.as_mut().expect("scope").bundle_hash = "sha256:other".into();
        assert!(!plan_authorizes_activation(
            &plan, &request, &resolved, true
        ));
    }

    fn approval_policy(
        mode: EphemeralApprovalMode,
        unentitled_requesters: UnentitledRequesterHandling,
    ) -> EphemeralApprovalPolicy {
        EphemeralApprovalPolicy {
            mode,
            unentitled_requesters,
        }
    }

    #[test]
    fn audit_describes_the_status_the_api_server_stored() {
        let mut sent = EphemeralAccessRequestStatus::default();
        mark_entitlement_denied(&mut sent, "2026-08-11T00:00:00Z".into());
        assert_eq!(
            sent.decided_by.as_ref().unwrap().username,
            ENTITLEMENT_DENIAL_ACTOR
        );

        // Admission replaced the reserved actor with the authenticated writer.
        let mut stored = request_with(Some(RequesterEntitlement::Unentitled));
        let mut rewritten = sent.clone();
        rewritten.decided_by = Some(actor(
            "system:serviceaccount:pgroles-system:pgroles-operator",
        ));
        stored.status = Some(rewritten);
        let audited = stored_status(stored, &sent);
        assert_eq!(
            audited.decided_by.unwrap().username,
            "system:serviceaccount:pgroles-system:pgroles-operator"
        );

        // A response without a status falls back to what was sent.
        let bare = request_with(Some(RequesterEntitlement::Unentitled));
        assert_eq!(
            stored_status(bare, &sent).decided_by.unwrap().username,
            ENTITLEMENT_DENIAL_ACTOR
        );
    }

    fn request_with(entitlement: Option<RequesterEntitlement>) -> EphemeralAccessRequest {
        let mut request = EphemeralAccessRequest::new(
            "request",
            crate::crd::EphemeralAccessRequestSpec {
                access_policy_ref: crate::crd::LocalObjectReference {
                    name: "access".into(),
                },
                subject: crate::crd::EphemeralAccessSubject {
                    role: "alice".into(),
                },
                requested_by: actor("requester@example.com"),
                requested_duration: Some("30m".into()),
                justification: Some("incident 42".into()),
                entitlement,
            },
        );
        request.metadata.namespace = Some("default".into());
        request.metadata.uid = Some("request-uid".into());
        request
    }

    fn canonical_resolved() -> ResolvedEphemeralAccess {
        let mut resolved = ResolvedEphemeralAccess {
            access_policy_uid: "access-uid".into(),
            access_policy_generation: 1,
            target_policy_uid: "target-uid".into(),
            target_policy_generation: 1,
            target_database_fingerprint: "sha256:database".into(),
            granted_duration: "1800s".into(),
            bundle_encoding: crate::crd::EPHEMERAL_BUNDLE_ENCODING_V1.into(),
            subject_mode: EphemeralSubjectMode::Declared,
            subject_oid: None,
            bundle_hash: String::new(),
            memberships: vec![ResolvedEphemeralMembership {
                role: "readonly".into(),
                member: "alice".into(),
                inherit: true,
            }],
        };
        resolved.bundle_hash = resolved.compute_bundle_hash();
        resolved
    }

    fn actor(username: &str) -> DecisionActor {
        DecisionActor {
            username: username.into(),
            uid: None,
            groups: Vec::new(),
        }
    }

    /// Status of a resolved request. When `decided_by` is given it carries an
    /// approval by that identity which attests the bundle, the duration, and
    /// the recorded requirement.
    fn resolved_status(
        phase: EphemeralAccessRequestPhase,
        requirement: Option<EphemeralApprovalRequirement>,
        decided_by: Option<&str>,
    ) -> EphemeralAccessRequestStatus {
        let resolved = canonical_resolved();
        let mut status = EphemeralAccessRequestStatus {
            phase,
            approval_requirement: requirement,
            ..Default::default()
        };
        if let Some(username) = decided_by {
            status.conditions.push(EphemeralAccessCondition {
                condition_type: "Approved".into(),
                status: "True".into(),
                reason: Some("ApprovedByTest".into()),
                message: None,
                last_transition_time: Some("2026-08-11T00:00:00Z".into()),
                bundle_hash: Some(resolved.bundle_hash.clone()),
                granted_duration: Some(resolved.granted_duration.clone()),
                approval_requirement: requirement,
            });
            status.decided_by = Some(actor(username));
        }
        status.resolved_access = Some(resolved);
        status
    }

    const ALL_MODES: [EphemeralApprovalMode; 2] = [
        EphemeralApprovalMode::Automatic,
        EphemeralApprovalMode::Required,
    ];
    const ALL_HANDLINGS: [UnentitledRequesterHandling; 2] = [
        UnentitledRequesterHandling::Reject,
        UnentitledRequesterHandling::RequireApproval,
    ];
    const ESCALATED: EphemeralApprovalRequirement = EphemeralApprovalRequirement::Escalated;
    const STANDARD: EphemeralApprovalRequirement = EphemeralApprovalRequirement::Standard;
    const NOT_REQUIRED: EphemeralApprovalRequirement = EphemeralApprovalRequirement::NotRequired;
    const UNENTITLED: Option<RequesterEntitlement> = Some(RequesterEntitlement::Unentitled);
    const ENTITLED: Option<RequesterEntitlement> = Some(RequesterEntitlement::Entitled);

    #[test]
    fn entitled_requests_follow_the_approval_mode_whatever_the_unentitled_handling() {
        // A request with no recorded entitlement is handled as entitled.
        for entitlement in [ENTITLED, None] {
            for handling in ALL_HANDLINGS {
                assert_eq!(
                    request_disposition(
                        entitlement,
                        &approval_policy(EphemeralApprovalMode::Automatic, handling)
                    ),
                    Disposition::Proceed(NOT_REQUIRED),
                    "{entitlement:?} + Automatic + {handling:?}"
                );
                assert_eq!(
                    request_disposition(
                        entitlement,
                        &approval_policy(EphemeralApprovalMode::Required, handling)
                    ),
                    Disposition::Proceed(STANDARD),
                    "{entitlement:?} + Required + {handling:?}"
                );
            }
        }
    }

    #[test]
    fn unentitled_requests_follow_the_unentitled_handling_whatever_the_approval_mode() {
        for mode in ALL_MODES {
            assert_eq!(
                request_disposition(
                    UNENTITLED,
                    &approval_policy(mode, UnentitledRequesterHandling::Reject)
                ),
                Disposition::Deny,
                "Unentitled + {mode:?} + Reject"
            );
            // In particular an Automatic policy must never yield NotRequired
            // for an unentitled requester.
            assert_eq!(
                request_disposition(
                    UNENTITLED,
                    &approval_policy(mode, UnentitledRequesterHandling::RequireApproval)
                ),
                Disposition::Proceed(ESCALATED),
                "Unentitled + {mode:?} + RequireApproval"
            );
        }
    }

    #[test]
    fn unentitled_handling_defaults_to_reject() {
        let approval: EphemeralApprovalPolicy =
            serde_json::from_value(serde_json::json!({"mode": "Automatic"})).unwrap();
        assert_eq!(
            approval.unentitled_requesters,
            UnentitledRequesterHandling::Reject
        );
        assert_eq!(
            request_disposition(UNENTITLED, &approval),
            Disposition::Deny
        );
    }

    #[test]
    fn a_missing_policy_disposes_of_an_unentitled_request_like_a_declining_one() {
        assert_eq!(unentitled_disposition(None), Disposition::Deny);
        for mode in ALL_MODES {
            assert_eq!(
                unentitled_disposition(Some(&approval_policy(
                    mode,
                    UnentitledRequesterHandling::Reject
                ))),
                unentitled_disposition(None)
            );
            assert_eq!(
                unentitled_disposition(Some(&approval_policy(
                    mode,
                    UnentitledRequesterHandling::RequireApproval
                ))),
                Disposition::Proceed(ESCALATED)
            );
        }
    }

    #[test]
    fn an_entitlement_denial_is_a_complete_attributed_decision() {
        let mut status = EphemeralAccessRequestStatus::default();
        mark_entitlement_denied(&mut status, "2026-08-11T00:00:00Z".into());
        let previous = enter_phase(&mut status, EphemeralAccessRequestPhase::Denied);

        assert_eq!(previous, EphemeralAccessRequestPhase::Pending);
        assert_eq!(status.phase, EphemeralAccessRequestPhase::Denied);
        let denied = decision_condition(&status, "Denied").expect("Denied=True");
        assert_eq!(denied.reason.as_deref(), Some("RequesterNotEntitled"));
        assert_eq!(denied.message.as_deref(), Some(ENTITLEMENT_DENIAL_MESSAGE));
        assert_eq!(
            status
                .decided_by
                .as_ref()
                .map(|actor| actor.username.as_str()),
            Some("system:pgroles-operator(requester-entitlement)")
        );
        assert_eq!(status.ended_at.as_deref(), Some("2026-08-11T00:00:00Z"));
        // Nothing about the policy is resolved or disclosed, and the operator
        // never records an approval.
        assert!(status.resolved_access.is_none());
        assert!(status.approval_requirement.is_none());
        assert!(status.activated_at.is_none());
        assert!(decision_condition(&status, "Approved").is_none());
        assert!(
            !status
                .conditions
                .iter()
                .any(|condition| condition.condition_type == "Resolved")
        );
    }

    #[test]
    fn the_entitlement_denial_message_does_not_reveal_whether_the_policy_exists() {
        // One constant serves both the missing-policy and declining-policy
        // paths, so it must commit to neither.
        assert!(ENTITLEMENT_DENIAL_MESSAGE.contains("does not exist or does not accept"));
        let mut missing = EphemeralAccessRequestStatus::default();
        let mut declining = EphemeralAccessRequestStatus::default();
        mark_entitlement_denied(&mut missing, "2026-08-11T00:00:00Z".into());
        mark_entitlement_denied(&mut declining, "2026-08-11T00:00:00Z".into());
        let strip_time = |status: &mut EphemeralAccessRequestStatus| {
            for condition in &mut status.conditions {
                condition.last_transition_time = None;
            }
        };
        strip_time(&mut missing);
        strip_time(&mut declining);
        assert_eq!(
            serde_json::to_value(&missing).unwrap(),
            serde_json::to_value(&declining).unwrap()
        );
    }

    #[test]
    fn only_a_request_needing_no_approval_starts_applying_at_resolution() {
        assert_eq!(
            phase_after_resolution(NOT_REQUIRED),
            EphemeralAccessRequestPhase::Applying
        );
        assert_eq!(
            phase_after_resolution(STANDARD),
            EphemeralAccessRequestPhase::PendingApproval
        );
        assert_eq!(
            phase_after_resolution(ESCALATED),
            EphemeralAccessRequestPhase::PendingApproval
        );
        assert_eq!(resolution_reason(ESCALATED), "EscalatedApprovalRequired");
        assert_eq!(resolution_reason(STANDARD), "Resolved");
        assert_eq!(resolution_reason(NOT_REQUIRED), "Resolved");
    }

    #[test]
    fn unentitled_detection_and_justification_are_exact() {
        assert!(is_unentitled(&request_with(UNENTITLED)));
        assert!(!is_unentitled(&request_with(ENTITLED)));
        assert!(!is_unentitled(&request_with(None)));

        let mut request = request_with(None);
        assert!(has_justification(&request));
        request.spec.justification = Some("  \n".into());
        assert!(!has_justification(&request));
        request.spec.justification = None;
        assert!(!has_justification(&request));
    }

    #[test]
    fn recorded_requirement_is_the_snapshot_and_legacy_requests_infer_it() {
        let entitled = request_with(ENTITLED);
        // A recorded requirement wins over what the phase would suggest.
        assert_eq!(
            snapshot_requirement(
                &entitled,
                &resolved_status(EphemeralAccessRequestPhase::Applying, Some(STANDARD), None)
            ),
            STANDARD
        );
        assert_eq!(
            snapshot_requirement(
                &entitled,
                &resolved_status(
                    EphemeralAccessRequestPhase::PendingApproval,
                    Some(NOT_REQUIRED),
                    None
                )
            ),
            NOT_REQUIRED
        );
        // Resolved by a controller that predates the field.
        let legacy = request_with(None);
        assert_eq!(
            snapshot_requirement(
                &legacy,
                &resolved_status(EphemeralAccessRequestPhase::Applying, None, None)
            ),
            NOT_REQUIRED
        );
        assert_eq!(
            snapshot_requirement(
                &legacy,
                &resolved_status(EphemeralAccessRequestPhase::PendingApproval, None, None)
            ),
            STANDARD
        );
        assert_eq!(
            snapshot_requirement(
                &legacy,
                &resolved_status(
                    EphemeralAccessRequestPhase::Applying,
                    None,
                    Some("approver@example.com")
                )
            ),
            STANDARD
        );
        let mut denied = resolved_status(EphemeralAccessRequestPhase::Applying, None, None);
        denied
            .conditions
            .push(access_condition("Denied", true, "DeniedByTest", "no"));
        assert_eq!(snapshot_requirement(&legacy, &denied), STANDARD);
    }

    #[test]
    fn an_unentitled_request_is_escalated_whatever_status_records() {
        let unentitled = request_with(UNENTITLED);
        for recorded in [None, Some(NOT_REQUIRED), Some(STANDARD), Some(ESCALATED)] {
            assert_eq!(
                snapshot_requirement(
                    &unentitled,
                    &resolved_status(EphemeralAccessRequestPhase::Applying, recorded, None)
                ),
                ESCALATED,
                "recorded {recorded:?}"
            );
        }
    }

    #[test]
    fn a_policy_change_that_alters_the_disposition_is_detected() {
        let escalating = approval_policy(
            EphemeralApprovalMode::Automatic,
            UnentitledRequesterHandling::RequireApproval,
        );
        let automatic = approval_policy(
            EphemeralApprovalMode::Automatic,
            UnentitledRequesterHandling::Reject,
        );
        let required = approval_policy(
            EphemeralApprovalMode::Required,
            UnentitledRequesterHandling::Reject,
        );
        assert!(!requirement_changed(UNENTITLED, &escalating, ESCALATED));
        // The policy stopped accepting unentitled requesters while one waited.
        assert!(requirement_changed(UNENTITLED, &automatic, ESCALATED));

        assert!(!requirement_changed(ENTITLED, &automatic, NOT_REQUIRED));
        assert!(requirement_changed(ENTITLED, &required, NOT_REQUIRED));
        assert!(!requirement_changed(ENTITLED, &required, STANDARD));
        assert!(requirement_changed(ENTITLED, &automatic, STANDARD));
        // Changing only how unentitled requesters are handled does not disturb
        // an entitled request.
        assert!(!requirement_changed(None, &escalating, NOT_REQUIRED));
    }

    #[test]
    fn approval_must_attest_to_the_resolved_bundle_and_duration() {
        let request = request_with(ENTITLED);
        let resolved = canonical_resolved();

        let unapproved =
            resolved_status(EphemeralAccessRequestPhase::Applying, Some(STANDARD), None);
        assert!(verify_approval(&request, &unapproved, &resolved, STANDARD).is_err());

        let approved = resolved_status(
            EphemeralAccessRequestPhase::Applying,
            Some(STANDARD),
            Some("approver@example.com"),
        );
        assert!(verify_approval(&request, &approved, &resolved, STANDARD).is_ok());

        let mut other_hash = approved.clone();
        other_hash.conditions[0].bundle_hash = Some("sha256:other".into());
        assert!(verify_approval(&request, &other_hash, &resolved, STANDARD).is_err());

        let mut other_duration = approved.clone();
        other_duration.conditions[0].granted_duration = Some("3600s".into());
        assert!(verify_approval(&request, &other_duration, &resolved, STANDARD).is_err());

        let mut not_true = approved.clone();
        not_true.conditions[0].status = "False".into();
        assert!(verify_approval(&request, &not_true, &resolved, STANDARD).is_err());

        // An ordinary approval need not attest a requirement.
        let mut unattested = approved.clone();
        unattested.conditions[0].approval_requirement = None;
        assert!(verify_approval(&request, &unattested, &resolved, STANDARD).is_ok());
    }

    #[test]
    fn an_escalated_approval_must_attest_the_escalation() {
        let request = request_with(UNENTITLED);
        let resolved = canonical_resolved();
        let approved = resolved_status(
            EphemeralAccessRequestPhase::PendingApproval,
            Some(ESCALATED),
            Some("approver@example.com"),
        );
        assert!(verify_approval(&request, &approved, &resolved, ESCALATED).is_ok());

        // What a tool unaware of escalation would write.
        for attested in [None, Some(STANDARD), Some(NOT_REQUIRED)] {
            let mut unaware = approved.clone();
            unaware.conditions[0].approval_requirement = attested;
            assert!(
                verify_approval(&request, &unaware, &resolved, ESCALATED).is_err(),
                "attested {attested:?}"
            );
        }
    }

    #[test]
    fn an_escalated_request_cannot_be_approved_by_its_requester() {
        let request = request_with(UNENTITLED);
        let resolved = canonical_resolved();

        let by_self = resolved_status(
            EphemeralAccessRequestPhase::PendingApproval,
            Some(ESCALATED),
            Some("requester@example.com"),
        );
        let error = verify_approval(&request, &by_self, &resolved, ESCALATED)
            .expect_err("self-approval must be refused");
        assert!(matches!(error, EphemeralError::Invalid(_)), "{error}");

        // An approval with no recorded decision maker proves nothing.
        let mut anonymous = resolved_status(
            EphemeralAccessRequestPhase::PendingApproval,
            Some(ESCALATED),
            Some("approver@example.com"),
        );
        anonymous.decided_by = None;
        assert!(verify_approval(&request, &anonymous, &resolved, ESCALATED).is_err());

        // Self-approval stays permitted for an ordinary approval.
        let own_standard = resolved_status(
            EphemeralAccessRequestPhase::PendingApproval,
            Some(STANDARD),
            Some("requester@example.com"),
        );
        assert!(
            verify_approval(&request_with(ENTITLED), &own_standard, &resolved, STANDARD).is_ok()
        );
    }

    fn activation_plan_for(
        request: &EphemeralAccessRequest,
        bundle_hash: &str,
    ) -> PostgresPolicyPlan {
        let mut plan = PostgresPolicyPlan::new(
            "activation",
            PostgresPolicyPlanSpec {
                policy_ref: PolicyPlanRef {
                    name: "target".into(),
                },
                policy_generation: 1,
                reconciliation_mode: crate::crd::CrdReconciliationMode::Authoritative,
                owned_roles: Vec::new(),
                owned_schemas: Vec::new(),
                managed_database_identity: "default/database".into(),
                origin: Some(PlanOrigin {
                    kind: "EphemeralAccessRequest".into(),
                    name: request.name_any(),
                    uid: request.uid().unwrap_or_default(),
                    content_digest: None,
                    content_digest_encoding: None,
                    policy_uid: None,
                    base_content_digest: None,
                }),
                scope: Some(PlanScope {
                    kind: "MembershipBundle".into(),
                    operation: ScopedPlanOperation::Activate,
                    bundle_hash: bundle_hash.into(),
                }),
            },
        );
        plan.metadata.owner_references = request.controller_owner_ref(&()).map(|owner| vec![owner]);
        plan.status = Some(PostgresPolicyPlanStatus {
            phase: PlanPhase::Applied,
            ..Default::default()
        });
        plan
    }

    /// Membership keys the overlay takes from one request that is `Applying`
    /// with a valid, request-owned activation plan.
    fn overlay_keys(
        entitlement: Option<RequesterEntitlement>,
        status: EphemeralAccessRequestStatus,
    ) -> BTreeSet<MembershipKey> {
        let mut target = PostgresPolicy::new(
            "target",
            serde_json::from_value(serde_json::json!({
                "connection": {"secretRef": {"name": "database"}},
            }))
            .expect("minimal PostgresPolicy spec"),
        );
        target.metadata.uid = Some("target-uid".into());
        let mut request = request_with(entitlement);
        let bundle_hash = status
            .resolved_access
            .as_ref()
            .expect("resolved")
            .bundle_hash
            .clone();
        request.status = Some(status);
        let plan = activation_plan_for(&request, &bundle_hash);
        active_owner_keys_from_resources(&target, &[request], &[plan], None, None)
    }

    fn granted() -> BTreeSet<MembershipKey> {
        BTreeSet::from([("readonly".to_string(), "alice".to_string())])
    }

    #[test]
    fn overlay_admits_requests_that_need_no_approval() {
        for entitlement in [None, ENTITLED] {
            // Resolved by a controller that predates the requirement.
            assert_eq!(
                overlay_keys(
                    entitlement,
                    resolved_status(EphemeralAccessRequestPhase::Applying, None, None)
                ),
                granted()
            );
            assert_eq!(
                overlay_keys(
                    entitlement,
                    resolved_status(
                        EphemeralAccessRequestPhase::Applying,
                        Some(NOT_REQUIRED),
                        None
                    )
                ),
                granted()
            );
        }
    }

    #[test]
    fn overlay_refuses_unapproved_requests_that_need_approval() {
        // An unentitled request reaching Applying without an approval is the
        // state a faulty controller would produce. It grants nothing, whatever
        // requirement status claims.
        for recorded in [None, Some(NOT_REQUIRED), Some(STANDARD), Some(ESCALATED)] {
            assert!(
                overlay_keys(
                    UNENTITLED,
                    resolved_status(EphemeralAccessRequestPhase::Applying, recorded, None)
                )
                .is_empty(),
                "recorded {recorded:?}"
            );
        }

        let approved = resolved_status(
            EphemeralAccessRequestPhase::Applying,
            Some(ESCALATED),
            Some("approver@example.com"),
        );
        assert_eq!(overlay_keys(UNENTITLED, approved.clone()), granted());

        // An approval for a different bundle does not count.
        let mut other_hash = approved.clone();
        other_hash.conditions[0].bundle_hash = Some("sha256:other".into());
        assert!(overlay_keys(UNENTITLED, other_hash).is_empty());

        // Nor one that does not attest the escalation.
        let mut unattested = approved;
        unattested.conditions[0].approval_requirement = None;
        assert!(overlay_keys(UNENTITLED, unattested).is_empty());

        // Nor the requester's own approval.
        assert!(
            overlay_keys(
                UNENTITLED,
                resolved_status(
                    EphemeralAccessRequestPhase::Applying,
                    Some(ESCALATED),
                    Some("requester@example.com")
                )
            )
            .is_empty()
        );

        // The same gate holds for an entitled request on a Required policy.
        assert!(
            overlay_keys(
                ENTITLED,
                resolved_status(EphemeralAccessRequestPhase::Applying, Some(STANDARD), None)
            )
            .is_empty()
        );
        assert_eq!(
            overlay_keys(
                ENTITLED,
                resolved_status(
                    EphemeralAccessRequestPhase::Applying,
                    Some(STANDARD),
                    Some("approver@example.com")
                )
            ),
            granted()
        );
    }
}

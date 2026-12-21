//! Bounded retention of entitlement-denied `EphemeralAccessRequest`s.
//!
//! A requester without the logical `use` verb can still create requests, and
//! each one the operator denies stays in the cluster as the record of that
//! attempt. Left unbounded, those records are a way to fill a namespace's
//! object quota. This module decides which of them to delete.
//!
//! It mirrors terminal-plan retention ([`crate::plan::PlanRetention`]): count
//! bounds, oldest first, operator-level environment variables validated at
//! startup, and `pgroles.io/keep=true` as the per-object exemption. It
//! deliberately has no age floor: a floor would let a flood hold quota for the
//! whole floor period.
//!
//! Only denials the operator recorded for a missing entitlement are ever
//! selected. A reviewer's denial, and every other phase, is left alone.

use std::collections::BTreeMap;
use std::sync::Arc;

use kube::ResourceExt;

use crate::crd::{
    EphemeralAccessRequest, EphemeralAccessRequestPhase, REASON_REQUESTER_NOT_ENTITLED,
    is_retention_exempt,
};

/// How many entitlement denials are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntitlementDenialRetention {
    /// Kept per requester username in each namespace, so one caller's flood
    /// evicts only that caller's records.
    pub per_requester: usize,
    /// Kept per namespace across all requesters, which bounds the total when
    /// many identities are used.
    pub ceiling: usize,
}

impl Default for EntitlementDenialRetention {
    fn default() -> Self {
        Self {
            per_requester: 5,
            ceiling: 200,
        }
    }
}

impl EntitlementDenialRetention {
    /// Overrides [`EntitlementDenialRetention::per_requester`].
    pub const ENV_PER_REQUESTER: &'static str = "EPHEMERAL_REQUEST_RETENTION_UNENTITLED";
    /// Overrides [`EntitlementDenialRetention::ceiling`].
    pub const ENV_CEILING: &'static str = "EPHEMERAL_REQUEST_RETENTION_UNENTITLED_CEILING";

    /// Resolve the bounds from the process environment.
    ///
    /// Unset variables keep their defaults. An invalid value is an error, not
    /// a fallback: this is called once at startup, where refusing to start is
    /// the failure an operator of the operator will see.
    pub fn from_env() -> Result<Self, EntitlementDenialRetentionConfigError> {
        let mut resolved = BTreeMap::new();
        for variable in [Self::ENV_PER_REQUESTER, Self::ENV_CEILING] {
            match std::env::var(variable) {
                Ok(value) => {
                    resolved.insert(variable, value);
                }
                Err(std::env::VarError::NotPresent) => {}
                Err(std::env::VarError::NotUnicode(_)) => {
                    return Err(EntitlementDenialRetentionConfigError::NotUnicode { variable });
                }
            }
        }
        Self::from_lookup(|variable| resolved.get(variable).cloned())
    }

    /// [`Self::from_env`] over an arbitrary lookup, so parsing is testable
    /// without mutating process-global environment state.
    fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, EntitlementDenialRetentionConfigError> {
        let defaults = Self::default();
        let retention = Self {
            per_requester: count_bound(&lookup, Self::ENV_PER_REQUESTER, defaults.per_requester)?,
            ceiling: count_bound(&lookup, Self::ENV_CEILING, defaults.ceiling)?,
        };
        // A ceiling below the per-requester bound would silently override it.
        if retention.ceiling < retention.per_requester {
            return Err(EntitlementDenialRetentionConfigError::CeilingBelowCount {
                ceiling: retention.ceiling,
                count: retention.per_requester,
            });
        }
        Ok(retention)
    }
}

fn count_bound(
    lookup: impl Fn(&str) -> Option<String>,
    variable: &'static str,
    default: usize,
) -> Result<usize, EntitlementDenialRetentionConfigError> {
    match lookup(variable) {
        None => Ok(default),
        Some(value) => value
            .trim()
            .parse()
            .map_err(|_| EntitlementDenialRetentionConfigError::InvalidCount { variable, value }),
    }
}

/// Why [`EntitlementDenialRetention::from_env`] refused the environment.
#[derive(Debug, thiserror::Error)]
pub enum EntitlementDenialRetentionConfigError {
    #[error("{variable} must be a non-negative integer, got {value:?}")]
    InvalidCount {
        variable: &'static str,
        value: String,
    },
    #[error(
        "EPHEMERAL_REQUEST_RETENTION_UNENTITLED_CEILING ({ceiling}) is below \
         EPHEMERAL_REQUEST_RETENTION_UNENTITLED ({count}); a ceiling under the per-requester \
         bound would override it"
    )]
    CeilingBelowCount { ceiling: usize, count: usize },
    #[error("{variable} is set to a value that is not valid Unicode")]
    NotUnicode { variable: &'static str },
}

/// Is this a denial the operator recorded because the requester lacked `use`?
fn is_entitlement_denial(request: &EphemeralAccessRequest) -> bool {
    request.status.as_ref().is_some_and(|status| {
        status.phase == EphemeralAccessRequestPhase::Denied
            && status.conditions.iter().any(|condition| {
                condition.condition_type == "Denied"
                    && condition.status == "True"
                    && condition.reason.as_deref() == Some(REASON_REQUESTER_NOT_ENTITLED)
            })
    })
}

/// When the denial was recorded, as epoch seconds: `status.endedAt`, falling
/// back to the creation time when it is absent or unreadable.
fn denied_epoch_secs(request: &EphemeralAccessRequest) -> i64 {
    request
        .status
        .as_ref()
        .and_then(|status| status.ended_at.as_deref())
        .and_then(|value| value.parse::<jiff::Timestamp>().ok())
        .map(|timestamp| timestamp.as_second())
        .or_else(|| {
            request
                .metadata
                .creation_timestamp
                .as_ref()
                .map(|timestamp| timestamp.0.as_second())
        })
        .unwrap_or(i64::MAX)
}

/// Which entitlement denials retention deletes, given every cached request in
/// one namespace.
///
/// The newest `per_requester` are kept for each requester username; of what
/// that leaves, the newest `ceiling` are kept for the namespace. A request
/// labelled `pgroles.io/keep=true` is never selected and does not count
/// against either bound. A request already being deleted is ignored.
pub fn entitlement_denials_to_evict(
    requests: &[Arc<EphemeralAccessRequest>],
    retention: EntitlementDenialRetention,
) -> Vec<Arc<EphemeralAccessRequest>> {
    let mut candidates: Vec<&Arc<EphemeralAccessRequest>> = requests
        .iter()
        .filter(|request| {
            is_entitlement_denial(request)
                && !is_retention_exempt(request.as_ref())
                && request.metadata.deletion_timestamp.is_none()
        })
        .collect();
    // Newest first. Name breaks ties so the choice is deterministic when
    // several denials share a second.
    candidates.sort_by(|a, b| {
        denied_epoch_secs(b)
            .cmp(&denied_epoch_secs(a))
            .then_with(|| b.name_any().cmp(&a.name_any()))
    });

    let mut evict = Vec::new();
    let mut kept_for_requester: BTreeMap<&str, usize> = BTreeMap::new();
    let mut kept_in_namespace = 0usize;
    for request in candidates {
        let kept = kept_for_requester
            .entry(request.spec.requested_by.username.as_str())
            .or_default();
        if *kept >= retention.per_requester || kept_in_namespace >= retention.ceiling {
            evict.push(Arc::clone(request));
            continue;
        }
        *kept += 1;
        kept_in_namespace += 1;
    }
    evict
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crd::{
        DecisionActor, EphemeralAccessCondition, EphemeralAccessRequestSpec,
        EphemeralAccessRequestStatus, EphemeralAccessSubject, LABEL_KEEP, LocalObjectReference,
        RequesterEntitlement,
    };

    fn denial(name: &str, requester: &str, ended_at_second: u8) -> Arc<EphemeralAccessRequest> {
        Arc::new(request(
            name,
            requester,
            EphemeralAccessRequestPhase::Denied,
            Some(REASON_REQUESTER_NOT_ENTITLED),
            ended_at_second,
        ))
    }

    fn request(
        name: &str,
        requester: &str,
        phase: EphemeralAccessRequestPhase,
        denied_reason: Option<&str>,
        ended_at_second: u8,
    ) -> EphemeralAccessRequest {
        let mut request = EphemeralAccessRequest::new(
            name,
            EphemeralAccessRequestSpec {
                access_policy_ref: LocalObjectReference {
                    name: "access".into(),
                },
                subject: EphemeralAccessSubject {
                    role: "alice".into(),
                },
                requested_by: DecisionActor {
                    username: requester.into(),
                    uid: None,
                    groups: Vec::new(),
                },
                requested_duration: None,
                justification: None,
                entitlement: Some(RequesterEntitlement::Unentitled),
            },
        );
        request.metadata.namespace = Some("ns".into());
        request.metadata.uid = Some(format!("uid-{name}"));
        request.status = Some(EphemeralAccessRequestStatus {
            phase,
            conditions: denied_reason
                .map(|reason| EphemeralAccessCondition {
                    condition_type: "Denied".into(),
                    status: "True".into(),
                    reason: Some(reason.into()),
                    message: None,
                    last_transition_time: None,
                    bundle_hash: None,
                    granted_duration: None,
                    approval_requirement: None,
                })
                .into_iter()
                .collect(),
            ended_at: Some(format!("2026-08-11T00:00:{ended_at_second:02}Z")),
            ..Default::default()
        });
        request
    }

    fn names(evicted: &[Arc<EphemeralAccessRequest>]) -> Vec<String> {
        let mut names: Vec<_> = evicted.iter().map(|request| request.name_any()).collect();
        names.sort();
        names
    }

    fn bounds(per_requester: usize, ceiling: usize) -> EntitlementDenialRetention {
        EntitlementDenialRetention {
            per_requester,
            ceiling,
        }
    }

    #[test]
    fn keeps_the_newest_per_requester_and_evicts_the_oldest_beyond_it() {
        // Deliberately not in age order, so the order comes from endedAt.
        let requests = vec![
            denial("a-new", "alice", 30),
            denial("a-old", "alice", 10),
            denial("a-mid", "alice", 20),
            denial("b-only", "bob", 5),
        ];
        assert_eq!(
            names(&entitlement_denials_to_evict(&requests, bounds(2, 200))),
            ["a-old"]
        );
        // Exactly at the bound nothing is evicted.
        assert!(entitlement_denials_to_evict(&requests, bounds(3, 200)).is_empty());
        assert_eq!(
            names(&entitlement_denials_to_evict(&requests, bounds(1, 200))),
            ["a-mid", "a-old"]
        );
        assert_eq!(
            names(&entitlement_denials_to_evict(&requests, bounds(0, 0))),
            ["a-mid", "a-new", "a-old", "b-only"]
        );
    }

    #[test]
    fn one_requesters_flood_never_evicts_another_requesters_record() {
        let mut requests: Vec<_> = (0..10)
            .map(|second| denial(&format!("flood-{second}"), "mallory", 10 + second))
            .collect();
        // Older than every flood record.
        requests.push(denial("bob-old", "bob", 1));
        let evicted = entitlement_denials_to_evict(&requests, bounds(2, 200));
        assert_eq!(evicted.len(), 8);
        assert!(
            evicted
                .iter()
                .all(|request| request.spec.requested_by.username == "mallory")
        );
        assert!(!names(&evicted).contains(&"flood-9".to_string()));
        assert!(!names(&evicted).contains(&"flood-8".to_string()));
    }

    #[test]
    fn namespace_ceiling_bounds_many_identities_oldest_first() {
        let requests: Vec<_> = (0..5)
            .map(|second| denial(&format!("r{second}"), &format!("user-{second}"), second))
            .collect();
        // Each requester is within the per-requester bound; the ceiling is not.
        assert_eq!(
            names(&entitlement_denials_to_evict(&requests, bounds(1, 3))),
            ["r0", "r1"]
        );
        assert!(entitlement_denials_to_evict(&requests, bounds(1, 5)).is_empty());
    }

    #[test]
    fn kept_and_deleting_requests_are_neither_evicted_nor_counted() {
        let mut kept = (*denial("kept", "alice", 1)).clone();
        kept.metadata.labels = Some(BTreeMap::from([(LABEL_KEEP.to_string(), "true".into())]));
        let mut not_kept = (*denial("labelled-false", "alice", 2)).clone();
        not_kept.metadata.labels = Some(BTreeMap::from([(LABEL_KEEP.to_string(), "false".into())]));
        let mut deleting = (*denial("deleting", "alice", 3)).clone();
        deleting.metadata.deletion_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                "2026-08-11T00:01:00Z".parse().expect("timestamp"),
            ));
        let requests = vec![
            Arc::new(kept),
            Arc::new(not_kept),
            Arc::new(deleting),
            denial("newer", "alice", 4),
            denial("newest", "alice", 5),
        ];
        // Two are kept by count; the kept-labelled and deleting ones did not
        // use up that allowance, and only a `true` label exempts.
        assert_eq!(
            names(&entitlement_denials_to_evict(&requests, bounds(2, 200))),
            ["labelled-false"]
        );
    }

    #[test]
    fn reviewer_denials_and_other_phases_are_never_selected() {
        let requests = vec![
            Arc::new(request(
                "reviewer-denied",
                "alice",
                EphemeralAccessRequestPhase::Denied,
                Some("DeniedByReviewer"),
                1,
            )),
            Arc::new(request(
                "cancelled",
                "alice",
                EphemeralAccessRequestPhase::Cancelled,
                None,
                2,
            )),
            // The condition is recorded but the phase has not followed yet.
            Arc::new(request(
                "denial-in-flight",
                "alice",
                EphemeralAccessRequestPhase::Pending,
                Some(REASON_REQUESTER_NOT_ENTITLED),
                3,
            )),
            Arc::new(request(
                "ended",
                "alice",
                EphemeralAccessRequestPhase::Ended,
                None,
                4,
            )),
        ];
        assert!(entitlement_denials_to_evict(&requests, bounds(0, 0)).is_empty());
    }

    #[test]
    fn a_false_denied_condition_is_not_an_entitlement_denial() {
        let mut not_true = request(
            "not-true",
            "alice",
            EphemeralAccessRequestPhase::Denied,
            Some(REASON_REQUESTER_NOT_ENTITLED),
            1,
        );
        not_true.status.as_mut().unwrap().conditions[0].status = "False".into();
        assert!(entitlement_denials_to_evict(&[Arc::new(not_true)], bounds(0, 0)).is_empty());
    }

    #[test]
    fn a_denial_without_ended_at_orders_by_creation_time() {
        let mut undated = (*denial("undated", "alice", 0)).clone();
        undated.status.as_mut().unwrap().ended_at = None;
        undated.metadata.creation_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                "2026-08-10T00:00:00Z".parse().expect("timestamp"),
            ));
        let requests = vec![Arc::new(undated), denial("dated", "alice", 1)];
        assert_eq!(
            names(&entitlement_denials_to_evict(&requests, bounds(1, 200))),
            ["undated"]
        );
    }

    #[test]
    fn bounds_default_and_parse_from_the_environment() {
        assert_eq!(
            EntitlementDenialRetention::from_lookup(|_| None).unwrap(),
            bounds(5, 200)
        );
        let lookup = |variable: &str| match variable {
            "EPHEMERAL_REQUEST_RETENTION_UNENTITLED" => Some(" 2 ".to_string()),
            "EPHEMERAL_REQUEST_RETENTION_UNENTITLED_CEILING" => Some("7".to_string()),
            _ => None,
        };
        assert_eq!(
            EntitlementDenialRetention::from_lookup(lookup).unwrap(),
            bounds(2, 7)
        );
        // Equal bounds are a valid configuration.
        assert_eq!(
            EntitlementDenialRetention::from_lookup(|_| Some("9".to_string())).unwrap(),
            bounds(9, 9)
        );
    }

    #[test]
    fn invalid_bounds_are_refused() {
        for value in ["", "-1", "five", "1.5"] {
            let error = EntitlementDenialRetention::from_lookup(|variable| {
                (variable == EntitlementDenialRetention::ENV_PER_REQUESTER)
                    .then(|| value.to_string())
            })
            .expect_err("invalid count must be refused");
            assert!(
                matches!(
                    error,
                    EntitlementDenialRetentionConfigError::InvalidCount { variable, .. }
                        if variable == EntitlementDenialRetention::ENV_PER_REQUESTER
                ),
                "{value:?}: {error}"
            );
        }
        let error = EntitlementDenialRetention::from_lookup(|variable| {
            Some(
                if variable == EntitlementDenialRetention::ENV_CEILING {
                    "4"
                } else {
                    "5"
                }
                .to_string(),
            )
        })
        .expect_err("a ceiling below the per-requester bound must be refused");
        assert!(matches!(
            error,
            EntitlementDenialRetentionConfigError::CeilingBelowCount {
                ceiling: 4,
                count: 5
            }
        ));
    }
}

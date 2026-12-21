//! Password generation and Kubernetes Secret management for operator-generated passwords.

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::ResourceExt;
use kube::api::{Api, ObjectMeta, Patch, PatchParams, PostParams};
use rand::RngExt;
use std::collections::BTreeMap;

use crate::crd::{GeneratePasswordSpec, PostgresPolicy};

/// Default password length when not specified in the CRD.
pub const DEFAULT_PASSWORD_LENGTH: u32 = 32;

/// Minimum allowed password length.
pub const MIN_PASSWORD_LENGTH: u32 = 16;

/// Maximum allowed password length.
pub const MAX_PASSWORD_LENGTH: u32 = 128;

/// Maximum length for a Kubernetes Secret name. A Secret name is an RFC 1123
/// DNS subdomain like any other resource name.
pub const MAX_SECRET_NAME_LENGTH: usize = crate::k8s_names::MAX_RESOURCE_NAME_LENGTH;

/// Fixed key used to store the SCRAM verifier in generated Secrets.
pub const GENERATED_VERIFIER_KEY: &str = "verifier";

/// Policy annotation holding the UIDs of the generated Secrets the policy
/// trusts, as a JSON object keyed by role name.
///
/// The operator keeps the same map in `status.generated_secret_uids` and
/// trusts a Secret pinned in either copy. The annotation survives an API
/// server whose installed CRD predates the status field and prunes it; the
/// status survives a `kubectl replace` of the policy, which drops annotations
/// the manifest does not name.
pub const GENERATED_SECRET_UIDS_ANNOTATION: &str = "pgroles.io/generated-secret-uids";

/// Policy annotation holding, per role, a commitment to the password of a
/// generated Secret the operator is about to create. Mirrored in
/// `status.generated_secret_pending` and cleared once the Secret's UID is
/// pinned.
pub const GENERATED_SECRET_PENDING_ANNOTATION: &str = "pgroles.io/generated-secret-pending";

/// Extra attempts at pinning a just-created Secret before giving up.
const PIN_RETRIES: u32 = 3;

/// Character set for generated passwords: alphanumeric + common symbols.
const CHARSET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*-_=+";

/// Generate a random password of the given length.
pub fn generate_password(length: u32) -> String {
    let length = length.clamp(MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH) as usize;
    let mut rng = rand::rng();
    (0..length)
        .map(|_| {
            let idx = rng.random_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// Compute the Secret name for an operator-generated password.
pub fn generated_secret_name(
    policy_name: &str,
    role_name: &str,
    spec: &GeneratePasswordSpec,
) -> String {
    spec.secret_name
        .clone()
        .unwrap_or_else(|| default_generated_secret_name(policy_name, role_name))
}

/// Compute the Secret key for an operator-generated password.
pub fn generated_secret_key(spec: &GeneratePasswordSpec) -> String {
    spec.secret_key
        .clone()
        .unwrap_or_else(|| "password".to_string())
}

fn default_generated_secret_name(policy_name: &str, role_name: &str) -> String {
    let policy = crate::k8s_names::sanitize_dns_label_segment(policy_name, "policy");
    let role = crate::k8s_names::sanitize_dns_label_segment(role_name, "role");
    let name = format!("{policy}-pgr-{role}");
    let truncated = crate::k8s_names::truncate_name_prefix(&name, MAX_SECRET_NAME_LENGTH);
    if truncated.is_empty() {
        "pgroles-generated-password".to_string()
    } else {
        truncated.to_string()
    }
}

fn secret_source_version(secret: &Secret, secret_name: &str, secret_key: &str) -> String {
    let resource_version = secret
        .metadata
        .resource_version
        .as_deref()
        .unwrap_or("unknown");
    format!("{secret_name}:{secret_key}:{resource_version}")
}

pub fn missing_generated_secret_source_version(secret_name: &str, secret_key: &str) -> String {
    format!("{secret_name}:{secret_key}:missing")
}

/// How an existing generated Secret earned the policy's trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretTrust {
    /// Its UID is pinned in both copies of the record. Nothing to write.
    Pinned,
    /// The policy's own records vouch for it: a UID pin in one copy, a status
    /// record that this exact Secret version was applied, or the commitment
    /// written just before the operator created it. Pinning it changes no
    /// password, so it needs no approval.
    Recorded,
    /// Trusted only because the role sets `adoptExistingSecret`. Pinned when
    /// the approved plan that applies its password executes.
    Adopted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedPasswordSecret {
    pub password: String,
    pub source_version: String,
    /// Server-assigned UID of the Secret the password came from.
    pub uid: String,
    pub trust: SecretTrust,
}

/// What the PostgresPolicy says about which generated Secret it trusts.
///
/// Every anchor is read from the policy, never from the Secret: whoever can
/// create a Secret controls everything on it except its server-assigned UID
/// and resourceVersion, so labels, annotations and ownerReferences on the
/// Secret prove nothing. Writing to the policy, on the other hand, already
/// lets a caller choose the role's password through `secretRef`.
#[derive(Debug, Default)]
struct TrustAnchors {
    status_uid: Option<String>,
    annotation_uid: Option<String>,
    status_pending: Option<String>,
    annotation_pending: Option<String>,
    recorded_source_version: Option<String>,
    adopt_existing: bool,
}

impl TrustAnchors {
    fn from_policy(policy: &PostgresPolicy, role_name: &str, spec: &GeneratePasswordSpec) -> Self {
        let status = policy.status.as_ref();
        Self {
            status_uid: status
                .and_then(|status| status.generated_secret_uids.get(role_name))
                .cloned(),
            annotation_uid: annotation_map(policy, GENERATED_SECRET_UIDS_ANNOTATION)
                .remove(role_name),
            status_pending: status
                .and_then(|status| status.generated_secret_pending.get(role_name))
                .cloned(),
            annotation_pending: annotation_map(policy, GENERATED_SECRET_PENDING_ANNOTATION)
                .remove(role_name),
            recorded_source_version: status
                .and_then(|status| status.applied_password_source_versions.get(role_name))
                .cloned(),
            adopt_existing: spec.adopt_existing_secret.unwrap_or(false),
        }
    }
}

/// Parse a role-keyed JSON map kept in a policy annotation.
///
/// A value that does not parse records nothing, so a hand-mangled annotation
/// fails closed rather than trusting anything.
fn annotation_map(policy: &PostgresPolicy, key: &str) -> BTreeMap<String, String> {
    policy
        .metadata
        .annotations
        .as_ref()
        .and_then(|annotations| annotations.get(key))
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default()
}

/// Commitment to a password the operator is about to store in a new Secret.
///
/// Recorded on the policy before the Secret is created, so that a Secret left
/// behind by a crash before its UID was pinned can still be recognised as the
/// operator's own. It is only ever computed over operator-generated passwords,
/// which are long and uniformly random, so publishing the digest on the policy
/// does not help anyone recover the password.
fn password_commitment(password: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"pgroles.io/generated-secret/v1\0");
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("sha256:{hex}")
}

/// Decide whether an existing Secret may supply the role's password.
///
/// Returns `None` when it may not. `password` is the Secret's value at the
/// role's key, if it has one; it is only compared against a commitment.
fn decide_secret_trust(
    secret_uid: Option<&str>,
    source_version: &str,
    password: Option<&str>,
    anchors: &TrustAnchors,
) -> Option<SecretTrust> {
    let uid = secret_uid.filter(|uid| !uid.is_empty())?;
    let in_status = anchors.status_uid.as_deref() == Some(uid);
    let in_annotation = anchors.annotation_uid.as_deref() == Some(uid);
    if in_status && in_annotation {
        return Some(SecretTrust::Pinned);
    }
    let recorded = anchors.recorded_source_version.as_deref() == Some(source_version);
    let committed = password
        .filter(|password| !password.is_empty())
        .is_some_and(|password| {
            let commitment = password_commitment(password);
            anchors.status_pending.as_deref() == Some(commitment.as_str())
                || anchors.annotation_pending.as_deref() == Some(commitment.as_str())
        });
    if in_status || in_annotation || recorded || committed {
        Some(SecretTrust::Recorded)
    } else if anchors.adopt_existing {
        Some(SecretTrust::Adopted)
    } else {
        None
    }
}

fn generated_password_from_existing_secret(
    secret: &Secret,
    secret_name: &str,
    secret_key: &str,
    policy_name: &str,
    role_name: &str,
    anchors: &TrustAnchors,
) -> Result<GeneratedPasswordSecret, PasswordError> {
    let source_version = secret_source_version(secret, secret_name, secret_key);
    let value = secret
        .data
        .as_ref()
        .and_then(|data| data.get(secret_key))
        .map(|bytes| String::from_utf8(bytes.0.clone()));
    let password = value.as_ref().and_then(|value| value.as_deref().ok());

    // Trust first: the contents of an untrusted Secret are never inspected
    // beyond the commitment comparison, and never reported.
    let trust = decide_secret_trust(
        secret.metadata.uid.as_deref(),
        &source_version,
        password,
        anchors,
    )
    .ok_or_else(|| PasswordError::UntrustedGeneratedSecret {
        secret: secret_name.to_string(),
        policy: policy_name.to_string(),
        role: role_name.to_string(),
    })?;

    let password = match value {
        Some(Ok(password)) => password,
        _ => {
            return Err(PasswordError::MissingKey {
                secret: secret_name.to_string(),
                key: secret_key.to_string(),
            });
        }
    };
    if password.is_empty() {
        return Err(PasswordError::EmptyPassword {
            secret: secret_name.to_string(),
            key: secret_key.to_string(),
        });
    }

    Ok(GeneratedPasswordSecret {
        password,
        source_version,
        uid: secret.metadata.uid.clone().unwrap_or_default(),
        trust,
    })
}

fn kube_error(secret_name: &str, err: kube::Error) -> PasswordError {
    PasswordError::KubeApi {
        secret: secret_name.to_string(),
        source: Box::new(err),
    }
}

/// Read an existing generated Secret, if any, and authenticate it against
/// `policy`.
///
/// `policy` may be a slightly stale cached copy. A record written by the
/// previous reconcile may not have reached it yet, so a rejection is
/// re-checked once against the policy as the API server holds it now.
///
/// `allow_adoption` is false at execution time: adoption is decided while
/// planning, so the approved plan already names the adopted Secret, and a
/// Secret that appears after that must not slip in under the opt-in.
async fn read_trusted_generated_secret(
    client: &kube::Client,
    namespace: &str,
    policy: &PostgresPolicy,
    role_name: &str,
    spec: &GeneratePasswordSpec,
    allow_adoption: bool,
) -> Result<Option<GeneratedPasswordSecret>, PasswordError> {
    let secrets_api: Api<Secret> = Api::namespaced(client.clone(), namespace);
    let policy_name = policy.name_any();
    let secret_name = generated_secret_name(&policy_name, role_name, spec);
    let secret_key = generated_secret_key(spec);

    let Some(existing) = secrets_api
        .get_opt(&secret_name)
        .await
        .map_err(|err| kube_error(&secret_name, err))?
    else {
        return Ok(None);
    };

    let anchors_for = |policy: &PostgresPolicy| {
        let mut anchors = TrustAnchors::from_policy(policy, role_name, spec);
        anchors.adopt_existing &= allow_adoption;
        anchors
    };
    let read = |anchors: &TrustAnchors| {
        generated_password_from_existing_secret(
            &existing,
            &secret_name,
            &secret_key,
            &policy_name,
            role_name,
            anchors,
        )
    };
    match read(&anchors_for(policy)) {
        Err(PasswordError::UntrustedGeneratedSecret { .. }) => {
            let policies: Api<PostgresPolicy> = Api::namespaced(client.clone(), namespace);
            let latest = policies
                .get(&policy_name)
                .await
                .map_err(|err| kube_error(&secret_name, err))?;
            read(&anchors_for(&latest)).map(Some)
        }
        other => other.map(Some),
    }
}

/// Read the generated Secret for a role without writing anything.
///
/// Returns `None` when no Secret exists. An existing Secret that the policy
/// does not trust is an error: its contents must never reach PostgreSQL.
pub async fn get_generated_secret(
    client: kube::Client,
    namespace: &str,
    policy: &PostgresPolicy,
    role_name: &str,
    spec: &GeneratePasswordSpec,
) -> Result<Option<GeneratedPasswordSecret>, PasswordError> {
    read_trusted_generated_secret(&client, namespace, policy, role_name, spec, true).await
}

/// A record the operator keeps on the policy about a role's generated Secret.
#[derive(Debug, Clone, Copy)]
enum PolicyRecord<'a> {
    /// The UID of the Secret the policy trusts. Clears any commitment.
    Pin(&'a str),
    /// A commitment to the password of a Secret about to be created.
    Pending(&'a str),
}

/// Write `record` for `role_name` to both the policy annotation and status.
///
/// See [`GENERATED_SECRET_UIDS_ANNOTATION`] for why there are two copies.
/// Each write is skipped when the policy already holds the record.
async fn write_policy_record(
    client: &kube::Client,
    namespace: &str,
    policy_name: &str,
    role_name: &str,
    secret_name: &str,
    record: PolicyRecord<'_>,
) -> Result<(), PasswordError> {
    let policies: Api<PostgresPolicy> = Api::namespaced(client.clone(), namespace);
    let latest = policies
        .get(policy_name)
        .await
        .map_err(|err| kube_error(secret_name, err))?;

    let mut uids = annotation_map(&latest, GENERATED_SECRET_UIDS_ANNOTATION);
    let mut pending = annotation_map(&latest, GENERATED_SECRET_PENDING_ANNOTATION);
    let (uid_value, pending_value) = match record {
        PolicyRecord::Pin(uid) => (Some(uid), None),
        PolicyRecord::Pending(commitment) => (None, Some(commitment)),
    };
    let encode = |map: &BTreeMap<String, String>| -> serde_json::Value {
        if map.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::Value::String(
                serde_json::to_string(map).expect("a string map always serializes"),
            )
        }
    };

    let mut annotation_patch = serde_json::Map::new();
    if let Some(uid) = uid_value
        && uids.get(role_name).map(String::as_str) != Some(uid)
    {
        uids.insert(role_name.to_string(), uid.to_string());
        annotation_patch.insert(GENERATED_SECRET_UIDS_ANNOTATION.to_string(), encode(&uids));
    }
    let pending_changed = match pending_value {
        Some(commitment) => {
            pending.insert(role_name.to_string(), commitment.to_string())
                != Some(commitment.to_string())
        }
        None => pending.remove(role_name).is_some(),
    };
    if pending_changed {
        annotation_patch.insert(
            GENERATED_SECRET_PENDING_ANNOTATION.to_string(),
            encode(&pending),
        );
    }
    if !annotation_patch.is_empty() {
        let patch = serde_json::json!({ "metadata": { "annotations": annotation_patch } });
        policies
            .patch(policy_name, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .map_err(|err| kube_error(secret_name, err))?;
    }

    let status = latest.status.as_ref();
    let status_uid = status.and_then(|status| status.generated_secret_uids.get(role_name));
    let status_pending = status.and_then(|status| status.generated_secret_pending.get(role_name));
    let mut status_patch = serde_json::Map::new();
    if let Some(uid) = uid_value
        && status_uid.map(String::as_str) != Some(uid)
    {
        status_patch.insert(
            "generated_secret_uids".to_string(),
            serde_json::json!({ role_name: uid }),
        );
    }
    match pending_value {
        Some(commitment) if status_pending.map(String::as_str) != Some(commitment) => {
            status_patch.insert(
                "generated_secret_pending".to_string(),
                serde_json::json!({ role_name: commitment }),
            );
        }
        None if status_pending.is_some() => {
            status_patch.insert(
                "generated_secret_pending".to_string(),
                serde_json::json!({ role_name: null }),
            );
        }
        _ => {}
    }
    if !status_patch.is_empty() {
        let patch = serde_json::json!({ "status": status_patch });
        policies
            .patch_status(policy_name, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .map_err(|err| kube_error(secret_name, err))?;
    }
    Ok(())
}

/// Record `uid` as the generated Secret this policy trusts for `role_name`.
pub async fn pin_generated_secret_uid(
    client: &kube::Client,
    namespace: &str,
    policy_name: &str,
    role_name: &str,
    secret_name: &str,
    uid: &str,
) -> Result<(), PasswordError> {
    write_policy_record(
        client,
        namespace,
        policy_name,
        role_name,
        secret_name,
        PolicyRecord::Pin(uid),
    )
    .await?;
    tracing::info!(
        secret = %secret_name,
        role = %role_name,
        "pinned generated password Secret UID"
    );
    Ok(())
}

/// Ensure a Kubernetes Secret exists for a generated password, immediately
/// before the plan that uses it executes.
///
/// An existing Secret is used only if the policy's own records vouch for it;
/// the adoption opt-in does not apply here (see
/// [`read_trusted_generated_secret`]). Otherwise a commitment to
/// `planned_password` (the cleartext the plan's verifier was computed from)
/// is recorded on the policy, the Secret is created holding that password
/// with `ownerReferences` back to the `PostgresPolicy`, and its UID is pinned,
/// all before any SQL runs. A crash after creation but before pinning leaves a
/// Secret the commitment still vouches for.
///
/// The generated Secret includes both the cleartext password (for application
/// consumption) and the SCRAM-SHA-256 verifier, and its data is immutable.
pub async fn ensure_generated_secret(
    client: kube::Client,
    namespace: &str,
    policy: &PostgresPolicy,
    role_name: &str,
    spec: &GeneratePasswordSpec,
    planned_password: &str,
) -> Result<GeneratedPasswordSecret, PasswordError> {
    let secrets_api: Api<Secret> = Api::namespaced(client.clone(), namespace);
    let policy_name = policy.name_any();
    let secret_name = generated_secret_name(&policy_name, role_name, spec);
    let secret_key = generated_secret_key(spec);

    if let Some(mut existing) =
        read_trusted_generated_secret(&client, namespace, policy, role_name, spec, false).await?
    {
        tracing::debug!(
            secret = %secret_name,
            role = %role_name,
            "using existing generated password Secret"
        );
        if existing.trust != SecretTrust::Pinned {
            pin_generated_secret_uid(
                &client,
                namespace,
                &policy_name,
                role_name,
                &secret_name,
                &existing.uid,
            )
            .await?;
            existing.trust = SecretTrust::Pinned;
        }
        return Ok(existing);
    }

    let policy_uid = policy
        .metadata
        .uid
        .clone()
        .filter(|uid| !uid.is_empty())
        .ok_or_else(|| PasswordError::MissingPolicyUid {
            secret: secret_name.clone(),
            policy: policy_name.clone(),
        })?;

    // Nothing exists yet, so a failure here leaves nothing behind.
    write_policy_record(
        &client,
        namespace,
        &policy_name,
        role_name,
        &secret_name,
        PolicyRecord::Pending(&password_commitment(planned_password)),
    )
    .await?;

    let verifier = pgroles_core::scram::compute_verifier(
        planned_password,
        pgroles_core::scram::DEFAULT_ITERATIONS,
    );

    let owner_ref = OwnerReference {
        api_version: <PostgresPolicy as kube::Resource>::api_version(&()).to_string(),
        kind: <PostgresPolicy as kube::Resource>::kind(&()).to_string(),
        name: policy_name.clone(),
        uid: policy_uid,
        controller: Some(true),
        block_owner_deletion: Some(true),
    };

    let labels = BTreeMap::from([
        (
            "app.kubernetes.io/managed-by".to_string(),
            "pgroles-operator".to_string(),
        ),
        ("pgroles.io/policy".to_string(), policy_name.clone()),
        ("pgroles.io/role".to_string(), role_name.to_string()),
    ]);
    let annotations =
        BTreeMap::from([("pgroles.io/generated-at".to_string(), chrono_now_rfc3339())]);
    let data = BTreeMap::from([
        (
            secret_key.clone(),
            ByteString(planned_password.as_bytes().to_vec()),
        ),
        (
            GENERATED_VERIFIER_KEY.to_string(),
            ByteString(verifier.as_bytes().to_vec()),
        ),
    ]);

    let secret = Secret {
        metadata: ObjectMeta {
            name: Some(secret_name.clone()),
            namespace: Some(namespace.to_string()),
            owner_references: Some(vec![owner_ref]),
            labels: Some(labels),
            annotations: Some(annotations),
            ..Default::default()
        },
        data: Some(data),
        immutable: Some(true),
        ..Default::default()
    };

    let created = match secrets_api.create(&PostParams::default(), &secret).await {
        Ok(created) => created,
        Err(kube::Error::Api(ref api_err)) if api_err.code == 409 => {
            // Never consume the contents of a Secret that won a create race:
            // fail this apply before SQL. The retry trusts the winner only if
            // the policy's records vouch for it, as they do for a Secret an
            // operator replica created.
            tracing::warn!(
                secret = %secret_name,
                "generated Secret creation conflict; retrying before SQL"
            );
            return Err(PasswordError::CreateConflict {
                secret: secret_name,
            });
        }
        Err(err) => return Err(kube_error(&secret_name, err)),
    };
    tracing::info!(
        secret = %secret_name,
        role = %role_name,
        "created generated password Secret"
    );

    // Stop the process between creating the Secret and pinning its UID, so
    // that recovery through the commitment is exercised. Compiled out of
    // ordinary and release images.
    #[cfg(feature = "e2e-fault-injection")]
    if std::env::var("PGROLES_E2E_CRASH_BEFORE_GENERATED_SECRET_PIN")
        .ok()
        .as_deref()
        == Some(format!("{namespace}/{policy_name}").as_str())
    {
        eprintln!("E2E fault injection: generated Secret created; aborting before pinning it");
        std::process::abort();
    }

    // The commitment keeps the Secret trusted if this fails, so a transient
    // error only needs the next reconcile; a few retries save that round trip.
    let uid = created.metadata.uid.clone().unwrap_or_default();
    let mut attempt = 0;
    loop {
        match pin_generated_secret_uid(
            &client,
            namespace,
            &policy_name,
            role_name,
            &secret_name,
            &uid,
        )
        .await
        {
            Ok(()) => break,
            Err(err) if attempt < PIN_RETRIES && err.is_transient() => {
                attempt += 1;
                tracing::warn!(
                    secret = %secret_name,
                    attempt,
                    error = %err,
                    "pinning generated Secret UID failed; retrying"
                );
                tokio::time::sleep(std::time::Duration::from_millis(250 * u64::from(attempt)))
                    .await;
            }
            Err(err) => return Err(err),
        }
    }

    Ok(GeneratedPasswordSecret {
        password: planned_password.to_string(),
        source_version: secret_source_version(&created, &secret_name, &secret_key),
        uid,
        trust: SecretTrust::Pinned,
    })
}

/// Returns the current time as an RFC 3339 string.
///
/// Uses the same approach as the status module — no chrono dependency needed.
fn chrono_now_rfc3339() -> String {
    // Reuse the CRD helper which formats current time.
    crate::crd::now_rfc3339()
}

/// Errors from password generation and Secret management.
#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    #[error(
        "generated Secret \"{secret}\" for role \"{role}\" was not created by PostgresPolicy \"{policy}\"; \
         delete it to generate a new password, or set password.generate.adoptExistingSecret: true \
         on the role to use the password it holds"
    )]
    UntrustedGeneratedSecret {
        secret: String,
        policy: String,
        role: String,
    },

    #[error("PostgresPolicy \"{policy}\" has no UID for generated Secret \"{secret}\"")]
    MissingPolicyUid { secret: String, policy: String },

    #[error("generated Secret \"{secret}\" was created concurrently")]
    CreateConflict { secret: String },

    #[error("generated Secret \"{secret}\" is missing key \"{key}\"")]
    MissingKey { secret: String, key: String },

    #[error("generated Secret \"{secret}\" has empty password at key \"{key}\"")]
    EmptyPassword { secret: String, key: String },

    #[error("Kubernetes API error for Secret \"{secret}\": {source}")]
    KubeApi {
        secret: String,
        source: Box<kube::Error>,
    },
}

impl PasswordError {
    /// Returns `true` if this error is likely transient (network issues, API
    /// server unavailability) and should be retried with exponential backoff
    /// rather than waiting for the full policy interval.
    pub fn is_transient(&self) -> bool {
        match self {
            // A concurrent operator replica can legitimately win creation; the
            // retry authenticates its completed Secret before using it.
            PasswordError::CreateConflict { .. } => true,
            // Identity and data issues require intervention rather than a hot retry.
            PasswordError::UntrustedGeneratedSecret { .. }
            | PasswordError::MissingPolicyUid { .. }
            | PasswordError::MissingKey { .. }
            | PasswordError::EmptyPassword { .. } => false,
            // Kube API errors: transient unless it's a clear client error (4xx).
            PasswordError::KubeApi { source, .. } => {
                if let kube::Error::Api(status) = &**source {
                    // 4xx errors (except 409 Conflict and 429 Too Many Requests)
                    // are non-transient — they indicate a spec or RBAC problem.
                    let code = status.code;
                    !(400..500).contains(&code) || code == 409 || code == 429
                } else {
                    // Transport errors, timeouts, etc. are transient.
                    true
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = "orders-pgr-app:password:17";

    fn existing_secret(uid: &str) -> Secret {
        Secret {
            metadata: ObjectMeta {
                name: Some("orders-pgr-app".to_string()),
                uid: Some(uid.to_string()),
                resource_version: Some("17".to_string()),
                ..Default::default()
            },
            data: Some(BTreeMap::from([(
                "password".to_string(),
                ByteString(b"existing-password".to_vec()),
            )])),
            ..Default::default()
        }
    }

    fn read(
        secret: &Secret,
        anchors: &TrustAnchors,
    ) -> Result<GeneratedPasswordSecret, PasswordError> {
        generated_password_from_existing_secret(
            secret,
            "orders-pgr-app",
            "password",
            "orders",
            "app",
            anchors,
        )
    }

    fn pinned(status_uid: Option<&str>, annotation_uid: Option<&str>) -> TrustAnchors {
        TrustAnchors {
            status_uid: status_uid.map(str::to_string),
            annotation_uid: annotation_uid.map(str::to_string),
            ..Default::default()
        }
    }

    fn is_untrusted(result: Result<GeneratedPasswordSecret, PasswordError>) -> bool {
        matches!(result, Err(PasswordError::UntrustedGeneratedSecret { .. }))
    }

    #[test]
    fn secret_pinned_in_both_records_needs_no_pin() {
        let resolved = read(
            &existing_secret("uid-1"),
            &pinned(Some("uid-1"), Some("uid-1")),
        )
        .expect("pinned Secret is trusted");
        assert_eq!(resolved.password, "existing-password");
        assert_eq!(resolved.source_version, SOURCE);
        assert_eq!(resolved.uid, "uid-1");
        assert_eq!(resolved.trust, SecretTrust::Pinned);
    }

    #[test]
    fn secret_pinned_in_one_record_is_recorded_trust() {
        // Status alone: an annotation lost to `kubectl replace`.
        let status_only = read(&existing_secret("uid-1"), &pinned(Some("uid-1"), None))
            .expect("status pin is enough");
        assert_eq!(status_only.trust, SecretTrust::Recorded);
        // Annotation alone: a CRD that predates the status field.
        let annotation_only = read(&existing_secret("uid-1"), &pinned(None, Some("uid-1")))
            .expect("annotation pin is enough");
        assert_eq!(annotation_only.trust, SecretTrust::Recorded);
    }

    #[test]
    fn unpinned_secret_is_rejected_whatever_its_metadata_claims() {
        // Everything on the Secret except its UID and resourceVersion is
        // chosen by whoever created it, so a perfect imitation of the
        // operator's labels, annotations and ownerReference earns nothing.
        let mut forged = existing_secret("attacker-uid");
        forged.immutable = Some(true);
        forged.metadata.labels = Some(BTreeMap::from([(
            "app.kubernetes.io/managed-by".to_string(),
            "pgroles-operator".to_string(),
        )]));
        forged.metadata.owner_references = Some(vec![OwnerReference {
            api_version: "pgroles.io/v1alpha1".to_string(),
            kind: "PostgresPolicy".to_string(),
            name: "orders".to_string(),
            uid: "policy-uid".to_string(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        }]);

        assert!(is_untrusted(read(&forged, &TrustAnchors::default())));
        assert!(is_untrusted(read(
            &forged,
            &pinned(Some("uid-1"), Some("uid-1"))
        )));
    }

    #[test]
    fn recorded_source_version_trusts_only_that_exact_secret_version() {
        let anchors = TrustAnchors {
            recorded_source_version: Some(SOURCE.to_string()),
            ..Default::default()
        };
        let legacy =
            read(&existing_secret("uid-1"), &anchors).expect("recorded version is trusted");
        assert_eq!(legacy.trust, SecretTrust::Recorded);

        let mut replaced = existing_secret("uid-2");
        replaced.metadata.resource_version = Some("18".to_string());
        assert!(is_untrusted(read(&replaced, &anchors)));
    }

    #[test]
    fn creation_commitment_vouches_only_for_the_committed_password() {
        // A crash between creating the Secret and pinning its UID leaves only
        // the commitment written before creation.
        let commitment = password_commitment("existing-password");
        for anchors in [
            TrustAnchors {
                status_pending: Some(commitment.clone()),
                ..Default::default()
            },
            TrustAnchors {
                annotation_pending: Some(commitment.clone()),
                ..Default::default()
            },
        ] {
            let recovered = read(&existing_secret("uid-1"), &anchors).expect("committed");
            assert_eq!(recovered.trust, SecretTrust::Recorded);
        }

        // A Secret racing in under the same name with any other password is
        // not the operator's.
        let mut other = existing_secret("attacker-uid");
        other.data = Some(BTreeMap::from([(
            "password".to_string(),
            ByteString(b"attacker-password".to_vec()),
        )]));
        let anchors = TrustAnchors {
            status_pending: Some(commitment.clone()),
            annotation_pending: Some(commitment),
            ..Default::default()
        };
        assert!(is_untrusted(read(&other, &anchors)));
    }

    #[test]
    fn password_commitment_is_domain_separated_and_stable() {
        let commitment = password_commitment("p");
        assert!(commitment.starts_with("sha256:"));
        assert_eq!(commitment.len(), "sha256:".len() + 64);
        assert_eq!(commitment, password_commitment("p"));
        assert_ne!(commitment, password_commitment("q"));
        // Not a bare digest of the password, which would match unrelated
        // SHA-256 values published elsewhere.
        assert_ne!(
            commitment,
            "sha256:148de9c5a7a44d19e56cd9ae1a554bf67847afb0c58f6e12fa29ac7ddfca9940"
        );
    }

    #[test]
    fn empty_password_never_matches_a_commitment() {
        let anchors = TrustAnchors {
            status_pending: Some(password_commitment("")),
            ..Default::default()
        };
        assert!(decide_secret_trust(Some("uid-1"), SOURCE, Some(""), &anchors).is_none());
    }

    #[test]
    fn adoption_opt_in_is_the_weakest_trust() {
        let adopt = TrustAnchors {
            adopt_existing: true,
            ..Default::default()
        };
        let adopted = read(&existing_secret("restored-uid"), &adopt).expect("adopted");
        assert_eq!(adopted.password, "existing-password");
        assert_eq!(adopted.trust, SecretTrust::Adopted);

        // A Secret the records vouch for stays Recorded even with the flag set,
        // so it is pinned without waiting for an apply.
        let both = TrustAnchors {
            adopt_existing: true,
            ..pinned(Some("uid-1"), None)
        };
        assert_eq!(
            read(&existing_secret("uid-1"), &both)
                .expect("trusted")
                .trust,
            SecretTrust::Recorded
        );
    }

    #[test]
    fn secret_without_uid_is_never_trusted() {
        let mut secret = existing_secret("uid-1");
        secret.metadata.uid = None;
        let anchors = TrustAnchors {
            status_uid: Some(String::new()),
            annotation_uid: Some(String::new()),
            status_pending: Some(password_commitment("existing-password")),
            annotation_pending: None,
            recorded_source_version: Some(SOURCE.to_string()),
            adopt_existing: true,
        };
        assert!(decide_secret_trust(None, SOURCE, Some("existing-password"), &anchors).is_none());
        assert!(
            decide_secret_trust(Some(""), SOURCE, Some("existing-password"), &anchors).is_none()
        );
        assert!(is_untrusted(read(&secret, &anchors)));
    }

    #[test]
    fn trust_is_checked_before_secret_contents() {
        let mut secret = existing_secret("attacker-uid");
        secret.data = None;
        assert!(is_untrusted(read(&secret, &TrustAnchors::default())));

        let mut trusted_but_empty = existing_secret("uid-1");
        trusted_but_empty.data = None;
        assert!(matches!(
            read(&trusted_but_empty, &pinned(Some("uid-1"), Some("uid-1"))),
            Err(PasswordError::MissingKey { .. })
        ));
    }

    fn policy_with_annotations(pairs: &[(&str, &str)]) -> PostgresPolicy {
        let mut policy = PostgresPolicy::new(
            "orders",
            serde_json::from_value(serde_json::json!({
                "connection": {"secretRef": {"name": "db"}}
            }))
            .expect("minimal spec"),
        );
        policy.metadata.annotations = Some(
            pairs
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
        );
        policy
    }

    #[test]
    fn annotation_maps_parse_and_fail_closed() {
        let policy = policy_with_annotations(&[(
            GENERATED_SECRET_UIDS_ANNOTATION,
            r#"{"app":"uid-1","other":"uid-2"}"#,
        )]);
        let pins = annotation_map(&policy, GENERATED_SECRET_UIDS_ANNOTATION);
        assert_eq!(pins.get("app").map(String::as_str), Some("uid-1"));
        let mangled = policy_with_annotations(&[(GENERATED_SECRET_UIDS_ANNOTATION, "not json")]);
        assert!(annotation_map(&mangled, GENERATED_SECRET_UIDS_ANNOTATION).is_empty());
    }

    #[test]
    fn trust_anchors_come_from_policy_status_annotations_and_spec() {
        let mut policy = policy_with_annotations(&[
            (GENERATED_SECRET_UIDS_ANNOTATION, r#"{"app":"uid-a"}"#),
            (GENERATED_SECRET_PENDING_ANNOTATION, r#"{"app":"sha256:a"}"#),
        ]);
        policy.status = Some(crate::crd::PostgresPolicyStatus {
            generated_secret_uids: BTreeMap::from([("app".to_string(), "uid-s".to_string())]),
            generated_secret_pending: BTreeMap::from([("app".to_string(), "sha256:s".to_string())]),
            applied_password_source_versions: BTreeMap::from([(
                "app".to_string(),
                SOURCE.to_string(),
            )]),
            ..Default::default()
        });
        let spec = GeneratePasswordSpec {
            length: None,
            secret_name: None,
            secret_key: None,
            adopt_existing_secret: Some(true),
        };
        let anchors = TrustAnchors::from_policy(&policy, "app", &spec);
        assert_eq!(anchors.status_uid.as_deref(), Some("uid-s"));
        assert_eq!(anchors.annotation_uid.as_deref(), Some("uid-a"));
        assert_eq!(anchors.status_pending.as_deref(), Some("sha256:s"));
        assert_eq!(anchors.annotation_pending.as_deref(), Some("sha256:a"));
        assert_eq!(anchors.recorded_source_version.as_deref(), Some(SOURCE));
        assert!(anchors.adopt_existing);

        let other = TrustAnchors::from_policy(
            &policy,
            "reporting",
            &GeneratePasswordSpec {
                adopt_existing_secret: None,
                ..spec
            },
        );
        assert!(other.status_uid.is_none() && other.annotation_uid.is_none());
        assert!(other.status_pending.is_none() && other.annotation_pending.is_none());
        assert!(!other.adopt_existing);
    }

    #[test]
    fn untrusted_secret_error_names_both_remedies() {
        let message = PasswordError::UntrustedGeneratedSecret {
            secret: "orders-pgr-app".to_string(),
            policy: "orders".to_string(),
            role: "app".to_string(),
        }
        .to_string();
        assert!(message.contains("delete it"));
        assert!(message.contains("adoptExistingSecret"));
    }

    #[test]
    fn concurrent_creation_is_retryable_and_untrusted_secret_is_not() {
        assert!(
            PasswordError::CreateConflict {
                secret: "orders-pgr-app".to_string(),
            }
            .is_transient()
        );
        assert!(
            !PasswordError::UntrustedGeneratedSecret {
                secret: "orders-pgr-app".to_string(),
                policy: "orders".to_string(),
                role: "app".to_string(),
            }
            .is_transient()
        );
    }

    #[test]
    fn generate_password_default_length() {
        let pw = generate_password(DEFAULT_PASSWORD_LENGTH);
        assert_eq!(pw.len(), DEFAULT_PASSWORD_LENGTH as usize);
    }

    #[test]
    fn generate_password_custom_length() {
        let pw = generate_password(64);
        assert_eq!(pw.len(), 64);
    }

    #[test]
    fn generate_password_clamps_to_minimum() {
        let pw = generate_password(1);
        assert_eq!(pw.len(), MIN_PASSWORD_LENGTH as usize);
    }

    #[test]
    fn generate_password_clamps_to_maximum() {
        let pw = generate_password(999);
        assert_eq!(pw.len(), MAX_PASSWORD_LENGTH as usize);
    }

    #[test]
    fn generate_password_unique() {
        let p1 = generate_password(32);
        let p2 = generate_password(32);
        assert_ne!(p1, p2, "two generated passwords should differ");
    }

    #[test]
    fn generate_password_uses_expected_charset() {
        let pw = generate_password(128);
        for ch in pw.chars() {
            assert!(
                CHARSET.contains(&(ch as u8)),
                "unexpected character '{ch}' in generated password"
            );
        }
    }

    #[test]
    fn generated_secret_name_default() {
        let spec = GeneratePasswordSpec {
            length: None,
            secret_name: None,
            secret_key: None,
            adopt_existing_secret: None,
        };
        assert_eq!(
            generated_secret_name("my-policy", "app-user", &spec),
            "my-policy-pgr-app-user"
        );
    }

    #[test]
    fn generated_secret_name_sanitizes_invalid_default_segments() {
        let spec = GeneratePasswordSpec {
            length: None,
            secret_name: None,
            secret_key: None,
            adopt_existing_secret: None,
        };
        assert_eq!(
            generated_secret_name("My Policy", "app_user@prod", &spec),
            "my-policy-pgr-app-user-prod"
        );
    }

    #[test]
    fn generated_secret_name_custom() {
        let spec = GeneratePasswordSpec {
            length: None,
            secret_name: Some("custom-secret".to_string()),
            secret_key: None,
            adopt_existing_secret: None,
        };
        assert_eq!(
            generated_secret_name("my-policy", "app-user", &spec),
            "custom-secret"
        );
    }

    #[test]
    fn generated_secret_key_default() {
        let spec = GeneratePasswordSpec {
            length: None,
            secret_name: None,
            secret_key: None,
            adopt_existing_secret: None,
        };
        assert_eq!(generated_secret_key(&spec), "password");
    }

    #[test]
    fn generated_secret_key_custom() {
        let spec = GeneratePasswordSpec {
            length: None,
            secret_name: None,
            secret_key: Some("my-key".to_string()),
            adopt_existing_secret: None,
        };
        assert_eq!(generated_secret_key(&spec), "my-key");
    }
}

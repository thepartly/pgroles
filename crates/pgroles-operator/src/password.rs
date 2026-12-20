//! Password generation and Kubernetes Secret management for operator-generated passwords.

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::ResourceExt;
use kube::api::{Api, ObjectMeta, PostParams};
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

const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
const MANAGED_BY_VALUE: &str = "pgroles-operator";
const POLICY_LABEL: &str = "pgroles.io/policy";
const ROLE_LABEL: &str = "pgroles.io/role";
const POLICY_UID_ANNOTATION: &str = "pgroles.io/policy-uid";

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedPasswordSecret {
    pub password: String,
    pub source_version: String,
}

struct GeneratedSecretIdentity {
    policy_name: String,
    policy_uid: String,
    role_name: String,
}

impl GeneratedSecretIdentity {
    fn from_policy(
        policy: &PostgresPolicy,
        role_name: &str,
        secret_name: &str,
    ) -> Result<Self, PasswordError> {
        let policy_uid = policy
            .metadata
            .uid
            .clone()
            .filter(|uid| !uid.is_empty())
            .ok_or_else(|| PasswordError::MissingPolicyUid {
                secret: secret_name.to_string(),
                policy: policy.name_any(),
            })?;
        Ok(Self {
            policy_name: policy.name_any(),
            policy_uid,
            role_name: role_name.to_string(),
        })
    }

    fn owner_reference(&self) -> OwnerReference {
        OwnerReference {
            api_version: <PostgresPolicy as kube::Resource>::api_version(&()).to_string(),
            kind: <PostgresPolicy as kube::Resource>::kind(&()).to_string(),
            name: self.policy_name.clone(),
            uid: self.policy_uid.clone(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        }
    }

    fn labels(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            (MANAGED_BY_LABEL.to_string(), MANAGED_BY_VALUE.to_string()),
            (POLICY_LABEL.to_string(), self.policy_name.clone()),
            (ROLE_LABEL.to_string(), self.role_name.clone()),
        ])
    }
}

fn has_expected_controller_owner(secret: &Secret, identity: &GeneratedSecretIdentity) -> bool {
    let expected = identity.owner_reference();
    let mut controllers = secret
        .metadata
        .owner_references
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter(|owner| owner.controller == Some(true));
    matches!(
        (controllers.next(), controllers.next()),
        (Some(owner), None) if owner == &expected
    )
}

fn has_expected_identity_labels(secret: &Secret, identity: &GeneratedSecretIdentity) -> bool {
    let labels = secret.metadata.labels.as_ref();
    labels
        .and_then(|labels| labels.get(MANAGED_BY_LABEL))
        .map(String::as_str)
        == Some(MANAGED_BY_VALUE)
        && labels
            .and_then(|labels| labels.get(POLICY_LABEL))
            .map(String::as_str)
            == Some(identity.policy_name.as_str())
        && labels
            .and_then(|labels| labels.get(ROLE_LABEL))
            .map(String::as_str)
            == Some(identity.role_name.as_str())
}

fn validate_generated_secret_identity(
    secret: &Secret,
    secret_name: &str,
    identity: &GeneratedSecretIdentity,
    recorded_source_version: Option<&str>,
    source_version: &str,
) -> Result<(), PasswordError> {
    let ownership_matches = has_expected_controller_owner(secret, identity)
        && has_expected_identity_labels(secret, identity);
    let hardened_identity = secret.immutable == Some(true)
        && secret
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(POLICY_UID_ANNOTATION))
            .map(String::as_str)
            == Some(identity.policy_uid.as_str());
    // Secrets created before identity hardening remain usable only when the
    // policy status pins this exact resourceVersion. A same-name Secret placed
    // before first reconciliation, or changed after a successful apply, cannot
    // satisfy that condition.
    let recorded_legacy_version = recorded_source_version == Some(source_version);

    if ownership_matches && (hardened_identity || recorded_legacy_version) {
        Ok(())
    } else {
        Err(PasswordError::UntrustedGeneratedSecret {
            secret: secret_name.to_string(),
            policy: identity.policy_name.clone(),
            role: identity.role_name.clone(),
        })
    }
}

fn generated_password_from_existing_secret(
    secret: &Secret,
    secret_name: &str,
    secret_key: &str,
    identity: &GeneratedSecretIdentity,
    recorded_source_version: Option<&str>,
) -> Result<GeneratedPasswordSecret, PasswordError> {
    let source_version = secret_source_version(secret, secret_name, secret_key);
    validate_generated_secret_identity(
        secret,
        secret_name,
        identity,
        recorded_source_version,
        &source_version,
    )?;

    let data = secret
        .data
        .as_ref()
        .ok_or_else(|| PasswordError::MissingKey {
            secret: secret_name.to_string(),
            key: secret_key.to_string(),
        })?;
    let value_bytes = data
        .get(secret_key)
        .ok_or_else(|| PasswordError::MissingKey {
            secret: secret_name.to_string(),
            key: secret_key.to_string(),
        })?;
    let password =
        String::from_utf8(value_bytes.0.clone()).map_err(|_| PasswordError::MissingKey {
            secret: secret_name.to_string(),
            key: secret_key.to_string(),
        })?;
    if password.is_empty() {
        return Err(PasswordError::EmptyPassword {
            secret: secret_name.to_string(),
            key: secret_key.to_string(),
        });
    }

    Ok(GeneratedPasswordSecret {
        password,
        source_version,
    })
}

async fn get_generated_secret_opt(
    secrets_api: &Api<Secret>,
    secret_name: &str,
    secret_key: &str,
    identity: &GeneratedSecretIdentity,
    recorded_source_version: Option<&str>,
) -> Result<Option<GeneratedPasswordSecret>, PasswordError> {
    match secrets_api.get_opt(secret_name).await {
        Ok(Some(existing)) => generated_password_from_existing_secret(
            &existing,
            secret_name,
            secret_key,
            identity,
            recorded_source_version,
        )
        .map(Some),
        Ok(None) => Ok(None),
        Err(err) => Err(PasswordError::KubeApi {
            secret: secret_name.to_string(),
            source: Box::new(err),
        }),
    }
}

pub async fn get_generated_secret(
    client: kube::Client,
    namespace: &str,
    policy: &PostgresPolicy,
    role_name: &str,
    spec: &GeneratePasswordSpec,
) -> Result<Option<GeneratedPasswordSecret>, PasswordError> {
    let secrets_api: Api<Secret> = Api::namespaced(client, namespace);
    let secret_name = generated_secret_name(&policy.name_any(), role_name, spec);
    let secret_key = generated_secret_key(spec);
    let identity = GeneratedSecretIdentity::from_policy(policy, role_name, &secret_name)?;
    let recorded_source_version = policy
        .status
        .as_ref()
        .and_then(|status| status.applied_password_source_versions.get(role_name))
        .map(String::as_str);
    get_generated_secret_opt(
        &secrets_api,
        &secret_name,
        &secret_key,
        &identity,
        recorded_source_version,
    )
    .await
}

/// Ensure a Kubernetes Secret exists for a generated password.
///
/// If an authenticated Secret already exists, returns the existing password.
/// If the Secret does not exist, generates a new password, creates the Secret
/// with `ownerReferences` back to the `PostgresPolicy` CR, and returns the
/// new password.
///
/// The generated Secret includes both the cleartext password (for application
/// consumption) and the SCRAM-SHA-256 verifier, and its data is immutable.
pub async fn ensure_generated_secret(
    client: kube::Client,
    namespace: &str,
    policy: &PostgresPolicy,
    role_name: &str,
    spec: &GeneratePasswordSpec,
) -> Result<GeneratedPasswordSecret, PasswordError> {
    let secrets_api: Api<Secret> = Api::namespaced(client.clone(), namespace);
    let secret_name = generated_secret_name(&policy.name_any(), role_name, spec);
    let secret_key = generated_secret_key(spec);
    let identity = GeneratedSecretIdentity::from_policy(policy, role_name, &secret_name)?;
    let recorded_source_version = policy
        .status
        .as_ref()
        .and_then(|status| status.applied_password_source_versions.get(role_name))
        .map(String::as_str);

    // Try to read the existing Secret first.
    match get_generated_secret_opt(
        &secrets_api,
        &secret_name,
        &secret_key,
        &identity,
        recorded_source_version,
    )
    .await
    {
        Ok(Some(existing)) => {
            tracing::debug!(
                secret = %secret_name,
                role = %role_name,
                "using existing generated password Secret"
            );
            Ok(existing)
        }
        Ok(None) => {
            // Secret doesn't exist — generate and create.
            let length = spec.length.unwrap_or(DEFAULT_PASSWORD_LENGTH);
            let password = generate_password(length);
            let verifier = pgroles_core::scram::compute_verifier(
                &password,
                pgroles_core::scram::DEFAULT_ITERATIONS,
            );

            let owner_ref = identity.owner_reference();
            let labels = identity.labels();

            let mut annotations = BTreeMap::new();
            annotations.insert("pgroles.io/generated-at".to_string(), chrono_now_rfc3339());
            annotations.insert(
                POLICY_UID_ANNOTATION.to_string(),
                identity.policy_uid.clone(),
            );

            let mut data = BTreeMap::new();
            data.insert(secret_key.clone(), ByteString(password.as_bytes().to_vec()));
            data.insert(
                GENERATED_VERIFIER_KEY.to_string(),
                ByteString(verifier.as_bytes().to_vec()),
            );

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

            match secrets_api.create(&PostParams::default(), &secret).await {
                Ok(created) => {
                    tracing::info!(
                        secret = %secret_name,
                        role = %role_name,
                        "created generated password Secret"
                    );
                    Ok(GeneratedPasswordSecret {
                        password,
                        source_version: secret_source_version(&created, &secret_name, &secret_key),
                    })
                }
                Err(kube::Error::Api(ref api_err)) if api_err.code == 409 => {
                    // Do not consume security-sensitive contents from the
                    // winner of a create race. A legitimate operator replica's
                    // Secret will pass provenance checks on the retry.
                    tracing::warn!(
                        secret = %secret_name,
                        "generated Secret creation conflict; retrying before SQL"
                    );
                    Err(PasswordError::CreateConflict {
                        secret: secret_name,
                    })
                }
                Err(err) => Err(PasswordError::KubeApi {
                    secret: secret_name,
                    source: Box::new(err),
                }),
            }
        }
        Err(err) => Err(err),
    }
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
        "generated Secret \"{secret}\" cannot be authenticated for PostgresPolicy \"{policy}\" role \"{role}\""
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

    fn test_identity(policy_uid: &str) -> GeneratedSecretIdentity {
        GeneratedSecretIdentity {
            policy_name: "orders".to_string(),
            policy_uid: policy_uid.to_string(),
            role_name: "app".to_string(),
        }
    }

    fn generated_secret(identity: &GeneratedSecretIdentity, resource_version: &str) -> Secret {
        Secret {
            metadata: ObjectMeta {
                name: Some("orders-pgr-app".to_string()),
                resource_version: Some(resource_version.to_string()),
                owner_references: Some(vec![identity.owner_reference()]),
                labels: Some(identity.labels()),
                annotations: Some(BTreeMap::from([(
                    POLICY_UID_ANNOTATION.to_string(),
                    identity.policy_uid.clone(),
                )])),
                ..Default::default()
            },
            data: Some(BTreeMap::from([(
                "password".to_string(),
                ByteString(b"operator-password".to_vec()),
            )])),
            immutable: Some(true),
            ..Default::default()
        }
    }

    #[test]
    fn generated_secret_with_exact_identity_is_accepted() {
        let identity = test_identity("policy-uid");
        let secret = generated_secret(&identity, "17");

        let resolved = generated_password_from_existing_secret(
            &secret,
            "orders-pgr-app",
            "password",
            &identity,
            None,
        )
        .expect("operator-created Secret should be trusted");

        assert_eq!(resolved.password, "operator-password");
        assert_eq!(resolved.source_version, "orders-pgr-app:password:17");
    }

    #[test]
    fn unowned_same_name_generated_secret_is_rejected() {
        let identity = test_identity("policy-uid");
        let mut secret = generated_secret(&identity, "17");
        secret.metadata.owner_references = None;

        let result = generated_password_from_existing_secret(
            &secret,
            "orders-pgr-app",
            "password",
            &identity,
            None,
        );

        assert!(matches!(
            result,
            Err(PasswordError::UntrustedGeneratedSecret { .. })
        ));
    }

    #[test]
    fn prior_policy_uid_generated_secret_is_rejected() {
        let prior_identity = test_identity("prior-policy-uid");
        let current_identity = test_identity("current-policy-uid");
        let secret = generated_secret(&prior_identity, "17");

        let result = generated_password_from_existing_secret(
            &secret,
            "orders-pgr-app",
            "password",
            &current_identity,
            None,
        );

        assert!(matches!(
            result,
            Err(PasswordError::UntrustedGeneratedSecret { .. })
        ));
    }

    #[test]
    fn legacy_generated_secret_requires_recorded_resource_version() {
        let identity = test_identity("policy-uid");
        let mut secret = generated_secret(&identity, "17");
        secret.immutable = None;
        secret.metadata.annotations = None;
        let source_version = "orders-pgr-app:password:17";

        let accepted = generated_password_from_existing_secret(
            &secret,
            "orders-pgr-app",
            "password",
            &identity,
            Some(source_version),
        );
        let rejected = generated_password_from_existing_secret(
            &secret,
            "orders-pgr-app",
            "password",
            &identity,
            Some("orders-pgr-app:password:16"),
        );

        assert!(
            accepted.is_ok(),
            "status-pinned legacy Secret should remain usable"
        );
        assert!(matches!(
            rejected,
            Err(PasswordError::UntrustedGeneratedSecret { .. })
        ));
    }

    #[test]
    fn concurrent_creation_is_retryable() {
        assert!(PasswordError::CreateConflict {
            secret: "orders-pgr-app".to_string(),
        }
        .is_transient());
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
        };
        assert_eq!(generated_secret_key(&spec), "password");
    }

    #[test]
    fn generated_secret_key_custom() {
        let spec = GeneratePasswordSpec {
            length: None,
            secret_name: None,
            secret_key: Some("my-key".to_string()),
        };
        assert_eq!(generated_secret_key(&spec), "my-key");
    }
}

//! The Kubernetes API as the caller: who they are, what they may do, and the
//! pgroles objects they can read.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::http::StatusCode;
use k8s_openapi::api::authentication::v1::SelfSubjectReview;
use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
};
use k8s_openapi::api::core::v1::ConfigMap;
use kube::api::{ApiResource, DynamicObject, ListParams, PostParams};
use kube::config::KubeConfigOptions;
use kube::core::GroupVersionKind;
use kube::{Api, Client, Config};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::candidate::{PlanSqlSource, decode_configmap_sql, select_plan_sql, string_at};
use crate::ui::view;

const GROUP: &str = "pgroles.io";

/// How long an answer about the caller's rights is reused. The page asks for
/// everything again every few seconds. A stale answer only mislabels a button,
/// as the API server decides again when it is pressed.
const RIGHTS_TTL: Duration = Duration::from_secs(60);

/// Why something did not happen, in words for the caller.
#[derive(Debug)]
pub(crate) struct Refused {
    pub code: StatusCode,
    pub message: String,
}

impl Refused {
    /// The object is not what the caller saw, or can no longer be decided.
    pub fn changed(message: impl Into<String>) -> Self {
        Self {
            code: StatusCode::CONFLICT,
            message: message.into(),
        }
    }

    pub fn unreadable(error: anyhow::Error) -> Self {
        Self {
            code: StatusCode::BAD_GATEWAY,
            message: format!("{error:#}"),
        }
    }
}

impl From<kube::Error> for Refused {
    fn from(error: kube::Error) -> Self {
        // The API server's own words name the verb, the resource or the
        // admission policy that refused.
        match error {
            kube::Error::Api(status) => Self {
                code: StatusCode::from_u16(status.code).unwrap_or(StatusCode::BAD_GATEWAY),
                message: status.message.clone(),
            },
            error => Self::unreadable(
                anyhow::Error::new(error).context("the Kubernetes API did not answer"),
            ),
        }
    }
}

/// A question about the caller's rights in one namespace.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Right {
    pub namespace: String,
    pub verb: &'static str,
    pub resource: &'static str,
    pub subresource: Option<&'static str>,
    pub name: Option<String>,
}

pub(crate) const POLICIES: (&str, &str) = ("PostgresPolicy", "postgrespolicies");
pub(crate) const PLANS: (&str, &str) = ("PostgresPolicyPlan", "postgrespolicyplans");
pub(crate) const CANDIDATES: (&str, &str) = ("PostgresPolicyCandidate", "postgrespolicycandidates");
pub(crate) const ACCESS_POLICIES: (&str, &str) =
    ("EphemeralAccessPolicy", "ephemeralaccesspolicies");
pub(crate) const REQUESTS: (&str, &str) = ("EphemeralAccessRequest", "ephemeralaccessrequests");

pub(crate) fn resource((kind, plural): (&str, &str)) -> ApiResource {
    let gvk = GroupVersionKind::gvk(GROUP, "v1alpha1", kind);
    ApiResource::from_gvk_with_plural(&gvk, plural)
}

/// An object with its metadata, which is how the views read it.
pub(crate) fn whole(object: DynamicObject) -> Value {
    let metadata = serde_json::to_value(&object.metadata).unwrap_or_default();
    let mut value = object.data;
    value["metadata"] = metadata;
    value
}

/// A client for the current kubeconfig context, and the namespace to use:
/// the one named, or else the context's.
pub async fn client_in(namespace: Option<&str>) -> Result<(Client, String)> {
    let (config, _) = configuration(None).await?;
    let namespace = namespace.unwrap_or(&config.default_namespace).to_string();
    let client = Client::try_from(config).context("failed to create Kubernetes client")?;
    Ok((client, namespace))
}

/// How to reach the cluster, and the name of the kubeconfig context for it.
async fn configuration(context: Option<&str>) -> Result<(Config, String)> {
    if let Some(context) = context {
        let choice = KubeConfigOptions {
            context: Some(context.to_string()),
            ..Default::default()
        };
        let config = Config::from_kubeconfig(&choice)
            .await
            .with_context(|| format!("failed to use kubeconfig context {context}"))?;
        return Ok((config, context.to_string()));
    }
    let config = Config::infer()
        .await
        .context("failed to find a Kubernetes configuration")?;
    let context = kube::config::Kubeconfig::read()
        .ok()
        .and_then(|kubeconfig| kubeconfig.current_context)
        .unwrap_or_else(|| config.cluster_url.to_string());
    Ok((config, context))
}

/// Someone with a kubeconfig, and the cluster it is for.
pub(crate) struct Caller {
    pub client: Client,
    pub user: String,
    pub context: String,
    /// The namespace they start in.
    pub namespace: String,
    rights: Mutex<HashMap<Right, (Instant, bool)>>,
}

impl Caller {
    pub async fn connect(context: Option<&str>, namespace: Option<&str>) -> Result<Self> {
        let (config, context) = configuration(context).await?;
        let namespace = namespace.unwrap_or(&config.default_namespace).to_string();
        let client = Client::try_from(config).context("failed to create Kubernetes client")?;
        Self::new(client, context, namespace).await
    }

    pub async fn new(client: Client, context: String, namespace: String) -> Result<Self> {
        let reviews: Api<SelfSubjectReview> = Api::all(client.clone());
        let review = reviews
            .create(&PostParams::default(), &SelfSubjectReview::default())
            .await
            .context("failed to ask the Kubernetes API who you are")?;
        let user = review
            .status
            .and_then(|status| status.user_info)
            .and_then(|info| info.username)
            .context("the Kubernetes API did not say who you are")?;
        Ok(Self {
            user,
            context,
            namespace,
            ..Self::nobody(client)
        })
    }

    /// For a client that reaches no cluster.
    pub fn nobody(client: Client) -> Self {
        Self {
            client,
            user: String::new(),
            context: String::new(),
            namespace: String::new(),
            rights: Mutex::default(),
        }
    }

    pub fn api(&self, kind: (&str, &str), namespace: &str) -> Api<DynamicObject> {
        Api::namespaced_with(self.client.clone(), namespace, &resource(kind))
    }

    /// Objects of one kind, or why the caller can't see them.
    pub async fn list(&self, kind: (&str, &str), namespace: &str) -> Result<Vec<Value>, Refused> {
        let found = self
            .api(kind, namespace)
            .list(&ListParams::default())
            .await?;
        Ok(found.items.into_iter().map(whole).collect())
    }

    /// Whether the caller holds a right, as the API server sees it. `None` when
    /// it would not say.
    pub async fn may(&self, right: Right) -> view::Allowed {
        if let Some((asked, allowed)) = self.rights.lock().expect("no panics").get(&right)
            && asked.elapsed() < RIGHTS_TTL
        {
            return Some(*allowed);
        }
        let review = SelfSubjectAccessReview {
            spec: SelfSubjectAccessReviewSpec {
                resource_attributes: Some(ResourceAttributes {
                    group: Some(GROUP.to_string()),
                    namespace: Some(right.namespace.clone()),
                    verb: Some(right.verb.to_string()),
                    resource: Some(right.resource.to_string()),
                    subresource: right.subresource.map(str::to_string),
                    name: right.name.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        let reviews: Api<SelfSubjectAccessReview> = Api::all(self.client.clone());
        let allowed = reviews
            .create(&PostParams::default(), &review)
            .await
            .ok()?
            .status?
            .allowed;
        self.rights
            .lock()
            .expect("no panics")
            .insert(right, (Instant::now(), allowed));
        Some(allowed)
    }

    /// Whether the caller may decide: the logical verb on the parent, which
    /// admission checks, and the write to the status itself, which RBAC checks.
    pub async fn may_decide(
        &self,
        namespace: &str,
        verb: &'static str,
        parent: (&'static str, String),
        decided: &'static str,
    ) -> view::Allowed {
        let logical = self.may(Right {
            namespace: namespace.to_string(),
            verb,
            resource: parent.0,
            subresource: None,
            name: Some(parent.1),
        });
        let write = self.may(Right {
            namespace: namespace.to_string(),
            verb: "patch",
            resource: decided,
            subresource: Some("status"),
            name: None,
        });
        match futures::join!(logical, write) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        }
    }

    pub async fn sql(&self, namespace: &str, plan: &Value) -> Result<PlanSql, Refused> {
        let status = |field: &str| plan.pointer(&format!("/status/{field}"));
        let has_ref = status("sqlRef").is_some_and(|found| !found.is_null());
        if status("sqlTruncated") == Some(&Value::Bool(true)) && !has_ref {
            return Ok(PlanSql {
                sql: string_at(plan, "status.sqlInline").unwrap_or_default(),
                complete: false,
                check: SqlCheck::Unknown,
            });
        }
        let sql = match select_plan_sql(plan).map_err(Refused::unreadable)? {
            PlanSqlSource::Inline(sql) => sql,
            PlanSqlSource::ConfigMap { name, key, gzip } => {
                let configmaps: Api<ConfigMap> = Api::namespaced(self.client.clone(), namespace);
                let configmap = configmaps.get(&name).await?;
                decode_configmap_sql(&configmap, &key, gzip).map_err(Refused::unreadable)?
            }
        };
        // The preview can be in a ConfigMap, which others may be able to edit.
        let recorded = string_at(plan, "status.redactedSqlHash");
        let check = match recorded {
            None => SqlCheck::Unknown,
            Some(recorded) if recorded == sha256_hex(&sql) => SqlCheck::Matches,
            Some(_) => SqlCheck::Altered,
        };
        Ok(PlanSql {
            sql,
            complete: true,
            check,
        })
    }
}

pub(crate) fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A plan's preview, with what is known about how far to trust it.
pub(crate) struct PlanSql {
    pub sql: String,
    /// False when the operator could only store the start of it.
    pub complete: bool,
    pub check: SqlCheck,
}

/// How a preview compares with the hash that the operator recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SqlCheck {
    Matches,
    Altered,
    /// There is no hash of this text to compare with.
    Unknown,
}

//! `pgroles ui`: a page on this machine to review plans and handle temporary
//! access.
//!
//! The page has no rights of its own. Each action is a request to the
//! Kubernetes API with the caller's kubeconfig, the same request the docs give
//! for `kubectl`, so RBAC, the CRD rules and the admission policies decide it.
//! In particular the API server, not this program, authenticates whoever
//! decides a plan.
//!
//! What this program adds is a check that the caller decides what they saw: a
//! decision carries the UID and digest that were on the page, and is written
//! only to an object that still has them.

mod database;
mod demo;
mod samples;
mod view;

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::future::join_all;
use k8s_openapi::api::authentication::v1::SelfSubjectReview;
use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SelfSubjectAccessReview, SelfSubjectAccessReviewSpec,
};
use k8s_openapi::api::core::v1::ConfigMap;
use kube::api::{
    ApiResource, DeleteParams, DynamicObject, ListParams, Patch, PatchParams, PostParams,
    Preconditions,
};
use kube::config::KubeConfigOptions;
use kube::core::GroupVersionKind;
use kube::{Api, Client, Config, ResourceExt};
use pgroles_core::access_map::{self, Access, AccessMap, AccessView, Lens};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use self::database::Database;
use crate::candidate::{
    PlanSqlSource, decode_configmap_sql, generate_name_prefix, select_plan_sql, string_at,
};
use crate::database::DatabaseAuth;

const PAGE: &str = include_str!("page.html");
/// The part of the page that shows who has access.
const MAP: &str = include_str!("map.js");
/// How many access maps are kept. Reading one again leaves the last one for
/// other windows that still show it.
const KEPT_MAPS: usize = 8;
/// Review files grow with the number of grants.
const MOST_REVIEW: usize = 64 << 20;
const GROUP: &str = "pgroles.io";
const TOKEN_HEADER: &str = "x-pgroles-token";

/// How long an answer about the caller's rights is reused. The page asks for
/// everything again every few seconds. A stale answer only mislabels a button,
/// as the API server decides again when it is pressed.
const RIGHTS_TTL: Duration = Duration::from_secs(60);

/// How often a decision is tried again when the operator wrote the object
/// between reading and writing it.
const ATTEMPTS: usize = 5;

#[derive(Debug, Clone, clap::Args)]
pub struct Options {
    /// Port to serve the page on. It is only reachable from this machine.
    #[arg(long, default_value_t = 8432)]
    pub port: u16,

    /// Kubernetes namespace to show first. Defaults to the kubeconfig
    /// context's namespace.
    #[arg(short = 'n', long)]
    pub namespace: Option<String>,

    /// Kubeconfig context to use instead of the current one.
    #[arg(long)]
    pub context: Option<String>,

    /// PostgreSQL connection string of a database to show who has access to.
    /// Only its catalogs are read.
    // Not taken from DATABASE_URL: a page about a cluster should not start to
    // connect somewhere because of what a shell happens to export.
    #[arg(long)]
    pub database_url: Option<String>,

    /// Obtain a short-lived password for --database-url from a token provider.
    #[arg(long, value_enum, requires = "database_url")]
    pub auth: Option<DatabaseAuth>,

    /// Show made-up policies instead of connecting to a cluster.
    #[arg(long, conflicts_with_all = ["namespace", "context", "database_url"])]
    pub demo: bool,
}

// ---------------------------------------------------------------------------
// Serving
// ---------------------------------------------------------------------------

struct Ui {
    client: Client,
    user: String,
    context: String,
    namespace: String,
    demo: bool,
    /// Why there is no cluster, when only a database is shown.
    no_cluster: Option<String>,
    databases: Vec<Database>,
    /// The access maps that were read last, for the page to ask about.
    maps: Mutex<VecDeque<(u64, Arc<Access>)>>,
    /// Other users of this machine and other pages in the browser can reach the
    /// port too. Only the holder of this may act as the caller.
    token: String,
    rights: Mutex<HashMap<Right, (Instant, bool)>>,
}

/// Run `pgroles ui` until it is stopped.
pub async fn cmd_ui(options: &Options) -> Result<()> {
    let ui = connect(options).await?;
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, options.port))
        .await
        .with_context(|| {
            format!(
                "cannot listen on port {}; choose another with --port",
                options.port
            )
        })?;
    println!("Open http://{}/#{}", listener.local_addr()?, ui.token);
    if ui.demo {
        println!("This is a demo with made-up data. Stop it with Ctrl+C.");
    } else if let Some(why) = &ui.no_cluster {
        println!("It only shows the database, because there is no cluster: {why}");
        println!("Anyone with this address can see it too until you stop it with Ctrl+C.");
    } else {
        println!(
            "It acts as {} on {}. Anyone with this address can do the same until you stop it with Ctrl+C.",
            ui.user, ui.context
        );
    }
    axum::serve(listener, app(Arc::new(ui))).await?;
    Ok(())
}

async fn connect(options: &Options) -> Result<Ui> {
    if options.demo {
        let (context, namespace) = ("demo".to_string(), "shop".to_string());
        let mut ui = Ui::new(demo::client(), context, namespace).await?;
        ui.demo = true;
        ui.databases = samples::databases();
        return Ok(ui);
    }
    let database = match &options.database_url {
        Some(url) => Some(Database::at(url, options.auth)?),
        None => None,
    };
    let mut ui = match connect_cluster(options).await {
        Ok(ui) => ui,
        // Someone who names a cluster wants to see it.
        Err(error)
            if database.is_some() && options.context.is_none() && options.namespace.is_none() =>
        {
            Ui::without_cluster(format!("{error}"))
        }
        Err(error) => return Err(error),
    };
    ui.databases.extend(database);
    Ok(ui)
}

async fn connect_cluster(options: &Options) -> Result<Ui> {
    let config = match &options.context {
        Some(context) => {
            let choice = KubeConfigOptions {
                context: Some(context.clone()),
                ..Default::default()
            };
            Config::from_kubeconfig(&choice)
                .await
                .with_context(|| format!("failed to use kubeconfig context {context}"))?
        }
        None => Config::infer()
            .await
            .context("failed to find a Kubernetes configuration")?,
    };
    let context = options.context.clone().or_else(|| {
        let kubeconfig = kube::config::Kubeconfig::read().ok()?;
        kubeconfig.current_context
    });
    let context = context.unwrap_or_else(|| config.cluster_url.to_string());
    let namespace = options
        .namespace
        .clone()
        .unwrap_or_else(|| config.default_namespace.clone());
    let client = Client::try_from(config).context("failed to create Kubernetes client")?;
    Ui::new(client, context, namespace).await
}

fn random_token() -> String {
    let bytes: [u8; 16] = rand::random();
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn app(ui: Arc<Ui>) -> Router {
    let api = Router::new()
        .route("/me", get(me))
        // No namespace can have this name.
        .route("/_databases/{number}", get(database))
        .route(
            "/_reviews",
            post(review).layer(DefaultBodyLimit::max(MOST_REVIEW)),
        )
        .route("/_maps/{map}/{login}", get(explain))
        .route("/{namespace}", get(overview))
        .route("/{namespace}/policies/{name}", get(policy))
        .route("/{namespace}/plans/{name}/sql", get(plan_sql))
        .route("/{namespace}/plans/{name}/decision", post(decide_plan))
        .route("/{namespace}/requests", post(create_request))
        .route(
            "/{namespace}/requests/{name}",
            axum::routing::delete(delete_request),
        )
        .route(
            "/{namespace}/requests/{name}/decision",
            post(decide_request),
        )
        .layer(middleware::from_fn_with_state(ui.clone(), require_token))
        .with_state(ui);
    Router::new()
        .route("/", get(page))
        .nest("/api", api)
        .layer(middleware::from_fn(require_local_host))
}

/// The page itself holds nothing secret. The nonce keeps any other script from
/// running in it, should text from the cluster ever end up as markup.
async fn page() -> Response {
    let nonce = random_token();
    let policy = format!(
        "default-src 'none'; connect-src 'self'; img-src data:; style-src 'nonce-{nonce}'; \
         script-src 'nonce-{nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    let headers = [
        (header::CONTENT_TYPE, "text/html; charset=utf-8".to_owned()),
        (header::CONTENT_SECURITY_POLICY, policy),
        (header::CACHE_CONTROL, "no-store".to_owned()),
        (header::REFERRER_POLICY, "no-referrer".to_owned()),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
    ];
    let page = PAGE.replace("{nonce}", &nonce).replace("/* {map} */", MAP);
    (headers, page).into_response()
}

/// Refuse a request that reached this port under another name.
///
/// A site can point its own name at 127.0.0.1 to have the browser treat this
/// server as part of that site. Any port is fine, for those who forward one.
async fn require_local_host(request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .unwrap_or_default();
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => name,
        _ => host,
    };
    if !matches!(name, "127.0.0.1" | "localhost" | "[::1]") {
        return (
            StatusCode::MISDIRECTED_REQUEST,
            "open the address that pgroles ui printed",
        )
            .into_response();
    }
    next.run(request).await
}

async fn require_token(
    State(ui): State<Arc<Ui>>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    let sent = headers
        .get(TOKEN_HEADER)
        .map(|sent| sent.as_bytes())
        .unwrap_or_default();
    // Comparing digests keeps the time taken from telling how much of a guess
    // was right.
    if Sha256::digest(sent) != Sha256::digest(ui.token.as_bytes()) {
        return (
            StatusCode::UNAUTHORIZED,
            "Open the address that pgroles ui printed when it last started.",
        )
            .into_response();
    }
    next.run(request).await
}

// ---------------------------------------------------------------------------
// Answers
// ---------------------------------------------------------------------------

/// Why something did not happen, in words for the caller.
#[derive(Debug)]
struct Refused {
    code: StatusCode,
    message: String,
}

impl Refused {
    /// The object is not what the caller saw, or can no longer be decided.
    fn changed(message: impl Into<String>) -> Self {
        Self {
            code: StatusCode::CONFLICT,
            message: message.into(),
        }
    }

    fn unreadable(error: anyhow::Error) -> Self {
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

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        (self.code, self.message).into_response()
    }
}

type Answer = Result<Json<Value>, Refused>;

// ---------------------------------------------------------------------------
// The cluster, as the caller
// ---------------------------------------------------------------------------

/// A question about the caller's rights in one namespace.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Right {
    namespace: String,
    verb: &'static str,
    resource: &'static str,
    subresource: Option<&'static str>,
    name: Option<String>,
}

const POLICIES: (&str, &str) = ("PostgresPolicy", "postgrespolicies");
const PLANS: (&str, &str) = ("PostgresPolicyPlan", "postgrespolicyplans");
const CANDIDATES: (&str, &str) = ("PostgresPolicyCandidate", "postgrespolicycandidates");
const ACCESS_POLICIES: (&str, &str) = ("EphemeralAccessPolicy", "ephemeralaccesspolicies");
const REQUESTS: (&str, &str) = ("EphemeralAccessRequest", "ephemeralaccessrequests");

fn resource((kind, plural): (&str, &str)) -> ApiResource {
    let gvk = GroupVersionKind::gvk(GROUP, "v1alpha1", kind);
    ApiResource::from_gvk_with_plural(&gvk, plural)
}

/// An object with its metadata, which is how the views read it.
fn whole(object: DynamicObject) -> Value {
    let metadata = serde_json::to_value(&object.metadata).unwrap_or_default();
    let mut value = object.data;
    value["metadata"] = metadata;
    value
}

impl Ui {
    async fn new(client: Client, context: String, namespace: String) -> Result<Self> {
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
            client,
            user,
            context,
            namespace,
            demo: false,
            no_cluster: None,
            databases: Vec::new(),
            maps: Mutex::default(),
            token: random_token(),
            rights: Mutex::default(),
        })
    }

    fn without_cluster(why: String) -> Self {
        let refusal = why.clone();
        let service = tower::service_fn(move |_: axum::http::Request<kube::client::Body>| {
            let refusal = refusal.clone();
            async move {
                Err::<axum::http::Response<kube::client::Body>, _>(std::io::Error::other(refusal))
            }
        });
        Self {
            client: Client::new(service, "default"),
            user: String::new(),
            context: String::new(),
            namespace: String::new(),
            demo: false,
            no_cluster: Some(why),
            databases: Vec::new(),
            maps: Mutex::default(),
            token: random_token(),
            rights: Mutex::default(),
        }
    }

    fn api(&self, kind: (&str, &str), namespace: &str) -> Api<DynamicObject> {
        Api::namespaced_with(self.client.clone(), namespace, &resource(kind))
    }

    /// Objects of one kind, or why the caller can't see them.
    async fn list(&self, kind: (&str, &str), namespace: &str) -> Result<Vec<Value>, Refused> {
        let found = self
            .api(kind, namespace)
            .list(&ListParams::default())
            .await?;
        Ok(found.items.into_iter().map(whole).collect())
    }

    /// Whether the caller holds a right, as the API server sees it. `None` when
    /// it would not say.
    async fn may(&self, right: Right) -> view::Allowed {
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
    async fn may_decide(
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

    async fn sql(&self, namespace: &str, plan: &Value) -> Result<PlanSql, Refused> {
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

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A plan's preview, with what is known about how far to trust it.
struct PlanSql {
    sql: String,
    /// False when the operator could only store the start of it.
    complete: bool,
    check: SqlCheck,
}

/// How a preview compares with the hash that the operator recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlCheck {
    Matches,
    Altered,
    /// There is no hash of this text to compare with.
    Unknown,
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

async fn me(State(ui): State<Arc<Ui>>) -> Json<Value> {
    let databases: Vec<&str> = ui.databases.iter().map(Database::name).collect();
    if ui.no_cluster.is_some() {
        return Json(json!({"noCluster": ui.no_cluster, "databases": databases}));
    }
    // Only namespaces with a policy have something to show. Many people may
    // not list across namespaces, and then get the one they started in.
    let policies: Api<DynamicObject> = Api::all_with(ui.client.clone(), &resource(POLICIES));
    let policies = policies.list(&ListParams::default()).await;
    let mut namespaces: Vec<String> = policies
        .into_iter()
        .flatten()
        .filter_map(|policy| policy.namespace())
        .chain([ui.namespace.clone()])
        .collect();
    namespaces.sort();
    namespaces.dedup();
    Json(json!({
        "user": ui.user,
        "context": ui.context,
        "namespace": ui.namespace,
        "namespaces": namespaces,
        "demo": ui.demo,
        "databases": databases,
    }))
}

/// Who can do what, and the number to ask why with.
#[derive(Serialize)]
struct ShownMap {
    id: u64,
    #[serde(flatten)]
    view: AccessView,
}

/// Works out who can do what, and keeps it for the questions that follow.
async fn show(ui: Arc<Ui>, map: AccessMap) -> Result<Json<ShownMap>, Refused> {
    let work = move || {
        let access = Arc::new(Access::new(map));
        let view = access.view();
        let mut maps = ui.maps.lock().expect("no panic while held");
        let id = maps.back().map_or(0, |(id, _)| id + 1);
        maps.push_back((id, access));
        if maps.len() > KEPT_MAPS {
            maps.pop_front();
        }
        Json(ShownMap { id, view })
    };
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| Refused::unreadable(error.into()))
}

/// The access that a review file recorded. It goes no further than this process.
async fn review(
    State(ui): State<Arc<Ui>>,
    Json(file): Json<Value>,
) -> Result<Json<ShownMap>, Refused> {
    let map = access_map::from_review(file).map_err(|error| Refused {
        code: StatusCode::UNPROCESSABLE_ENTITY,
        message: error.to_string(),
    })?;
    show(ui, map).await
}

#[derive(Deserialize)]
struct Question {
    lens: Lens,
    schema: Option<usize>,
    place: Option<usize>,
}

/// Why a login has its access, everywhere or in one schema.
async fn explain(
    State(ui): State<Arc<Ui>>,
    Path((map, login)): Path<(u64, usize)>,
    Query(asked): Query<Question>,
) -> Answer {
    let access = {
        let maps = ui.maps.lock().expect("no panic while held");
        let mut kept = maps.iter();
        kept.find(|(id, _)| *id == map)
            .map(|(_, kept)| kept.clone())
    };
    let access = access.ok_or_else(|| {
        Refused::changed("This was read too long ago to explain. Read the database again.")
    })?;
    let answer = match asked.schema {
        Some(schema) => access
            .explain(login, schema, asked.place, asked.lens)
            .map(|report| json!(report)),
        None => access.report(login, asked.lens).map(|report| json!(report)),
    };
    answer.map(Json).ok_or(Refused {
        code: StatusCode::NOT_FOUND,
        message: "This is not on the map".to_string(),
    })
}

async fn database(
    State(ui): State<Arc<Ui>>,
    Path(number): Path<usize>,
) -> Result<Json<ShownMap>, Refused> {
    let database = ui.databases.get(number).ok_or(Refused {
        code: StatusCode::NOT_FOUND,
        message: "pgroles ui was started without this database".to_string(),
    })?;
    let map = database.read().await.map_err(Refused::unreadable)?;
    show(ui, map).await
}

/// What one policy declares. It only changes with the policy's generation.
async fn policy(
    State(ui): State<Arc<Ui>>,
    Path((namespace, name)): Path<(String, String)>,
) -> Answer {
    let policy = whole(ui.api(POLICIES, &namespace).get(&name).await?);
    Ok(Json(view::declared(&policy)))
}

/// A list for the page, or why there is none.
fn section<T>(found: &Result<Vec<T>, Refused>, shown: Vec<Value>) -> Value {
    match found {
        Ok(_) => json!({"items": shown}),
        Err(refused) if refused.code == StatusCode::NOT_FOUND => json!({
            "items": [],
            "missing": "This cluster doesn't have this pgroles resource.",
        }),
        Err(refused) => json!({"items": [], "missing": refused.message}),
    }
}

fn named(objects: &Result<Vec<Value>, Refused>, name: Option<String>) -> Option<&Value> {
    let name = name?;
    objects
        .iter()
        .flatten()
        .find(|object| object.pointer("/metadata/name").and_then(Value::as_str) == Some(&name))
}

async fn overview(State(ui): State<Arc<Ui>>, Path(namespace): Path<String>) -> Answer {
    let (policies, plans, candidates, access_policies, requests) = futures::join!(
        ui.list(POLICIES, &namespace),
        ui.list(PLANS, &namespace),
        ui.list(CANDIDATES, &namespace),
        ui.list(ACCESS_POLICIES, &namespace),
        ui.list(REQUESTS, &namespace),
    );

    // The page would otherwise look empty rather than disconnected.
    if let (Err(plans), Err(requests)) = (&plans, &requests)
        && plans.code == StatusCode::BAD_GATEWAY
        && requests.code == StatusCode::BAD_GATEWAY
    {
        return Err(Refused {
            code: plans.code,
            message: plans.message.clone(),
        });
    }

    let shown_policies = policies.iter().flatten().map(view::policy).collect();
    let shown_plans = plans
        .iter()
        .flatten()
        .filter(|plan| !view::is_scoped(plan))
        .map(|plan| async {
            let parent = string_at(plan, "spec.policyRef.name").unwrap_or_default();
            let may_decide = if view::is_open(plan) {
                ui.may_decide(&namespace, "approve", (POLICIES.1, parent.clone()), PLANS.1)
                    .await
            } else {
                None
            };
            view::plan(
                plan,
                named(&policies, Some(parent)),
                named(&candidates, string_at(plan, "spec.origin.name")),
                may_decide,
            )
        });
    let shown_access_policies = access_policies.iter().flatten().map(|policy| async {
        let name = string_at(policy, "metadata.name");
        let may_use = ui.may(Right {
            namespace: namespace.clone(),
            verb: "use",
            resource: ACCESS_POLICIES.1,
            subresource: None,
            name,
        });
        let target = named(&policies, string_at(policy, "spec.postgresPolicyRef.name"));
        view::access_policy(policy, target, may_use.await)
    });
    let shown_requests = requests.iter().flatten().map(|request| async {
        let parent = string_at(request, "spec.accessPolicyRef.name").unwrap_or_default();
        let may_decide = async {
            if !view::awaits_decision(request) {
                return None;
            }
            let verb = view::deciding_verb(request);
            ui.may_decide(&namespace, verb, (ACCESS_POLICIES.1, parent), REQUESTS.1)
                .await
        };
        let may_delete = ui.may(Right {
            namespace: namespace.clone(),
            verb: "delete",
            resource: REQUESTS.1,
            subresource: None,
            name: None,
        });
        let (may_decide, may_delete) = futures::join!(may_decide, may_delete);
        view::request(
            request,
            policies.as_deref().unwrap_or_default(),
            access_policies.as_deref().unwrap_or_default(),
            requests.as_deref().unwrap_or_default(),
            &ui.user,
            may_decide,
            may_delete,
        )
    });
    let may_create = ui.may(Right {
        namespace: namespace.clone(),
        verb: "create",
        resource: REQUESTS.1,
        subresource: None,
        name: None,
    });
    let (shown_plans, shown_access_policies, shown_requests, may_create) = futures::join!(
        join_all(shown_plans),
        join_all(shown_access_policies),
        join_all(shown_requests),
        may_create,
    );
    Ok(Json(json!({
        "policies": section(&policies, shown_policies),
        "plans": section(&plans, shown_plans),
        "accessPolicies": section(&access_policies, shown_access_policies),
        "requests": section(&requests, shown_requests),
        "mayRequest": may_create != Some(false),
    })))
}

async fn plan_sql(
    State(ui): State<Arc<Ui>>,
    Path((namespace, name)): Path<(String, String)>,
) -> Answer {
    let plan = whole(ui.api(PLANS, &namespace).get(&name).await?);
    let found = ui.sql(&namespace, &plan).await?;
    Ok(Json(json!({
        "uid": string_at(&plan, "metadata.uid"),
        "sql": found.sql,
        "complete": found.complete,
        "altered": found.check == SqlCheck::Altered,
        "verified": found.check == SqlCheck::Matches,
        // Of the text above. An approval has to name it.
        "hash": sha256_hex(&found.sql),
        "recordedHash": string_at(&plan, "status.redactedSqlHash"),
    })))
}

// ---------------------------------------------------------------------------
// Deciding
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlanDecision {
    approved: bool,
    #[serde(default)]
    message: String,
    /// The plan and the effects that were on the page.
    uid: String,
    change_digest: String,
    /// The hash of the SQL that was on the page, if there was any.
    #[serde(default)]
    sql_hash: Option<String>,
    /// The caller was told that the page could not show all of the SQL, or not
    /// check it, and decides all the same.
    #[serde(default)]
    without_sql: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestDecision {
    approved: bool,
    #[serde(default)]
    message: String,
    /// The request and the access that were on the page.
    uid: String,
    #[serde(default)]
    bundle_hash: Option<String>,
    #[serde(default)]
    duration: Option<String>,
    #[serde(default)]
    escalated: bool,
}

/// The condition that records a decision.
fn decision_condition(approved: bool, reasons: (&str, &str), message: &str) -> Value {
    let (kind, reason) = if approved {
        ("Approved", reasons.0)
    } else {
        ("Denied", reasons.1)
    };
    let message = message.trim();
    json!({
        "type": kind,
        "status": "True",
        "reason": reason,
        "message": if message.is_empty() { "Decided in pgroles ui" } else { message },
        "lastTransitionTime": jiff::Timestamp::now().to_string(),
    })
}

/// Read the object, check it against what was on the page, and write the
/// decision. The write only succeeds on the version that was checked.
async fn write_decision(
    api: &Api<DynamicObject>,
    name: &str,
    user: &str,
    shown: Shown<'_>,
) -> Answer {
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
                return Ok(Json(json!({
                    "decidedBy": string_at(&written, "status.decidedBy.username"),
                })));
            }
            Err(kube::Error::Api(status)) if status.reason == "Conflict" && attempt < ATTEMPTS => {
                attempt += 1;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// A decision with what the caller saw when they made it.
enum Shown<'a> {
    Plan {
        ui: &'a Ui,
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
                ui,
                namespace,
                decision,
            } => {
                check_plan(object, decision)?;
                if decision.approved {
                    check_sql_was_seen(ui, namespace, object, decision).await?;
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

async fn decide_plan(
    State(ui): State<Arc<Ui>>,
    Path((namespace, name)): Path<(String, String)>,
    Json(decision): Json<PlanDecision>,
) -> Answer {
    let shown = Shown::Plan {
        ui: &ui,
        namespace: &namespace,
        decision: &decision,
    };
    write_decision(&ui.api(PLANS, &namespace), &name, &ui.user, shown).await
}

/// An approval is of what the caller read. An altered preview is never that.
/// Without a full preview that can be checked, they must have said that they know.
async fn check_sql_was_seen(
    ui: &Ui,
    namespace: &str,
    plan: &Value,
    decision: &PlanDecision,
) -> Result<(), Refused> {
    match ui.sql(namespace, plan).await {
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
            "The SQL of this plan was not on the page. Nothing was decided.",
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

async fn decide_request(
    State(ui): State<Arc<Ui>>,
    Path((namespace, name)): Path<(String, String)>,
    Json(decision): Json<RequestDecision>,
) -> Answer {
    let shown = Shown::Request(&decision);
    write_decision(&ui.api(REQUESTS, &namespace), &name, &ui.user, shown).await
}

/// Bind an approval to the exact access, taken from the page rather than from
/// the object, so approving something else than what was shown is impossible.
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

// ---------------------------------------------------------------------------
// Asking for access, and giving it back
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewRequest {
    policy: String,
    /// The version of the policy that was on the page. The request itself can
    /// only name it, and another one may have the name by now.
    policy_uid: String,
    policy_generation: i64,
    subject: String,
    #[serde(default)]
    duration: String,
    #[serde(default)]
    justification: String,
}

async fn create_request(
    State(ui): State<Arc<Ui>>,
    Path(namespace): Path<String>,
    Json(new): Json<NewRequest>,
) -> Answer {
    let policy = ui.api(ACCESS_POLICIES, &namespace).get(&new.policy).await?;
    if policy.metadata.uid.as_ref() != Some(&new.policy_uid)
        || policy.metadata.generation != Some(new.policy_generation)
    {
        return Err(Refused::changed(
            "This access policy is not what you looked at. Choose it again. Nothing was asked for.",
        ));
    }
    let mut spec = json!({
        "accessPolicyRef": {"name": new.policy},
        "subject": {"role": new.subject},
        "requestedBy": {"username": ui.user},
    });
    // Left out rather than empty: the policy's default then applies.
    for (field, value) in [
        ("requestedDuration", new.duration.trim()),
        ("justification", new.justification.trim()),
    ] {
        if !value.is_empty() {
            spec[field] = json!(value);
        }
    }
    let mut request = DynamicObject::new("", &resource(REQUESTS)).data(json!({"spec": spec}));
    request.metadata.name = None;
    request.metadata.generate_name = Some(generate_name_prefix(&new.policy));
    let made = ui
        .api(REQUESTS, &namespace)
        .create(&PostParams::default(), &request)
        .await?;
    Ok(Json(json!({"name": made.name_any()})))
}

#[derive(Debug, Deserialize)]
struct Which {
    uid: String,
}

/// Deleting a request is how it is withdrawn, and how active access is revoked:
/// the operator's finalizer holds the object until the membership is gone.
async fn delete_request(
    State(ui): State<Arc<Ui>>,
    Path((namespace, name)): Path<(String, String)>,
    Query(which): Query<Which>,
) -> Answer {
    let only_this = DeleteParams {
        preconditions: Some(Preconditions {
            uid: Some(which.uid),
            resource_version: None,
        }),
        ..Default::default()
    };
    ui.api(REQUESTS, &namespace)
        .delete(&name, &only_this)
        .await?;
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests;

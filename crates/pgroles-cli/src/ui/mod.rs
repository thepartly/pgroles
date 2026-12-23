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
pub(crate) mod demo;
mod samples;
pub(crate) mod view;

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::future::join_all;
use kube::api::{DeleteParams, DynamicObject, ListParams, PostParams, Preconditions};
use kube::{Api, Client, ResourceExt};
use pgroles_core::access_map::{self, Access, AccessMap, AccessView, Lens};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use self::database::Database;
use crate::candidate::{generate_name_prefix, string_at};
use crate::cluster::{
    ACCESS_POLICIES, CANDIDATES, Caller, PLANS, POLICIES, REQUESTS, Refused, Right, SqlCheck,
    resource, sha256_hex, whole,
};
use crate::database::DatabaseAuth;
use crate::decide::{PlanDecision, RequestDecision, Shown, write_decision};

const PAGE: &str = include_str!("page.html");
/// The part of the page that shows who has access.
const MAP: &str = include_str!("map.js");
/// How many access maps are kept. Reading one again leaves the last one for
/// other windows that still show it.
const KEPT_MAPS: usize = 8;
/// Review files grow with the number of grants.
const MOST_REVIEW: usize = 64 << 20;
const TOKEN_HEADER: &str = "x-pgroles-token";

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
    caller: Caller,
    demo: bool,
    /// Why there is no cluster, when only a database is shown.
    no_cluster: Option<String>,
    databases: Vec<Database>,
    /// The access maps that were read last, for the page to ask about.
    maps: Mutex<VecDeque<(u64, Arc<Access>)>>,
    /// Other users of this machine and other pages in the browser can reach the
    /// port too. Only the holder of this may act as the caller.
    token: String,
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
            ui.caller.user, ui.caller.context
        );
    }
    axum::serve(listener, app(Arc::new(ui))).await?;
    Ok(())
}

async fn connect(options: &Options) -> Result<Ui> {
    if options.demo {
        let (context, namespace) = ("demo".to_string(), "shop".to_string());
        let mut ui = Ui::with(Caller::new(demo::client(), context, namespace).await?);
        ui.demo = true;
        ui.databases = samples::databases();
        return Ok(ui);
    }
    let database = match &options.database_url {
        Some(url) => Some(Database::at(url, options.auth)?),
        None => None,
    };
    let mut ui = match Ui::on_cluster(options).await {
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

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        (self.code, self.message).into_response()
    }
}

type Answer = Result<Json<Value>, Refused>;

impl Ui {
    fn with(caller: Caller) -> Self {
        Self {
            caller,
            demo: false,
            no_cluster: None,
            databases: Vec::new(),
            maps: Mutex::default(),
            token: random_token(),
        }
    }

    async fn on_cluster(options: &Options) -> Result<Self> {
        let caller = Caller::connect(options.context.as_deref(), options.namespace.as_deref());
        Ok(Self::with(caller.await?))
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
            no_cluster: Some(why),
            ..Self::with(Caller::nobody(Client::new(service, "default")))
        }
    }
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
    let policies: Api<DynamicObject> = Api::all_with(ui.caller.client.clone(), &resource(POLICIES));
    let policies = policies.list(&ListParams::default()).await;
    let mut namespaces: Vec<String> = policies
        .into_iter()
        .flatten()
        .filter_map(|policy| policy.namespace())
        .chain([ui.caller.namespace.clone()])
        .collect();
    namespaces.sort();
    namespaces.dedup();
    Json(json!({
        "user": ui.caller.user,
        "context": ui.caller.context,
        "namespace": ui.caller.namespace,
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
    let policy = whole(ui.caller.api(POLICIES, &namespace).get(&name).await?);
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
        ui.caller.list(POLICIES, &namespace),
        ui.caller.list(PLANS, &namespace),
        ui.caller.list(CANDIDATES, &namespace),
        ui.caller.list(ACCESS_POLICIES, &namespace),
        ui.caller.list(REQUESTS, &namespace),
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
                ui.caller
                    .may_decide(&namespace, "approve", (POLICIES.1, parent.clone()), PLANS.1)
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
        let may_use = ui.caller.may(Right {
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
            ui.caller
                .may_decide(&namespace, verb, (ACCESS_POLICIES.1, parent), REQUESTS.1)
                .await
        };
        let may_delete = ui.caller.may(Right {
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
            &ui.caller.user,
            may_decide,
            may_delete,
        )
    });
    let may_create = ui.caller.may(Right {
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
    let plan = whole(ui.caller.api(PLANS, &namespace).get(&name).await?);
    let found = ui.caller.sql(&namespace, &plan).await?;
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

/// Says where a decision was made when the caller left no note.
fn noted(message: &mut String) {
    if message.trim().is_empty() {
        *message = "Decided in pgroles ui".to_string();
    }
}

fn recorded(by: Option<String>) -> Answer {
    Ok(Json(json!({ "decidedBy": by })))
}

async fn decide_plan(
    State(ui): State<Arc<Ui>>,
    Path((namespace, name)): Path<(String, String)>,
    Json(mut decision): Json<PlanDecision>,
) -> Answer {
    noted(&mut decision.message);
    let shown = Shown::Plan {
        caller: &ui.caller,
        namespace: &namespace,
        decision: &decision,
    };
    let plans = ui.caller.api(PLANS, &namespace);
    recorded(write_decision(&plans, &name, &ui.caller.user, shown).await?)
}

async fn decide_request(
    State(ui): State<Arc<Ui>>,
    Path((namespace, name)): Path<(String, String)>,
    Json(mut decision): Json<RequestDecision>,
) -> Answer {
    noted(&mut decision.message);
    let shown = Shown::Request(&decision);
    let requests = ui.caller.api(REQUESTS, &namespace);
    recorded(write_decision(&requests, &name, &ui.caller.user, shown).await?)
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
    let policy = ui
        .caller
        .api(ACCESS_POLICIES, &namespace)
        .get(&new.policy)
        .await?;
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
        "requestedBy": {"username": ui.caller.user},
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
        .caller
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
    ui.caller
        .api(REQUESTS, &namespace)
        .delete(&name, &only_this)
        .await?;
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests;

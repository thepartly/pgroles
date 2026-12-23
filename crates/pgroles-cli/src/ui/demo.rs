//! A made-up cluster in memory, for `pgroles ui --demo` and for the tests.
//!
//! It stands in for the Kubernetes API itself rather than for this program's
//! use of it, so the demo and the tests go through the same requests, checks
//! and views as a real cluster does. It knows only what those requests need.

use std::convert::Infallible;
use std::sync::{Arc, Mutex};

use axum::http::{Method, Request, Response, StatusCode};
use jiff::{SignedDuration, Timestamp};
use kube::Client;
use kube::client::Body;
use serde_json::{Value, json};

use crate::cluster::sha256_hex;

/// Who the demo's visitor is.
const VISITOR: &str = "ana@example.com";
/// When the demo's operator last moved an object on.
const SINCE: &str = "demo/since";

pub struct Object {
    pub plural: &'static str,
    pub value: Value,
}

#[derive(Default)]
pub struct Cluster {
    pub user: String,
    pub objects: Vec<Object>,
    /// `verb resource` pairs that the user does not have, such as
    /// `approve postgrespolicies`.
    pub denied: Vec<&'static str>,
    /// How many of the next writes find that someone else wrote first.
    pub conflicts: usize,
    /// Whether an operator acts on what is written.
    pub has_operator: bool,
    pub made: usize,
}

impl Cluster {
    pub fn client(self) -> (Client, Arc<Mutex<Self>>) {
        let cluster = Arc::new(Mutex::new(self));
        let shared = cluster.clone();
        let service = tower::service_fn(move |request: Request<Body>| {
            let cluster = shared.clone();
            async move {
                let (parts, body) = request.into_parts();
                let body = body.collect_bytes().await.unwrap_or_default();
                let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let path = parts.uri.path().to_string();
                let (code, answer) = {
                    let mut cluster = cluster.lock().expect("no panics");
                    if cluster.has_operator {
                        cluster.operate();
                    }
                    cluster.answer(&parts.method, &path, body)
                };
                let answer = Body::from(answer.to_string().into_bytes());
                let mut response = Response::new(answer);
                *response.status_mut() = code;
                Ok::<_, Infallible>(response)
            }
        });
        (Client::new(service, "default"), cluster)
    }

    pub fn find(&mut self, plural: &str, namespace: &str, name: &str) -> Option<&mut Value> {
        self.objects
            .iter_mut()
            .filter(|object| object.plural == plural)
            .map(|object| &mut object.value)
            .find(|value| {
                value["metadata"]["namespace"] == namespace && value["metadata"]["name"] == name
            })
    }

    fn answer(&mut self, method: &Method, path: &str, body: Value) -> (StatusCode, Value) {
        if path.ends_with("/selfsubjectreviews") {
            let answer = json!({"metadata": {}, "status": {"userInfo": {"username": self.user}}});
            return (StatusCode::CREATED, answer);
        }
        if path.ends_with("/selfsubjectaccessreviews") {
            let asked = &body["spec"]["resourceAttributes"];
            let right = format!(
                "{} {}",
                asked["verb"].as_str().unwrap_or_default(),
                asked["resource"].as_str().unwrap_or_default()
            );
            let allowed = !self.denied.contains(&right.as_str());
            let answer =
                json!({"metadata": {}, "spec": body["spec"], "status": {"allowed": allowed}});
            return (StatusCode::CREATED, answer);
        }

        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        // Both `apis/{group}/{version}` and `api/{version}` come first.
        let rest = if parts[0] == "apis" { 3 } else { 2 };
        let (namespace, rest) = match parts.get(rest..) {
            Some(["namespaces", namespace, rest @ ..]) => (Some(*namespace), rest),
            Some(rest) => (None, rest),
            None => return refusal(StatusCode::NOT_FOUND, "NotFound", path),
        };
        let verb = match (method.as_str(), rest.len()) {
            ("GET", 1) => "list",
            ("GET", _) => "get",
            ("POST", _) => "create",
            ("PATCH", _) => "patch",
            ("DELETE", _) => "delete",
            _ => "",
        };
        let Some(&plural) = rest.first() else {
            return refusal(StatusCode::NOT_FOUND, "NotFound", path);
        };
        if self.denied.contains(&format!("{verb} {plural}").as_str()) {
            let why = format!("User \"{}\" cannot {verb} resource \"{plural}\"", self.user);
            return refusal(StatusCode::FORBIDDEN, "Forbidden", &why);
        }
        match (verb, namespace, rest) {
            ("list", _, _) => {
                let items: Vec<&Value> = self
                    .objects
                    .iter()
                    .filter(|object| object.plural == plural)
                    .map(|object| &object.value)
                    .filter(|value| {
                        namespace.is_none_or(|name| value["metadata"]["namespace"] == name)
                    })
                    .collect();
                (StatusCode::OK, json!({"metadata": {}, "items": items}))
            }
            ("create", Some(namespace), _) => self.create(namespace, body),
            (_, Some(namespace), [_, name, ..]) => {
                let (conflicts, name) = (self.conflicts, name.to_string());
                let Some(found) = self.find(plural, namespace, &name) else {
                    let why = format!("{plural}.pgroles.io \"{name}\" not found");
                    return refusal(StatusCode::NOT_FOUND, "NotFound", &why);
                };
                match verb {
                    "patch" if conflicts > 0 => {
                        self.conflicts -= 1;
                        refusal(StatusCode::CONFLICT, "Conflict", "it has been modified")
                    }
                    "patch" => patch(found, body),
                    "delete" => {
                        let asked = &body["preconditions"]["uid"];
                        if !asked.is_null() && *asked != found["metadata"]["uid"] {
                            return refusal(StatusCode::CONFLICT, "Conflict", "the UID differs");
                        }
                        let deleted = found.clone();
                        self.objects.retain(|object| object.value != deleted);
                        (StatusCode::OK, deleted)
                    }
                    _ => (StatusCode::OK, found.clone()),
                }
            }
            _ => refusal(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", path),
        }
    }

    /// Only requests are ever created through the page.
    fn create(&mut self, namespace: &str, mut value: Value) -> (StatusCode, Value) {
        self.made += 1;
        let prefix = value["metadata"]["generateName"]
            .as_str()
            .unwrap_or("made-");
        let name = format!("{prefix}{:05x}", 0x5a3c1 + 7919 * self.made);
        value["metadata"] = json!({
            "name": name,
            "namespace": namespace,
            "uid": format!("uid-{name}"),
            "resourceVersion": "1",
            "creationTimestamp": ago(0),
        });
        let made = value.clone();
        self.objects.push(Object {
            plural: "ephemeralaccessrequests",
            value,
        });
        (StatusCode::CREATED, made)
    }

    /// Do what the operator would have done by now.
    fn operate(&mut self) {
        let policies: Vec<Value> = self
            .objects
            .iter()
            .filter(|object| object.plural == "ephemeralaccesspolicies")
            .map(|object| object.value.clone())
            .collect();
        let mut applied = Vec::new();
        for object in &mut self.objects {
            match object.plural {
                "postgrespolicyplans" => {
                    if step_plan(&mut object.value) {
                        applied.push(object.value["spec"]["policyRef"]["name"].clone());
                    }
                }
                "ephemeralaccessrequests" => {
                    let policy = policies.iter().find(|policy| {
                        policy["metadata"]["name"]
                            == object.value["spec"]["accessPolicyRef"]["name"]
                    });
                    step_request(&mut object.value, policy);
                }
                _ => {}
            }
        }
        for object in &mut self.objects {
            if object.plural == "postgrespolicies"
                && applied.contains(&object.value["metadata"]["name"])
            {
                object.value["status"]["conditions"] = settled();
            }
        }
    }
}

fn refusal(code: StatusCode, reason: &str, message: &str) -> (StatusCode, Value) {
    let answer = json!({
        "kind": "Status",
        "apiVersion": "v1",
        "status": "Failure",
        "message": message,
        "reason": reason,
        "code": code.as_u16(),
    });
    (code, answer)
}

/// Apply a merge patch to the status, on the version it names.
fn patch(object: &mut Value, patch: Value) -> (StatusCode, Value) {
    let asked = &patch["metadata"]["resourceVersion"];
    if !asked.is_null() && *asked != object["metadata"]["resourceVersion"] {
        return refusal(StatusCode::CONFLICT, "Conflict", "it has been modified");
    }
    for (field, value) in patch["status"].as_object().into_iter().flatten() {
        object["status"][field] = value.clone();
    }
    let version = object["metadata"]["resourceVersion"].as_str();
    let version = version.and_then(|version| version.parse::<u64>().ok());
    object["metadata"]["resourceVersion"] = json!((version.unwrap_or(0) + 1).to_string());
    (StatusCode::OK, object.clone())
}

// ---------------------------------------------------------------------------
// The demo's operator
// ---------------------------------------------------------------------------

fn ago(seconds: i64) -> String {
    let time = Timestamp::now() - SignedDuration::from_secs(seconds);
    time.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Seconds since a timestamp, negative while it is in the future.
fn since(value: &Value) -> Option<i64> {
    let time: Timestamp = value.as_str()?.parse().ok()?;
    Some(Timestamp::now().as_second() - time.as_second())
}

/// Seconds that the object has been where it is.
fn rested(object: &mut Value) -> i64 {
    if let Some(rested) = since(&object["metadata"]["annotations"][SINCE]) {
        return rested;
    }
    object["metadata"]["annotations"][SINCE] = json!(ago(0));
    0
}

fn phase(object: &Value) -> String {
    let phase = object["status"]["phase"].as_str();
    phase.unwrap_or_default().to_string()
}

fn move_to(object: &mut Value, phase: &str) {
    object["status"]["phase"] = json!(phase);
    object["metadata"]["annotations"][SINCE] = json!(ago(0));
}

fn decided(object: &Value, kind: &str) -> bool {
    object["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|condition| condition["type"] == kind && condition["status"] == "True")
}

/// Move a plan on. True when it has just been applied.
fn step_plan(plan: &mut Value) -> bool {
    let is_candidate = plan["spec"]["origin"].is_object();
    match phase(plan).as_str() {
        "Pending" if decided(plan, "Denied") => move_to(plan, "Rejected"),
        "Pending" if decided(plan, "Approved") => move_to(plan, "Approved"),
        "Approved" if !is_candidate && rested(plan) >= 2 => move_to(plan, "Applying"),
        "Applying" if rested(plan) >= 2 => {
            move_to(plan, "Applied");
            plan["status"]["appliedAt"] = json!(ago(0));
            return true;
        }
        _ => {}
    }
    false
}

/// Seconds in a duration such as `1h30m`.
fn seconds(duration: &str) -> i64 {
    let (mut total, mut count) = (0, 0);
    for byte in duration.bytes() {
        match byte {
            b'0'..=b'9' => count = count * 10 + i64::from(byte - b'0'),
            unit => {
                total += count
                    * match unit {
                        b'h' => 3600,
                        b'm' => 60,
                        _ => 1,
                    };
                count = 0;
            }
        }
    }
    total
}

fn step_request(request: &mut Value, policy: Option<&Value>) {
    if request["status"].is_null() {
        request["status"] = json!({"phase": "Pending", "conditions": []});
    }
    match phase(request).as_str() {
        "Pending" | "PendingApproval" if decided(request, "Denied") => {
            move_to(request, "Denied");
            request["status"]["endedAt"] = json!(ago(0));
        }
        "Pending" if rested(request) >= 1 => {
            let Some(policy) = policy else { return };
            let asked = &request["spec"]["requestedDuration"];
            let duration = asked
                .as_str()
                .or(policy["spec"]["defaultDuration"].as_str())
                .unwrap_or("30m");
            let subject = &request["spec"]["subject"]["role"];
            let memberships: Vec<Value> = policy["spec"]["memberships"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|edge| json!({"role": edge["role"], "member": subject, "inherit": edge["inherit"]}))
                .collect();
            request["status"]["resolvedAccess"] = json!({
                "grantedDuration": format!("{}s", seconds(duration)),
                "bundleHash": format!("sha256:{}", sha256_hex(&format!("{memberships:?}{duration}"))),
                "memberships": memberships,
                "targetPolicyUid": format!(
                    "uid-{}",
                    policy["spec"]["postgresPolicyRef"]["name"].as_str().unwrap_or_default()
                ),
                "targetDatabaseFingerprint": format!("sha256:{}", sha256_hex("orders")),
            });
            if policy["spec"]["approval"]["mode"] == "Required" {
                request["status"]["approvalRequirement"] = json!("Standard");
                request["status"]["approvalExpiresAt"] = json!(ago(-15 * 60));
                move_to(request, "PendingApproval");
            } else {
                request["status"]["approvalRequirement"] = json!("NotRequired");
                move_to(request, "Applying");
            }
        }
        "PendingApproval" if decided(request, "Approved") => move_to(request, "Applying"),
        "PendingApproval"
            if since(&request["status"]["approvalExpiresAt"]).is_some_and(|late| late >= 0) =>
        {
            move_to(request, "ApprovalExpired");
            request["status"]["endedAt"] = json!(ago(0));
        }
        "Applying" if rested(request) >= 2 => {
            let duration = request["status"]["resolvedAccess"]["grantedDuration"]
                .as_str()
                .map_or(0, seconds);
            request["status"]["activatedAt"] = json!(ago(0));
            request["status"]["expiresAt"] = json!(ago(-duration));
            move_to(request, "Active");
        }
        "Active" if since(&request["status"]["expiresAt"]).is_some_and(|late| late >= 0) => {
            move_to(request, "Ended");
            request["status"]["endedAt"] = json!(ago(0));
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// The demo's objects
// ---------------------------------------------------------------------------

fn settled() -> Value {
    json!([
        {"type": "Ready", "status": "True", "reason": "Reconciled"},
        {"type": "Drifted", "status": "False", "reason": "InSync"},
    ])
}

fn pending() -> Value {
    json!([
        {"type": "Ready", "status": "True", "reason": "Planned"},
        {"type": "Drifted", "status": "True", "reason": "ChangesPending"},
    ])
}

pub fn object(plural: &'static str, namespace: &str, name: &str, age: i64, body: Value) -> Object {
    let mut value = body;
    value["metadata"] = json!({
        "name": name,
        "namespace": namespace,
        "uid": format!("uid-{name}"),
        "resourceVersion": "1",
        "generation": 1,
        "creationTimestamp": ago(age),
    });
    Object { plural, value }
}

fn policy(namespace: &str, name: &str, spec: Value, conditions: Value) -> Object {
    let status = json!({
        "observed_generation": 1,
        "last_successful_reconcile_time": ago(140),
        "conditions": conditions,
    });
    let body = json!({"spec": spec, "status": status});
    object("postgrespolicies", namespace, name, 90 * 86400, body)
}

/// An open plan. `status` is merged over what every plan has.
pub fn plan(
    namespace: &str,
    name: &str,
    policy: &str,
    age: i64,
    sql: &str,
    status: Value,
) -> Object {
    let mut body = json!({
        "spec": {"policyRef": {"name": policy}, "reconciliationMode": "authoritative"},
        "status": {
            "phase": "Pending",
            "conditions": [
                {"type": "Computed", "status": "True"},
                {"type": "Approved", "status": "False", "reason": "PendingApproval"},
            ],
            "changeDigest": format!("sha256:{}", sha256_hex(sql)),
            "sqlInline": sql,
            "redactedSqlHash": sha256_hex(sql),
            "sqlStatements": sql.matches(';').count(),
            "computedAt": ago(age),
            "revalidatedAt": ago(140),
        },
    });
    for (field, value) in status.as_object().into_iter().flatten() {
        body["status"][field] = value.clone();
    }
    object("postgrespolicyplans", namespace, name, age, body)
}

const ORDERS_SQL: &str = r#"CREATE ROLE "orders-exporter" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5;
GRANT "orders-viewer" TO "orders-exporter" WITH INHERIT TRUE;
GRANT SELECT ON TABLE "orders"."invoices" TO "orders-viewer";
GRANT SELECT ON TABLE "orders"."refunds" TO "orders-viewer";
REVOKE DELETE ON TABLE "orders"."invoices" FROM "orders-editor";
REVOKE INSERT ON TABLE "orders"."refunds" FROM "orders-viewer";
REVOKE "orders-editor" FROM "legacy-importer";
ALTER DEFAULT PRIVILEGES FOR ROLE "orders-owner" IN SCHEMA "orders" GRANT SELECT ON TABLES TO "orders-viewer";
"#;

const CANDIDATE_SQL: &str = r#"REVOKE "orders-editor" FROM "contractor";
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'contractor' AND pid <> pg_backend_pid();
REASSIGN OWNED BY "contractor" TO "orders-owner";
DROP OWNED BY "contractor";
DROP ROLE "contractor";
"#;

const REPORTING_SQL: &str = r#"GRANT USAGE ON SCHEMA "reporting" TO "analyst";
GRANT SELECT ON TABLE "reporting"."daily_sales" TO "analyst";
"#;

fn request(name: &str, policy: &str, subject: &str, by: &str, age: i64, why: &str) -> Value {
    json!({
        "metadata": {"name": name},
        "spec": {
            "accessPolicyRef": {"name": policy},
            "subject": {"role": subject},
            "requestedBy": {"username": by},
            "requestedDuration": "30m",
            "justification": why,
            "entitlement": "Entitled",
        },
        "status": {
            "phase": "PendingApproval",
            "conditions": [{"type": "Resolved", "status": "True"}],
            "approvalRequirement": "Standard",
            "approvalExpiresAt": ago(age - 15 * 60),
            "resolvedAccess": {
                "grantedDuration": "1800s",
                "bundleHash": format!("sha256:{}", sha256_hex(name)),
                "memberships": [{"role": "orders-editor", "member": subject, "inherit": false}],
                "targetPolicyUid": "uid-orders",
                "targetDatabaseFingerprint": format!("sha256:{}", sha256_hex("orders")),
            },
        },
    })
}

fn requests(namespace: &str) -> Vec<Object> {
    let made = |age: i64, request: Value| {
        let name = request["metadata"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        object("ephemeralaccessrequests", namespace, &name, age, request)
    };
    let waiting = request(
        "orders-incident-7k2pd",
        "orders-incident",
        "ben",
        "ben@example.com",
        180,
        "Refund 8812 is stuck and needs a manual fix",
    );
    let mut escalated = request(
        "orders-incident-q9x4w",
        "orders-incident",
        "cleo",
        "cleo@example.com",
        420,
        "Covering for Ben tonight",
    );
    escalated["spec"]["entitlement"] = json!("Unentitled");
    escalated["status"]["approvalRequirement"] = json!("Escalated");
    let mut active = request(
        "orders-read-m4d8s",
        "orders-read",
        "ana",
        VISITOR,
        660,
        "Checking invoice totals after the migration",
    );
    active["status"]["phase"] = json!("Active");
    active["status"]["approvalRequirement"] = json!("NotRequired");
    active["status"]["resolvedAccess"]["memberships"] =
        json!([{"role": "orders-viewer", "member": "ana", "inherit": true}]);
    active["status"]["activatedAt"] = json!(ago(655));
    active["status"]["expiresAt"] = json!(ago(655 - 1800));
    let mut denied = request(
        "orders-incident-c2v6n",
        "orders-incident",
        "dan",
        "dan@example.com",
        7200,
        "Need to look at something",
    );
    denied["status"]["phase"] = json!("Denied");
    denied["status"]["endedAt"] = json!(ago(7000));
    denied["status"]["decidedBy"] = json!({"username": VISITOR});
    denied["status"]["conditions"] = json!([{
        "type": "Denied",
        "status": "True",
        "reason": "DeniedByAccessReview",
        "message": "Please say which order, and ask again",
    }]);
    vec![
        made(180, waiting),
        made(420, escalated),
        made(660, active),
        made(7200, denied),
    ]
}

pub fn client() -> Client {
    // It declares more or less what the small made-up database holds.
    let orders = json!({
        "connection": {"secretRef": {"name": "orders-db"}},
        "interval": "5m",
        "mode": "apply",
        "approval": "manual",
        "default_owner": "orders-owner",
        "profiles": {
            "viewer": {
                "grants": [
                    {"privileges": ["USAGE"], "object": {"type": "schema"}},
                    {"privileges": ["SELECT"], "object": {"type": "table", "name": "*"}},
                    {"privileges": ["SELECT"], "object": {"type": "view", "name": "*"}},
                ],
                "default_privileges": [{"privileges": ["SELECT"], "on_type": "table"}],
            },
            "editor": {
                "grants": [
                    {"privileges": ["INSERT", "UPDATE"], "object": {"type": "table", "name": "*"}},
                    {"privileges": ["USAGE"], "object": {"type": "sequence", "name": "*"}},
                ],
                "default_privileges": [
                    {"privileges": ["INSERT", "UPDATE"], "on_type": "table"},
                ],
            },
        },
        "schemas": [
            {"name": "orders", "owner": "orders-owner", "profiles": ["viewer", "editor"]},
        ],
        "roles": [
            {"name": "ana", "login": true},
            {"name": "ben", "login": true},
            {"name": "cleo", "login": true},
            {"name": "dana", "login": true},
            {"name": "orders-app", "login": true, "password": {"generate": {}},
             "connection_limit": 40, "comment": "The orders service"},
            {"name": "orders-migrator", "login": true, "external": true},
            {"name": "orders-owner", "comment": "Owns the tables. Nobody logs in as it."},
        ],
        "grants": [
            {"role": "orders-editor", "privileges": ["DELETE"],
             "object": {"type": "table", "schema": "orders", "name": "invoices"}},
        ],
        "memberships": [
            {"role": "orders-viewer", "members": [
                {"name": "ana"}, {"name": "cleo"}, {"name": "orders-editor"},
            ]},
            {"role": "orders-editor", "members": [
                {"name": "dana"}, {"name": "orders-app"},
                {"name": "cleo", "inherit": false, "admin": true},
            ]},
            {"role": "orders-owner", "members": [{"name": "orders-migrator"}]},
        ],
        "retirements": [
            {"role": "contractor", "reassign_owned_to": "orders-owner", "drop_owned": true},
        ],
    });
    let reporting = json!({
        "connection": {"secretRef": {"name": "reporting-db"}},
        "mode": "observe",
        "approval": "manual",
        "roles": [{"name": "analyst", "login": true}],
        "grants": [
            {"role": "analyst", "privileges": ["USAGE"],
             "object": {"type": "schema", "name": "reporting"}},
            {"role": "analyst", "privileges": ["SELECT"],
             "object": {"type": "table", "schema": "reporting", "name": "daily_sales"}},
        ],
    });
    let mut candidate = plan(
        "shop",
        "orders-offboard-plan-20260301-101500-9f1c2a",
        "orders",
        3000,
        CANDIDATE_SQL,
        json!({"changeSummary": {
            "roles_dropped": 1, "members_removed": 1, "sessions_terminated": 1, "total": 5,
        }}),
    );
    candidate.value["spec"]["origin"] = json!({
        "kind": "PostgresPolicyCandidate",
        "name": "orders-offboard-contractor-x7k2p",
    });
    let mut objects = vec![
        policy("shop", "orders", orders, pending()),
        policy("shop", "reporting", reporting, pending()),
        policy(
            "payments",
            "ledger",
            json!({
                "connection": {"secretRef": {"name": "ledger-db"}},
                "mode": "apply",
                "approval": "auto",
                "roles": [{"name": "ledger-app", "login": true}],
            }),
            settled(),
        ),
        plan(
            "shop",
            "orders-plan-20260301-110212-4be07d",
            "orders",
            540,
            ORDERS_SQL,
            json!({"changeSummary": {
                "roles_created": 1, "members_added": 1, "grants_added": 2, "grants_revoked": 2,
                "members_removed": 1, "default_privileges_set": 1, "total": 8,
            }}),
        ),
        candidate,
        plan(
            "shop",
            "reporting-plan-20260301-104800-c81d33",
            "reporting",
            1500,
            REPORTING_SQL,
            json!({"changeSummary": {"grants_added": 2, "total": 2}}),
        ),
        plan(
            "shop",
            "orders-plan-20260227-091730-1a6e5b",
            "orders",
            4 * 86400,
            REPORTING_SQL,
            json!({
                "phase": "Applied",
                "appliedAt": ago(4 * 86400 - 900),
                "changeSummary": {"grants_added": 2, "total": 2},
                "decidedBy": {"username": "ben@example.com"},
                "conditions": [{
                    "type": "Approved",
                    "status": "True",
                    "reason": "ApprovedByReviewer",
                    "message": "Matches the ticket",
                }],
            }),
        ),
        object(
            "ephemeralaccesspolicies",
            "shop",
            "orders-incident",
            60 * 86400,
            json!({
                "spec": {
                    "displayName": "Fix orders by hand",
                    "description": "Write access to orders during an incident.",
                    "postgresPolicyRef": {"name": "orders"},
                    "memberships": [{"role": "orders-editor", "inherit": false}],
                    "maximumDuration": "1h",
                    "defaultDuration": "30m",
                    "justification": {"required": true},
                    "approval": {"mode": "Required", "unentitledRequesters": "RequireApproval"},
                },
                "status": {"conditions": [{"type": "Accepted", "status": "True"}]},
            }),
        ),
        object(
            "ephemeralaccesspolicies",
            "shop",
            "orders-read",
            60 * 86400,
            json!({
                "spec": {
                    "displayName": "Read orders",
                    "description": "Read-only access to every orders table.",
                    "postgresPolicyRef": {"name": "orders"},
                    "memberships": [{"role": "orders-viewer", "inherit": true}],
                    "maximumDuration": "8h",
                    "defaultDuration": "30m",
                    "justification": {"required": false},
                    "approval": {"mode": "Automatic"},
                },
                "status": {"conditions": [{"type": "Accepted", "status": "True"}]},
            }),
        ),
    ];
    objects.extend(requests("shop"));
    let cluster = Cluster {
        user: VISITOR.to_string(),
        objects,
        has_operator: true,
        ..Default::default()
    };
    cluster.client().0
}

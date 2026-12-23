use super::demo::{Cluster, object, plan};
use super::*;
use axum::body::Body;
use tower::ServiceExt;

const PLAN: &str = "orders-plan-1";
const SQL: &str = "GRANT SELECT ON TABLE \"a\".\"b\" TO \"c\";\n";

fn cluster() -> Cluster {
    let mut request = object(
        "ephemeralaccessrequests",
        "shop",
        "incident-1",
        60,
        json!({
            "spec": {
                "accessPolicyRef": {"name": "incident"},
                "subject": {"role": "ben"},
                "requestedBy": {"username": "ben"},
            },
            "status": {
                "phase": "PendingApproval",
                "approvalRequirement": "Standard",
                "conditions": [{"type": "Resolved", "status": "True"}],
                "resolvedAccess": {
                    "bundleHash": "sha256:bb",
                    "grantedDuration": "1800s",
                    "memberships": [],
                },
            },
        }),
    );
    request.value["metadata"]["uid"] = json!("uid-incident-1");
    let spec = json!({"spec": {"postgresPolicyRef": {"name": "orders"}}});
    let access = object("ephemeralaccesspolicies", "shop", "incident", 60, spec);
    Cluster {
        user: "ana".to_string(),
        objects: vec![
            plan("shop", PLAN, "orders", 60, SQL, json!({})),
            request,
            access,
        ],
        ..Default::default()
    }
}

struct Page {
    app: Router,
    token: String,
    cluster: Arc<Mutex<Cluster>>,
}

impl Page {
    async fn new(cluster: Cluster) -> Self {
        let (client, cluster) = cluster.client();
        let ui = Ui::new(client, "test".into(), "shop".into(), false)
            .await
            .expect("the fake cluster answers");
        let token = ui.token.clone();
        let app = app(Arc::new(ui));
        Self {
            app,
            token,
            cluster,
        }
    }

    async fn send(&self, request: Request) -> (StatusCode, String) {
        let response = self.app.clone().oneshot(request).await.expect("infallible");
        let code = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await;
        let body = String::from_utf8(body.expect("a body").to_vec()).expect("text");
        (code, body)
    }

    async fn call(&self, method: &str, path: &str, body: Value) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri(format!("/api/{path}"))
            .header("host", "127.0.0.1:8432")
            .header("content-type", "application/json")
            .header(TOKEN_HEADER, &self.token)
            .body(Body::from(body.to_string()))
            .expect("a request");
        self.send(request).await
    }

    async fn get(&self, path: &str) -> Value {
        let (code, body) = self.call("GET", path, Value::Null).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        serde_json::from_str(&body).expect("JSON")
    }

    fn stored(&self, plural: &str, name: &str) -> Value {
        let mut cluster = self.cluster.lock().expect("no panics");
        cluster
            .find(plural, "shop", name)
            .expect("still there")
            .clone()
    }

    async fn decide_plan(&self, change: Value) -> (StatusCode, String) {
        let digest = format!("sha256:{}", sha256_hex(SQL));
        let mut body = json!({
            "approved": true,
            "message": "looks right",
            "uid": format!("uid-{PLAN}"),
            "changeDigest": digest,
            "sqlHash": sha256_hex(SQL),
        });
        for (field, value) in change.as_object().expect("an object") {
            body[field] = value.clone();
        }
        self.call("POST", &format!("shop/plans/{PLAN}/decision"), body)
            .await
    }

    async fn decide_request(&self, change: Value) -> (StatusCode, String) {
        let mut body = json!({
            "approved": true,
            "uid": "uid-incident-1",
            "bundleHash": "sha256:bb",
            "duration": "1800s",
            "escalated": false,
        });
        for (field, value) in change.as_object().expect("an object") {
            body[field] = value.clone();
        }
        self.call("POST", "shop/requests/incident-1/decision", body)
            .await
    }

    fn plan_is_undecided(&self) -> bool {
        self.stored("postgrespolicyplans", PLAN)["status"]["decidedBy"].is_null()
    }

    fn request_is_undecided(&self) -> bool {
        self.stored("ephemeralaccessrequests", "incident-1")["status"]["decidedBy"].is_null()
    }
}

#[tokio::test]
async fn the_api_needs_the_token_and_the_page_does_not_hold_it() {
    let page = Page::new(cluster()).await;
    let ask = |path: &str, token: Option<&str>| {
        let request = Request::builder().uri(path).header("host", "localhost:9");
        let request = match token {
            Some(token) => request.header(TOKEN_HEADER, token),
            None => request,
        };
        request.body(Body::empty()).expect("a request")
    };
    for token in [None, Some(""), Some("0123")] {
        let (code, _) = page.send(ask("/api/me", token)).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{token:?}");
    }
    let (code, _) = page.send(ask("/api/me", Some(&page.token))).await;
    assert_eq!(code, StatusCode::OK);

    let (code, body) = page.send(ask("/", None)).await;
    assert_eq!(code, StatusCode::OK);
    assert!(!body.contains(&page.token));
    assert!(!body.contains("{nonce}"));
}

#[tokio::test]
async fn another_name_for_this_machine_is_refused() {
    let page = Page::new(cluster()).await;
    for (host, expected) in [
        ("127.0.0.1:8432", StatusCode::OK),
        ("localhost", StatusCode::OK),
        ("[::1]:8432", StatusCode::OK),
        ("rebound.example:8432", StatusCode::MISDIRECTED_REQUEST),
        ("127.0.0.1.example", StatusCode::MISDIRECTED_REQUEST),
        ("", StatusCode::MISDIRECTED_REQUEST),
    ] {
        let request = Request::builder().uri("/api/me").header("host", host);
        let request = request.header(TOKEN_HEADER, &page.token);
        let (code, _) = page.send(request.body(Body::empty()).unwrap()).await;
        assert_eq!(code, expected, "{host}");
    }
}

#[tokio::test]
async fn an_approval_records_one_decision_and_who_made_it() {
    let page = Page::new(cluster()).await;
    let (code, body) = page.decide_plan(json!({})).await;
    assert_eq!(code, StatusCode::OK, "{body}");

    let status = &page.stored("postgrespolicyplans", PLAN)["status"];
    assert_eq!(status["decidedBy"], json!({"username": "ana"}));
    let conditions = status["conditions"].as_array().expect("conditions");
    let approved: Vec<&Value> = conditions
        .iter()
        .filter(|condition| condition["type"] == "Approved")
        .collect();
    assert_eq!(approved.len(), 1, "a second entry would wedge the plan");
    assert_eq!(approved[0]["status"], "True");
    assert_eq!(approved[0]["reason"], "ApprovedByReviewer");
    assert_eq!(approved[0]["message"], "looks right");
    assert!(
        conditions
            .iter()
            .any(|condition| condition["type"] == "Computed")
    );
}

#[tokio::test]
async fn a_denial_needs_no_sql() {
    let mut cluster = cluster();
    cluster.objects[0].value["status"]["redactedSqlHash"] = json!("something else");
    let page = Page::new(cluster).await;
    let (code, body) = page.decide_plan(json!({"approved": false})).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let status = &page.stored("postgrespolicyplans", PLAN)["status"];
    assert!(
        status["conditions"]
            .as_array()
            .expect("conditions")
            .iter()
            .any(|condition| condition["type"] == "Denied" && condition["status"] == "True")
    );
}

#[tokio::test]
async fn a_plan_other_than_the_one_on_the_page_is_not_decided() {
    let page = Page::new(cluster()).await;
    for change in [
        json!({"uid": "recreated"}),
        json!({"changeDigest": "sha256:other"}),
        json!({"changeDigest": "sha256:other", "approved": false}),
    ] {
        let (code, body) = page.decide_plan(change).await;
        assert_eq!(code, StatusCode::CONFLICT, "{body}");
        assert!(page.plan_is_undecided());
    }
}

#[tokio::test]
async fn a_closed_plan_is_not_decided() {
    let mut superseded = cluster();
    superseded.objects[0].value["status"]["phase"] = json!("Superseded");
    let page = Page::new(superseded).await;
    let (code, body) = page.decide_plan(json!({})).await;
    assert_eq!(code, StatusCode::CONFLICT);
    assert_eq!(body, "This plan is now superseded.");

    let page = Page::new(cluster()).await;
    assert_eq!(page.decide_plan(json!({})).await.0, StatusCode::OK);
    let (code, body) = page.decide_plan(json!({"approved": false})).await;
    assert_eq!(code, StatusCode::CONFLICT);
    assert_eq!(body, "This plan is already approved by ana.");
}

#[tokio::test]
async fn a_plan_of_a_request_is_neither_shown_nor_decided() {
    let mut cluster = cluster();
    cluster.objects[0].value["spec"]["scope"] = json!({"kind": "MembershipBundle"});
    let page = Page::new(cluster).await;
    assert_eq!(page.get("shop").await["plans"]["items"], json!([]));
    assert_eq!(page.decide_plan(json!({})).await.0, StatusCode::CONFLICT);
    assert!(page.plan_is_undecided());
}

#[tokio::test]
async fn altered_sql_is_never_approved() {
    let mut cluster = cluster();
    cluster.objects[0].value["status"]["sqlInline"] = json!("SELECT 1;");
    let page = Page::new(cluster).await;
    let sql = page.get(&format!("shop/plans/{PLAN}/sql")).await;
    assert_eq!(sql["altered"], true);
    for without_sql in [false, true] {
        let (code, _) = page.decide_plan(json!({"withoutSql": without_sql})).await;
        assert_eq!(code, StatusCode::CONFLICT);
    }
    assert!(page.plan_is_undecided());
}

#[tokio::test]
async fn sql_that_cannot_be_shown_in_full_needs_an_acknowledgement() {
    let mut truncated = cluster();
    truncated.objects[0].value["status"]["sqlTruncated"] = json!(true);
    let mut unreadable = cluster();
    unreadable.objects[0].value["status"]["sqlInline"] = Value::Null;
    unreadable.objects[0].value["status"]["sqlRef"] =
        json!({"name": "sql", "key": "plan.sql.gz", "compression": "gzip"});
    unreadable.denied = vec!["get configmaps"];

    let mut unverified = cluster();
    unverified.objects[0].value["status"]["redactedSqlHash"] = Value::Null;

    for cluster in [truncated, unreadable, unverified] {
        let page = Page::new(cluster).await;
        let (code, body) = page.decide_plan(json!({})).await;
        assert_eq!(code, StatusCode::CONFLICT, "{body}");
        assert!(page.plan_is_undecided());
        let (code, body) = page.decide_plan(json!({"withoutSql": true})).await;
        assert_eq!(code, StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn sql_that_changed_with_its_hash_is_not_approved() {
    let mut cluster = cluster();
    let status = &mut cluster.objects[0].value["status"];
    status["sqlInline"] = json!("SELECT 1;");
    status["redactedSqlHash"] = json!(sha256_hex("SELECT 1;"));
    let page = Page::new(cluster).await;
    let sql = page.get(&format!("shop/plans/{PLAN}/sql")).await;
    assert_eq!(sql["verified"], true, "the new text matches the new hash");
    for change in [
        json!({}),
        json!({"withoutSql": true}),
        json!({"sqlHash": null}),
    ] {
        let (code, body) = page.decide_plan(change).await;
        assert_eq!(code, StatusCode::CONFLICT, "{body}");
    }
    assert!(page.plan_is_undecided());
    let (code, body) = page.decide_plan(json!({"sqlHash": sql["hash"]})).await;
    assert_eq!(code, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn sql_without_a_recorded_hash_is_not_called_verified() {
    let mut cluster = cluster();
    cluster.objects[0].value["status"]["redactedSqlHash"] = Value::Null;
    let page = Page::new(cluster).await;
    let sql = page.get(&format!("shop/plans/{PLAN}/sql")).await;
    assert_eq!(sql["verified"], false);
    assert_eq!(sql["altered"], false);
}

#[tokio::test]
async fn a_decision_is_tried_again_when_the_operator_wrote_first() {
    let mut twice = cluster();
    twice.conflicts = 2;
    let page = Page::new(twice).await;
    assert_eq!(page.decide_plan(json!({})).await.0, StatusCode::OK);

    let mut always = cluster();
    always.conflicts = 100;
    let page = Page::new(always).await;
    assert_eq!(page.decide_plan(json!({})).await.0, StatusCode::CONFLICT);
    assert!(page.plan_is_undecided());
    assert_eq!(page.cluster.lock().unwrap().conflicts, 100 - ATTEMPTS);
}

#[tokio::test]
async fn a_refusal_by_the_api_server_reaches_the_caller() {
    let mut cluster = cluster();
    cluster.denied = vec!["patch postgrespolicyplans", "approve postgrespolicies"];
    let page = Page::new(cluster).await;
    let shown = page.get("shop").await;
    let refused = shown["plans"]["items"][0]["refused"].as_str();
    assert!(refused.is_some_and(|why| why.contains("approve verb on postgrespolicies/orders")));

    let (code, body) = page.decide_plan(json!({})).await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert!(body.contains("cannot patch resource"), "{body}");
}

#[tokio::test]
async fn a_list_that_may_not_be_read_leaves_the_others() {
    let mut cluster = cluster();
    cluster.denied = vec!["list postgrespolicies", "list ephemeralaccesspolicies"];
    let page = Page::new(cluster).await;
    assert_eq!(page.get("me").await["namespaces"], json!(["shop"]));
    let shown = page.get("shop").await;
    let missing = shown["policies"]["missing"].as_str();
    assert!(missing.is_some_and(|why| why.contains("cannot list")));
    assert_eq!(shown["plans"]["items"][0]["state"], "waiting");
    assert_eq!(shown["requests"]["items"][0]["state"], "waiting");
}

#[tokio::test]
async fn approving_a_request_attests_what_was_shown() {
    let page = Page::new(cluster()).await;
    let (code, body) = page.decide_request(json!({})).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let status = &page.stored("ephemeralaccessrequests", "incident-1")["status"];
    let approved = status["conditions"]
        .as_array()
        .expect("conditions")
        .iter()
        .find(|condition| condition["type"] == "Approved")
        .expect("approved");
    assert_eq!(approved["bundleHash"], "sha256:bb");
    assert_eq!(approved["grantedDuration"], "1800s");
    assert_eq!(approved["approvalRequirement"], "Standard");
}

#[tokio::test]
async fn a_request_that_is_not_what_was_shown_is_not_approved() {
    let page = Page::new(cluster()).await;
    for change in [
        json!({"uid": "recreated"}),
        json!({"bundleHash": "sha256:other"}),
        json!({"bundleHash": null}),
        json!({"duration": "60s"}),
        json!({"escalated": true}),
    ] {
        let (code, _) = page.decide_request(change.clone()).await;
        assert_eq!(code, StatusCode::CONFLICT, "{change}");
    }
    assert!(page.request_is_undecided());

    let mut escalated = cluster();
    escalated.objects[1].value["spec"]["entitlement"] = json!("Unentitled");
    let page = Page::new(escalated).await;
    let (code, _) = page.decide_request(json!({})).await;
    assert_eq!(code, StatusCode::CONFLICT, "shown as an ordinary request");
    let (code, body) = page.decide_request(json!({"escalated": true})).await;
    assert_eq!(code, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_request_can_be_denied_before_it_is_resolved() {
    let mut cluster = cluster();
    cluster.objects[1].value["status"] = json!({"phase": "Pending", "conditions": []});
    let page = Page::new(cluster).await;
    let shown = json!({"bundleHash": null, "duration": null});
    let (code, _) = page.decide_request(shown.clone()).await;
    assert_eq!(code, StatusCode::CONFLICT, "there is no access to attest");
    let mut denied = shown;
    denied["approved"] = json!(false);
    assert_eq!(page.decide_request(denied).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_new_request_is_made_as_the_caller() {
    let page = Page::new(cluster()).await;
    let new = json!({"policy": "incident", "policyUid": "uid-incident", "policyGeneration": 1, "subject": "ana", "duration": " ", "requestedBy": "ben"});
    let (code, body) = page.call("POST", "shop/requests", new).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let body: Value = serde_json::from_str(&body).expect("JSON");
    let name = body["name"].as_str().expect("a name");
    assert!(name.starts_with("incident-"), "{name}");
    let spec = &page.stored("ephemeralaccessrequests", name)["spec"];
    assert_eq!(
        *spec,
        json!({
            "accessPolicyRef": {"name": "incident"},
            "subject": {"role": "ana"},
            "requestedBy": {"username": "ana"},
        })
    );
}

#[tokio::test]
async fn a_request_for_a_policy_that_was_replaced_is_not_made() {
    let page = Page::new(cluster()).await;
    for (uid, generation) in [("recreated", 1), ("uid-incident", 2)] {
        let new = json!({
            "policy": "incident", "policyUid": uid, "policyGeneration": generation, "subject": "ana",
        });
        let (code, body) = page.call("POST", "shop/requests", new).await;
        assert_eq!(code, StatusCode::CONFLICT, "{body}");
    }
    assert_eq!(page.cluster.lock().expect("no panics").made, 0);
}

/// PostgreSQL has room for both `ben` and `"ben "`.
#[tokio::test]
async fn the_role_of_a_new_request_is_kept_as_it_was_typed() {
    let page = Page::new(cluster()).await;
    let new = json!({
        "policy": "incident", "policyUid": "uid-incident", "policyGeneration": 1, "subject": "ben ",
    });
    let (code, body) = page.call("POST", "shop/requests", new).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let body: Value = serde_json::from_str(&body).expect("JSON");
    let name = body["name"].as_str().expect("a name");
    let made = page.stored("ephemeralaccessrequests", name);
    assert_eq!(made["spec"]["subject"]["role"], "ben ");
}

#[tokio::test]
async fn only_the_request_on_the_page_is_deleted() {
    let page = Page::new(cluster()).await;
    let path = "shop/requests/incident-1?uid=";
    let (code, _) = page
        .call("DELETE", &format!("{path}recreated"), Value::Null)
        .await;
    assert_eq!(code, StatusCode::CONFLICT);
    let (code, _) = page
        .call("DELETE", &format!("{path}uid-incident-1"), Value::Null)
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(page.get("shop").await["requests"]["items"], json!([]));
}

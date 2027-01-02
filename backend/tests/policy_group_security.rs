use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use pdns_web_backend::{
    auth::{middleware::IpRateLimiter, password},
    build_router,
    config::AppConfig,
    crypto, db, AppState,
};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tower::ServiceExt;

const PASSWORD: &str = "cobalt glacier lantern 2026";
const GROUPS: &str = "/api/servers/srv-1/transfer-policy-groups";

struct Harness {
    app: Router,
    state: AppState,
}

struct Session {
    cookie: String,
    csrf: String,
}

/// `pdns_delay` is how long the fake PowerDNS API takes to answer each call.
async fn setup(pdns_delay: Duration) -> Harness {
    let pool = db::init_pool("sqlite::memory:").await.unwrap();
    let config = Arc::new(AppConfig {
        database_url: "sqlite::memory:".to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        cookie_secure: false,
        encryption_key: [0x42; 32],
        session_idle_timeout_secs: 1800,
        session_absolute_timeout_secs: 28800,
        session_renewal_interval_secs: 900,
        reauth_window_secs: 300,
        allowed_origin: "http://localhost:5173".to_string(),
        trusted_proxies: vec![],
    });
    let state = AppState {
        pool,
        config,
        rate_limiter: IpRateLimiter::default(),
    };

    let api_url = spawn_pdns_api(pdns_delay).await;
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO pdns_servers (id, name, api_url, api_key_enc, server_id, dns_host, dns_port, is_default, created_at, updated_at)
         VALUES ('srv-1', 'test', ?1, ?2, 'localhost', '127.0.0.1', 53, 1, ?3, ?3)",
    )
    .bind(api_url)
    .bind(crypto::encrypt_secret(&state.config.encryption_key, "api-key").unwrap())
    .bind(&now)
    .execute(&state.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO users (id, username, password_hash, role, is_active, mfa_enabled, created_at, updated_at)
         VALUES ('operator', 'operator', ?1, 'operator', 1, 0, ?2, ?2)",
    )
    .bind(password::hash_password(PASSWORD).unwrap())
    .bind(&now)
    .execute(&state.pool)
    .await
    .unwrap();

    Harness {
        app: build_router(state.clone()),
        state,
    }
}

/// Fake PowerDNS HTTP API that accepts every zone and metadata write.
async fn spawn_pdns_api(delay: Duration) -> String {
    let router = Router::new().fallback(move || async move {
        tokio::time::sleep(delay).await;
        axum::Json(json!({ "kind": "X", "metadata": [] }))
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{}", addr)
}

async fn login(app: &Router) -> Session {
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": "operator", "password": PASSWORD }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|s| s.split(';').next())
        .find(|pair| pair.starts_with("sid=") && pair.len() > 4)
        .unwrap()
        .to_string();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    Session {
        cookie,
        csrf: body["csrf_token"].as_str().unwrap().to_string(),
    }
}

async fn call(
    app: &Router,
    session: &Session,
    method: Method,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::COOKIE, &session.cookie)
                .header("x-csrf-token", &session.csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(json!({})))
}

async fn create_group(h: &Harness, session: &Session, body: Value) -> String {
    let (status, created) = call(&h.app, session, Method::POST, GROUPS, body).await;
    assert_eq!(status, StatusCode::OK);
    created["group"]["id"].as_str().unwrap().to_string()
}

/// `details_json` of every audit row of one event type, oldest first.
async fn audit_details(h: &Harness, event_type: &str) -> Vec<Value> {
    sqlx::query_scalar::<_, String>(
        "SELECT details_json FROM audit_logs WHERE event_type = ?1 ORDER BY created_at",
    )
    .bind(event_type)
    .fetch_all(&h.state.pool)
    .await
    .unwrap()
    .iter()
    .map(|d| serde_json::from_str(d).unwrap())
    .collect()
}

fn zone_names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("z{i}.example.")).collect()
}

#[tokio::test]
async fn oversized_zone_list_is_rejected() {
    let h = setup(Duration::ZERO).await;
    let op = login(&h.app).await;

    let (status, _) = call(
        &h.app,
        &op,
        Method::POST,
        GROUPS,
        json!({ "name": "big", "zone_ids": zone_names(501) }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let id = create_group(
        &h,
        &op,
        json!({ "name": "ok", "zone_ids": zone_names(500) }),
    )
    .await;

    let (status, _) = call(
        &h.app,
        &op,
        Method::POST,
        &format!("{GROUPS}/{id}/apply"),
        json!({ "zone_ids": zone_names(501) }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Adding through apply cannot grow a full group either.
    let (status, _) = call(
        &h.app,
        &op,
        Method::POST,
        &format!("{GROUPS}/{id}/apply"),
        json!({ "zone_ids": ["one-more.example."], "add_to_group": true }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oversized_policy_fields_are_rejected() {
    let h = setup(Duration::ZERO).await;
    let op = login(&h.app).await;

    for body in [
        json!({ "name": "g", "allow_axfr_from": vec!["192.0.2.1"; 65] }),
        json!({ "name": "g", "also_notify": ["x".repeat(256)] }),
        json!({ "name": "g", "axfr_source": "x".repeat(256) }),
        json!({ "name": "g", "description": "x".repeat(501) }),
    ] {
        let (status, _) = call(&h.app, &op, Method::POST, GROUPS, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn failed_update_leaves_the_group_unchanged() {
    let h = setup(Duration::ZERO).await;
    let op = login(&h.app).await;
    let id = create_group(
        &h,
        &op,
        json!({ "name": "before", "zone_ids": ["a.example.", "b.example."] }),
    )
    .await;

    // Make the second membership insert of the update fail.
    sqlx::query(
        "CREATE TRIGGER fail_boom BEFORE INSERT ON transfer_policy_group_zones
         WHEN NEW.zone_id = 'boom.example.'
         BEGIN SELECT RAISE(ABORT, 'boom'); END",
    )
    .execute(&h.state.pool)
    .await
    .unwrap();

    let (status, _) = call(
        &h.app,
        &op,
        Method::PUT,
        &format!("{GROUPS}/{id}"),
        json!({ "name": "after", "zone_ids": ["a.example.", "boom.example."] }),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    let (_, groups) = call(&h.app, &op, Method::GET, GROUPS, json!({})).await;
    assert_eq!(groups[0]["name"], "before");
    assert_eq!(groups[0]["zone_ids"], json!(["a.example.", "b.example."]));
}

#[tokio::test]
async fn removing_a_zone_from_a_group_is_audited() {
    let h = setup(Duration::ZERO).await;
    let op = login(&h.app).await;
    let id = create_group(&h, &op, json!({ "name": "g", "zone_ids": ["a.example."] })).await;

    let (status, _) = call(
        &h.app,
        &op,
        Method::DELETE,
        &format!("{GROUPS}/{id}/zones/a.example."),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Removing a zone that is not a member changes nothing, so it leaves no event.
    let (status, _) = call(
        &h.app,
        &op,
        Method::DELETE,
        &format!("{GROUPS}/{id}/zones/a.example."),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let events = audit_details(&h, "transfer_policy_group_zone_removed").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["group_id"], id.as_str());
    assert_eq!(events[0]["zone_id"], "a.example.");
}

#[tokio::test]
async fn apply_audit_records_the_policy_that_was_applied() {
    let h = setup(Duration::ZERO).await;
    let op = login(&h.app).await;
    let id = create_group(
        &h,
        &op,
        json!({
            "name": "g",
            "allow_axfr_from": ["0.0.0.0/0"],
            "master_tsig_key_ids": ["key-1."],
            "zone_ids": ["a.example."]
        }),
    )
    .await;

    let (status, _) = call(
        &h.app,
        &op,
        Method::POST,
        &format!("{GROUPS}/{id}/apply"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let events = audit_details(&h, "transfer_policy_group_applied").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["policy"]["allow_axfr_from"], json!(["0.0.0.0/0"]));
    assert_eq!(
        events[0]["policy"]["master_tsig_key_ids"],
        json!(["key-1."])
    );
    assert_eq!(events[0]["zones"], json!(["a.example."]));
}

#[tokio::test]
async fn apply_is_audited_when_the_client_disconnects() {
    let h = setup(Duration::from_millis(100)).await;
    let op = login(&h.app).await;
    let id = create_group(&h, &op, json!({ "name": "g", "zone_ids": ["a.example."] })).await;

    // Dropping the request future is what the server does when the client goes away.
    let uri = format!("{GROUPS}/{id}/apply");
    let request = call(&h.app, &op, Method::POST, &uri, json!({}));
    assert!(tokio::time::timeout(Duration::from_millis(150), request)
        .await
        .is_err());

    let mut events = Vec::new();
    for _ in 0..100 {
        events = audit_details(&h, "transfer_policy_group_applied").await;
        if !events.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["succeeded"], 1);
}

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    routing::get,
    Router,
};
use http_body_util::BodyExt;
use pdns_web_backend::{
    auth::{middleware::IpRateLimiter, password},
    build_router,
    config::AppConfig,
    crypto, db,
    dns_transfer::wire::{decode_dns_name, encode_dns_name, CLASS_IN, QTYPE_A, QTYPE_SOA},
    AppState,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tower::ServiceExt;

const PASSWORD: &str = "cobalt glacier lantern 2026";
const SERVER_ID: &str = "srv-1";

struct Harness {
    app: Router,
    state: AppState,
    dns_port: u16,
}

struct Session {
    cookie: String,
    csrf: String,
}

async fn setup() -> Harness {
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

    let dns_port = spawn_dns_responder().await;
    let api_url = spawn_pdns_api().await;
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO pdns_servers (id, name, api_url, api_key_enc, server_id, dns_host, dns_port, is_default, created_at, updated_at)
         VALUES (?1, 'test', ?2, ?3, 'localhost', '127.0.0.1', ?4, 1, ?5, ?5)",
    )
    .bind(SERVER_ID)
    .bind(api_url)
    .bind(crypto::encrypt_secret(&state.config.encryption_key, "api-key").unwrap())
    .bind(dns_port as i64)
    .bind(&now)
    .execute(&state.pool)
    .await
    .unwrap();

    for role in ["viewer", "operator"] {
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, role, is_active, mfa_enabled, created_at, updated_at)
             VALUES (?1, ?1, ?2, ?1, 1, 0, ?3, ?3)",
        )
        .bind(role)
        .bind(password::hash_password(PASSWORD).unwrap())
        .bind(&now)
        .execute(&state.pool)
        .await
        .unwrap();
    }

    Harness {
        app: build_router(state.clone()),
        state,
        dns_port,
    }
}

/// Answers every AXFR with SOA, A, SOA (unsigned).
async fn spawn_dns_responder() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut lbuf = [0u8; 2];
                if stream.read_exact(&mut lbuf).await.is_err() {
                    return;
                }
                let mut req = vec![0u8; u16::from_be_bytes(lbuf) as usize];
                if stream.read_exact(&mut req).await.is_err() {
                    return;
                }
                let (qname, pos) = decode_dns_name(&req, 12).unwrap();
                let qtype = u16::from_be_bytes([req[pos], req[pos + 1]]);

                let mut soa = Vec::new();
                soa.extend_from_slice(&encode_dns_name(&qname).unwrap());
                soa.extend_from_slice(&QTYPE_SOA.to_be_bytes());
                soa.extend_from_slice(&CLASS_IN.to_be_bytes());
                soa.extend_from_slice(&3600u32.to_be_bytes());
                let mut rd = Vec::new();
                rd.extend_from_slice(&encode_dns_name("ns1.test.example.").unwrap());
                rd.extend_from_slice(&encode_dns_name("hostmaster.test.example.").unwrap());
                for v in [7u32, 7200, 1800, 604800, 300] {
                    rd.extend_from_slice(&v.to_be_bytes());
                }
                soa.extend_from_slice(&(rd.len() as u16).to_be_bytes());
                soa.extend_from_slice(&rd);

                let mut a = Vec::new();
                a.extend_from_slice(&encode_dns_name(&qname).unwrap());
                a.extend_from_slice(&QTYPE_A.to_be_bytes());
                a.extend_from_slice(&CLASS_IN.to_be_bytes());
                a.extend_from_slice(&300u32.to_be_bytes());
                a.extend_from_slice(&4u16.to_be_bytes());
                a.extend_from_slice(&[192, 0, 2, 1]);

                let mut resp = Vec::new();
                resp.extend_from_slice(&req[0..2]);
                resp.extend_from_slice(&0x8400u16.to_be_bytes());
                for count in [1u16, 3, 0, 0] {
                    resp.extend_from_slice(&count.to_be_bytes());
                }
                resp.extend_from_slice(&encode_dns_name(&qname).unwrap());
                resp.extend_from_slice(&qtype.to_be_bytes());
                resp.extend_from_slice(&CLASS_IN.to_be_bytes());
                resp.extend_from_slice(&soa);
                resp.extend_from_slice(&a);
                resp.extend_from_slice(&soa);

                let _ = stream.write_all(&(resp.len() as u16).to_be_bytes()).await;
                let _ = stream.write_all(&resp).await;
            });
        }
    });
    port
}

/// Minimal PowerDNS HTTP API that serves one stored TSIG key.
async fn spawn_pdns_api() -> String {
    let router = Router::new().route(
        "/api/v1/servers/localhost/tsigkeys/{key_id}",
        get(|| async {
            axum::Json(json!({
                "type": "TSIGKey",
                "id": "stored-key.",
                "name": "stored-key.",
                "algorithm": "hmac-sha256",
                "key": "c3VwZXItc2VjcmV0LXRzaWcta2V5LTMyLWJ5dGVzISE="
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{}", addr)
}

async fn login(app: &Router, username: &str) -> Session {
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": username, "password": PASSWORD }).to_string(),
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
    let body = read_json(resp).await;
    Session {
        cookie,
        csrf: body["csrf_token"].as_str().unwrap().to_string(),
    }
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(json!({}))
}

async fn post_axfr(app: &Router, session: &Session, body: Value) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/transfers/axfr")
                .header(header::COOKIE, &session.cookie)
                .header("x-csrf-token", &session.csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    (status, read_json(resp).await)
}

async fn post_ixfr(app: &Router, session: &Session, body: Value) -> StatusCode {
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/transfers/ixfr")
                .header(header::COOKIE, &session.cookie)
                .header("x-csrf-token", &session.csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    resp.status()
}

#[tokio::test]
async fn viewer_cannot_transfer_from_custom_target() {
    let h = setup().await;
    let viewer = login(&h.app, "viewer").await;

    // No configured server: the target is entirely caller-chosen.
    let (status, _) = post_axfr(
        &h.app,
        &viewer,
        json!({ "zone": "test.example.", "host": "127.0.0.1", "port": h.dns_port }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Configured server, but the port is overridden.
    let (status, _) = post_axfr(
        &h.app,
        &viewer,
        json!({ "server_id": SERVER_ID, "zone": "test.example.", "port": 1 }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Configured server, but the host is overridden.
    let (status, _) = post_axfr(
        &h.app,
        &viewer,
        json!({ "server_id": SERVER_ID, "zone": "test.example.", "host": "127.0.0.2" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let status = post_ixfr(
        &h.app,
        &viewer,
        json!({ "zone": "test.example.", "client_serial": 1, "host": "127.0.0.1", "port": h.dns_port }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn viewer_can_transfer_from_configured_server() {
    let h = setup().await;
    let viewer = login(&h.app, "viewer").await;

    // What the frontend sends when the override fields are empty.
    let (status, body) = post_axfr(
        &h.app,
        &viewer,
        json!({ "server_id": SERVER_ID, "zone": "test.example." }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["result"]["records"].as_array().unwrap().len(), 2);

    // Restating the configured target is not a custom target.
    let (status, body) = post_axfr(
        &h.app,
        &viewer,
        json!({ "server_id": SERVER_ID, "zone": "test.example.", "host": "127.0.0.1", "port": h.dns_port }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn operator_can_transfer_from_custom_target() {
    let h = setup().await;
    let operator = login(&h.app, "operator").await;
    let (status, body) = post_axfr(
        &h.app,
        &operator,
        json!({ "zone": "test.example.", "host": "127.0.0.1", "port": h.dns_port }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn viewer_cannot_use_stored_tsig_key() {
    let h = setup().await;
    let viewer = login(&h.app, "viewer").await;
    let (status, _) = post_axfr(
        &h.app,
        &viewer,
        json!({ "server_id": SERVER_ID, "zone": "test.example.", "tsig": { "pdns_key_id": "stored-key." } }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn stored_tsig_key_only_signs_toward_configured_server() {
    let h = setup().await;
    let operator = login(&h.app, "operator").await;
    for target in [json!({ "host": "127.0.0.2" }), json!({ "port": 1 })] {
        let mut body = json!({ "server_id": SERVER_ID, "zone": "test.example.", "tsig": { "pdns_key_id": "stored-key." } });
        body.as_object_mut()
            .unwrap()
            .extend(target.as_object().unwrap().clone());
        let (status, _) = post_axfr(&h.app, &operator, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn stored_tsig_key_use_is_audited() {
    let h = setup().await;
    let operator = login(&h.app, "operator").await;
    // The responder does not sign, so the transfer itself fails; the key was still fetched.
    let (status, _) = post_axfr(
        &h.app,
        &operator,
        json!({ "server_id": SERVER_ID, "zone": "test.example.", "tsig": { "pdns_key_id": "stored-key." } }),
    )
    .await;
    assert_ne!(status, StatusCode::FORBIDDEN);

    let (username, resource): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT username, resource FROM audit_logs WHERE event_type = 'tsigkey_used'",
    )
    .fetch_one(&h.state.pool)
    .await
    .unwrap();
    assert_eq!(username.as_deref(), Some("operator"));
    assert_eq!(resource.as_deref(), Some("stored-key."));
}

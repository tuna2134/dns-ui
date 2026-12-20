use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use http_body_util::BodyExt;
use pdns_web_backend::{
    auth::{middleware::IpRateLimiter, totp},
    build_router,
    config::AppConfig,
    db,
    dns_transfer::wire::{
        decode_dns_name, encode_dns_name, execute_axfr, execute_ixfr, CLASS_IN, QTYPE_A,
        QTYPE_AXFR, QTYPE_IXFR, QTYPE_SOA,
    },
    AppState,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tower::ServiceExt;

async fn setup_test_app() -> (axum::Router, AppState) {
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
    let router = build_router(state.clone());
    (router, state)
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(json!({}))
}

fn extract_sid_cookie(resp: &axum::response::Response) -> Option<String> {
    for val in resp.headers().get_all(header::SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            if let Some(pair) = s.split(';').next() {
                if pair.starts_with("sid=") && pair.len() > 4 {
                    return Some(pair.to_string());
                }
            }
        }
    }
    None
}

#[tokio::test]
async fn test_owasp_auth_session_csrf_lockout_and_mfa_flow() {
    let (app, _state) = setup_test_app().await;

    // 1. Check initial status -> needs_setup = true
    let resp = app
        .clone()
        .oneshot(Request::get("/api/auth/status").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // Verify OWASP anti-caching & security headers
    assert_eq!(
        resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    assert!(resp
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    let body = read_json(resp).await;
    assert_eq!(body["needs_setup"], true);

    // 2. Reject weak password (< 15 chars without MFA)
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/auth/setup")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "admin",
                        "password": "TooShort123"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 3. Create initial admin with strong passphrase (spaces + Unicode allowed)
    let strong_pw = "cobalt glacier lantern 2026";
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/auth/setup")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "admin",
                        "email": "admin@example.com",
                        "password": strong_pw
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie_hdr = resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie_hdr.contains("HttpOnly"));
    assert!(set_cookie_hdr.contains("SameSite=Strict"));
    assert!(set_cookie_hdr.contains("Path=/"));

    let cookie = extract_sid_cookie(&resp).unwrap();
    let body = read_json(resp).await;
    let csrf = body["csrf_token"].as_str().unwrap().to_string();

    // 4. Mutating request WITHOUT CSRF token must be rejected with 403 INVALID_CSRF
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/auth/logout")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(read_json(resp).await["code"], "INVALID_CSRF");

    // 5. Enroll and confirm TOTP MFA (with valid CSRF + recent re-auth)
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/auth/mfa/enroll")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let enroll_json = read_json(resp).await;
    let totp_secret = enroll_json["secret"].as_str().unwrap().to_string();
    let totp_code = totp::compute_code(&totp_secret, chrono::Utc::now().timestamp()).unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/auth/mfa/confirm")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": totp_code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // Session ID MUST rotate on MFA security level change!
    let rotated_cookie = extract_sid_cookie(&resp).unwrap();
    assert_ne!(rotated_cookie, cookie);
    let rotated_csrf = read_json(resp).await["csrf_token"].as_str().unwrap().to_string();

    // Old cookie must now be rejected
    let resp = app
        .clone()
        .oneshot(
            Request::get("/api/auth/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 6. Logout destroys session & returns Clear-Site-Data
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/auth/logout")
                .header(header::COOKIE, &rotated_cookie)
                .header("x-csrf-token", &rotated_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("clear-site-data").is_some());

    // 7. Generic error for nonexistent user and wrong password (identical status & body)
    let r1 = app
        .clone()
        .oneshot(
            Request::post("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": "nobody", "password": "wrong-password-12345" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::UNAUTHORIZED);
    let b1 = read_json(r1).await;

    let r2 = app
        .clone()
        .oneshot(
            Request::post("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": "admin", "password": "wrong-password-12345" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::UNAUTHORIZED);
    let b2 = read_json(r2).await;
    assert_eq!(b1, b2);

    // 8. Two-step MFA login works cleanly
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": "admin", "password": strong_pw }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mfa_step = read_json(resp).await;
    assert_eq!(mfa_step["status"], "mfa_required");
    let challenge = mfa_step["challenge_token"].as_str().unwrap().to_string();

    // Next time step: the enrollment code's step is already spent (replay protection)
    let code2 = totp::compute_code(&totp_secret, chrono::Utc::now().timestamp() + 30).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/auth/mfa/verify")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "challenge_token": challenge, "code": code2 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let final_cookie = extract_sid_cookie(&resp).unwrap();
    let final_body = read_json(resp).await;
    assert_eq!(final_body["status"], "authenticated");
    assert_eq!(final_body["user"]["username"], "admin");

    // 9. Verify audit logs recorded the authentication lifecycle
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/audit-logs")
                .header(header::COOKIE, &final_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let logs = read_json(resp).await;
    assert!(logs.as_array().unwrap().len() >= 5);
}

#[tokio::test]
async fn test_axfr_and_ixfr_wire_protocol_end_to_end() {
    // Spin up a mini RFC 5936 / RFC 1995 TCP DNS responder on an ephemeral localhost port
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        let make_soa = |serial: u32| -> Vec<u8> {
            let mut rr = Vec::new();
            rr.extend_from_slice(&encode_dns_name("test.example.").unwrap());
            rr.extend_from_slice(&QTYPE_SOA.to_be_bytes());
            rr.extend_from_slice(&CLASS_IN.to_be_bytes());
            rr.extend_from_slice(&3600u32.to_be_bytes());
            let mut rd = Vec::new();
            rd.extend_from_slice(&encode_dns_name("ns1.test.example.").unwrap());
            rd.extend_from_slice(&encode_dns_name("hostmaster.test.example.").unwrap());
            rd.extend_from_slice(&serial.to_be_bytes());
            rd.extend_from_slice(&7200u32.to_be_bytes());
            rd.extend_from_slice(&1800u32.to_be_bytes());
            rd.extend_from_slice(&604800u32.to_be_bytes());
            rd.extend_from_slice(&300u32.to_be_bytes());
            rr.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            rr.extend_from_slice(&rd);
            rr
        };

        let make_a = |name: &str, octets: [u8; 4]| -> Vec<u8> {
            let mut rr = Vec::new();
            rr.extend_from_slice(&encode_dns_name(name).unwrap());
            rr.extend_from_slice(&QTYPE_A.to_be_bytes());
            rr.extend_from_slice(&CLASS_IN.to_be_bytes());
            rr.extend_from_slice(&300u32.to_be_bytes());
            rr.extend_from_slice(&4u16.to_be_bytes());
            rr.extend_from_slice(&octets);
            rr
        };

        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut lbuf = [0u8; 2];
            stream.read_exact(&mut lbuf).await.unwrap();
            let mut req = vec![0u8; u16::from_be_bytes(lbuf) as usize];
            stream.read_exact(&mut req).await.unwrap();

            let txid = &req[0..2];
            let (qname, pos) = decode_dns_name(&req, 12).unwrap();
            let qtype = u16::from_be_bytes([req[pos], req[pos + 1]]);
            let nscount = u16::from_be_bytes([req[8], req[9]]);

            let mut client_serial = 0u32;
            if nscount == 1 {
                let (_, n1) = decode_dns_name(&req, pos + 4).unwrap();
                let rd_off = n1 + 10;
                let (_, m1) = decode_dns_name(&req, rd_off).unwrap();
                let (_, m2) = decode_dns_name(&req, m1).unwrap();
                client_serial = u32::from_be_bytes(req[m2..m2 + 4].try_into().unwrap());
            }

            let answers: Vec<Vec<u8>> = if qtype == QTYPE_AXFR {
                vec![
                    make_soa(102),
                    make_a("www.test.example.", [192, 0, 2, 20]),
                    make_soa(102),
                ]
            } else if qtype == QTYPE_IXFR && client_serial == 101 {
                // Incremental diff 101 -> 102
                vec![
                    make_soa(102),
                    make_soa(101),
                    make_a("www.test.example.", [192, 0, 2, 10]),
                    make_soa(102),
                    make_a("www.test.example.", [192, 0, 2, 20]),
                    make_soa(102),
                ]
            } else {
                // Up-to-date
                vec![make_soa(102)]
            };

            let mut resp = Vec::new();
            resp.extend_from_slice(txid);
            resp.extend_from_slice(&0x8400u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&(answers.len() as u16).to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&encode_dns_name(&qname).unwrap());
            resp.extend_from_slice(&qtype.to_be_bytes());
            resp.extend_from_slice(&CLASS_IN.to_be_bytes());
            for a in answers {
                resp.extend_from_slice(&a);
            }

            stream
                .write_all(&(resp.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&resp).await.unwrap();
        }
    });

    // 1. AXFR test
    let axfr = execute_axfr("127.0.0.1", port, "test.example.", None)
        .await
        .unwrap();
    assert_eq!(axfr.soa_serial, Some(102));
    assert_eq!(axfr.records.len(), 2); // SOA + A
    assert_eq!(axfr.records[1].content, "192.0.2.20");

    // 2. IXFR incremental diff test (101 -> 102)
    let ixfr = execute_ixfr("127.0.0.1", port, "test.example.", 101, None)
        .await
        .unwrap();
    assert_eq!(ixfr.status, "success");
    assert!(!ixfr.fallback_to_axfr);
    assert_eq!(ixfr.server_serial, Some(102));
    assert_eq!(ixfr.removed.len(), 1);
    assert_eq!(ixfr.removed[0].content, "192.0.2.10");
    assert_eq!(ixfr.added.len(), 1);
    assert_eq!(ixfr.added[0].content, "192.0.2.20");

    // 3. IXFR up-to-date test (102 == 102)
    let up_to_date = execute_ixfr("127.0.0.1", port, "test.example.", 102, None)
        .await
        .unwrap();
    assert_eq!(up_to_date.status, "up_to_date");
    assert!(up_to_date.added.is_empty());
    assert!(up_to_date.removed.is_empty());
    let _ = STANDARD.encode(b"ok");
}

#[tokio::test]
async fn test_serve_dir_macro_static_and_spa_routing() {
    let (app, _state) = setup_test_app().await;

    // 1. Root "/" serves embedded index.html with text/html, no-cache, and ETag
    let resp = app
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-cache"
    );
    let etag = resp
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let html_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(html_bytes.to_vec()).unwrap();
    assert!(html.contains("<div id=\"root\"></div>"));

    // 2. Conditional GET with matching If-None-Match returns 304 Not Modified
    let resp_304 = app
        .clone()
        .oneshot(
            Request::get("/")
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);

    // 3. Extract a real hashed JS asset path from index.html and verify immutable caching + MIME
    let asset_start = html.find("/assets/").expect("index.html should reference /assets/");
    let asset_rest = &html[asset_start..];
    let asset_end = asset_rest.find('"').expect("closing quote for asset src");
    let asset_path = &asset_rest[..asset_end];

    let asset_resp = app
        .clone()
        .oneshot(Request::get(asset_path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(asset_resp.status(), StatusCode::OK);
    assert_eq!(
        asset_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/javascript; charset=utf-8"
    );
    assert_eq!(
        asset_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=31536000, immutable"
    );

    // 4. TanStack Router SPA routes fall back to index.html
    let spa_resp = app
        .clone()
        .oneshot(
            Request::get("/zones/example.com.")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spa_resp.status(), StatusCode::OK);
    assert_eq!(
        spa_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );

    // 5. Unknown /api/* path must return 404 (not SPA index.html)
    let api_404 = app
        .clone()
        .oneshot(
            Request::get("/api/nonexistent-endpoint")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_404.status(), StatusCode::NOT_FOUND);
}

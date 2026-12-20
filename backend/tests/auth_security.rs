//! Regression tests for authentication and session hardening.

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use pdns_web_backend::{
    auth::{middleware::IpRateLimiter, totp},
    build_router,
    config::AppConfig,
    db, AppState,
};
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc};
use tower::ServiceExt;

const PASSWORD: &str = "cobalt glacier lantern 2026";

async fn setup_app(tweak: impl FnOnce(&mut AppConfig)) -> (Router, AppState) {
    let pool = db::init_pool("sqlite::memory:").await.unwrap();
    let mut config = AppConfig {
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
    };
    tweak(&mut config);
    let state = AppState {
        pool,
        config: Arc::new(config),
        rate_limiter: IpRateLimiter::default(),
    };
    (build_router(state.clone()), state)
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(json!({}))
}

fn post_json(uri: &str) -> axum::http::request::Builder {
    Request::post(uri).header(header::CONTENT_TYPE, "application/json")
}

async fn send(app: &Router, req: Request<Body>) -> axum::response::Response {
    app.clone().oneshot(req).await.unwrap()
}

async fn login_audit_ip(state: &AppState) -> String {
    sqlx::query_scalar("SELECT ip_address FROM audit_logs WHERE event_type = 'login_failed' ORDER BY created_at DESC LIMIT 1")
        .fetch_one(&state.pool)
        .await
        .unwrap()
}

fn login_from(peer: &str, forwarded_for: &str) -> Request<Body> {
    let peer: SocketAddr = peer.parse().unwrap();
    post_json("/api/auth/login")
        .header("x-forwarded-for", forwarded_for)
        .extension(ConnectInfo(peer))
        .body(Body::from(
            json!({ "username": "nobody", "password": "wrong-password-12345" }).to_string(),
        ))
        .unwrap()
}

// A4: a client that talks to the backend directly cannot choose its own IP via X-Forwarded-For.
#[tokio::test]
async fn test_client_ip_ignores_forwarded_for_from_untrusted_peer() {
    let (app, state) = setup_app(|_| {}).await;
    let resp = send(&app, login_from("203.0.113.9:40000", "1.2.3.4")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(login_audit_ip(&state).await, "203.0.113.9");
}

// A4: behind a trusted proxy, the client is the rightmost hop that is not a trusted proxy.
#[tokio::test]
async fn test_client_ip_from_trusted_proxy_uses_rightmost_untrusted_hop() {
    let (app, state) = setup_app(|c| c.trusted_proxies = vec!["10.0.0.0/8".parse().unwrap()]).await;
    let resp = send(
        &app,
        login_from("10.0.0.5:40000", "6.6.6.6, 198.51.100.7, 10.0.0.9"),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(login_audit_ip(&state).await, "198.51.100.7");
}

fn setup_request(username: &str) -> Request<Body> {
    post_json("/api/auth/setup")
        .body(Body::from(
            json!({ "username": username, "password": PASSWORD }).to_string(),
        ))
        .unwrap()
}

// A10: two racing setup requests must not both create an admin.
#[tokio::test]
async fn test_concurrent_initial_setup_creates_one_admin() {
    let (app, state) = setup_app(|_| {}).await;
    let (a, b) = tokio::join!(
        send(&app, setup_request("first-admin")),
        send(&app, setup_request("second-admin")),
    );
    let mut statuses = [a.status(), b.status()];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::FORBIDDEN]);
    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(users, 1);
}

// A12: an oversized username gets the generic failure and never reaches the audit log.
#[tokio::test]
async fn test_login_rejects_oversized_username_without_logging_it() {
    let (app, state) = setup_app(|_| {}).await;
    let huge = "x".repeat(100_000);
    let resp = send(
        &app,
        post_json("/api/auth/login")
            .body(Body::from(
                json!({ "username": huge, "password": "wrong-password-12345" }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(resp).await["code"], "INVALID_CREDENTIALS");
    let logged: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE length(username) > 254")
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(logged, 0);
}

/// A logged-in session: cookie header value and CSRF token.
struct Session {
    cookie: String,
    csrf: String,
}

fn sid_cookie(resp: &axum::response::Response) -> Option<String> {
    resp.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok()?.split(';').next())
        .rfind(|pair| pair.starts_with("sid=") && pair.len() > 4)
        .map(str::to_string)
}

fn authed(method: &str, uri: &str, session: &Session) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &session.cookie)
        .header("x-csrf-token", &session.csrf)
}

async fn create_admin(app: &Router) -> Session {
    let resp = send(app, setup_request("admin")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = sid_cookie(&resp).unwrap();
    let csrf = read_json(resp).await["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    Session { cookie, csrf }
}

fn totp_now(secret: &str, offset_steps: i64) -> String {
    totp::compute_code(secret, chrono::Utc::now().timestamp() + offset_steps * 30).unwrap()
}

/// Enrolls and confirms MFA with the current code; returns the secret and the rotated session.
async fn enable_mfa(app: &Router, session: &Session) -> (String, Session) {
    let resp = send(
        app,
        authed("POST", "/api/auth/mfa/enroll", session)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let secret = read_json(resp).await["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let resp = send(
        app,
        authed("POST", "/api/auth/mfa/confirm", session)
            .body(Body::from(
                json!({ "code": totp_now(&secret, 0) }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = sid_cookie(&resp).unwrap();
    let csrf = read_json(resp).await["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    (secret, Session { cookie, csrf })
}

async fn mfa_challenge(app: &Router) -> String {
    let resp = send(
        app,
        post_json("/api/auth/login")
            .body(Body::from(
                json!({ "username": "admin", "password": PASSWORD }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_json(resp).await;
    assert_eq!(body["status"], "mfa_required");
    body["challenge_token"].as_str().unwrap().to_string()
}

async fn mfa_verify(app: &Router, challenge: &str, code: &str) -> axum::response::Response {
    send(
        app,
        post_json("/api/auth/mfa/verify")
            .body(Body::from(
                json!({ "challenge_token": challenge, "code": code }).to_string(),
            ))
            .unwrap(),
    )
    .await
}

// A8: a TOTP code is accepted once; replaying it at login or reauth fails.
#[tokio::test]
async fn test_totp_code_cannot_be_replayed() {
    let (app, _state) = setup_app(|_| {}).await;
    let admin = create_admin(&app).await;
    let (secret, _) = enable_mfa(&app, &admin).await;

    // The code just used to confirm enrollment is spent.
    let challenge = mfa_challenge(&app).await;
    let resp = mfa_verify(&app, &challenge, &totp_now(&secret, 0)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // The next step's code works once...
    let next_code = totp_now(&secret, 1);
    let resp = mfa_verify(&app, &challenge, &next_code).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let cookie = sid_cookie(&resp).unwrap();
    let csrf = read_json(resp).await["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    let session = Session { cookie, csrf };

    // ...and not again for step-up re-authentication.
    let resp = send(
        &app,
        authed("POST", "/api/auth/reauth", &session)
            .body(Body::from(
                json!({ "current_password": PASSWORD, "totp_code": next_code }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// A9: starting a new enrollment leaves the confirmed secret, and MFA itself, in force.
#[tokio::test]
async fn test_mfa_enroll_does_not_disable_live_mfa() {
    let (app, state) = setup_app(|_| {}).await;
    let admin = create_admin(&app).await;
    let (secret, session) = enable_mfa(&app, &admin).await;

    let resp = send(
        &app,
        authed("POST", "/api/auth/mfa/enroll", &session)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    let challenge = mfa_challenge(&app).await;
    let resp = mfa_verify(&app, &challenge, &totp_now(&secret, 1)).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let audited: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'mfa_enrollment_started'",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(audited, 2);
}

/// A 6-digit code that matches none of the steps verify_code accepts right now.
fn wrong_code(secret: &str) -> String {
    let valid: Vec<String> = (-2..=2).map(|o| totp_now(secret, o)).collect();
    (0..)
        .map(|n| format!("{:06}", n))
        .find(|c| !valid.contains(c))
        .unwrap()
}

// A3: wrong codes use up the challenge and count toward the account lockout.
#[tokio::test]
async fn test_mfa_login_wrong_codes_burn_challenge_and_lock_account() {
    let (app, _state) = setup_app(|_| {}).await;
    let admin = create_admin(&app).await;
    let (secret, _) = enable_mfa(&app, &admin).await;

    let challenge = mfa_challenge(&app).await;
    for _ in 0..5 {
        let resp = mfa_verify(&app, &challenge, &wrong_code(&secret)).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    // The right code no longer helps: the challenge is gone.
    let resp = mfa_verify(&app, &challenge, &totp_now(&secret, 1)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Five wrong codes locked the account, so the correct password is refused too.
    let resp = send(
        &app,
        post_json("/api/auth/login")
            .body(Body::from(
                json!({ "username": "admin", "password": PASSWORD }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// A3: guesses sent in parallel across many challenges and source addresses still stop at the
// account lockout threshold.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_parallel_mfa_guesses_cannot_outrun_the_account_lockout() {
    let (app, state) = setup_app(|_| {}).await;
    let admin = create_admin(&app).await;
    let (secret, _) = enable_mfa(&app, &admin).await;
    let wrong = wrong_code(&secret);

    let mut challenges = Vec::new();
    for _ in 0..8 {
        challenges.push(mfa_challenge(&app).await);
    }
    let mut guesses = Vec::new();
    for (c, challenge) in challenges.iter().enumerate() {
        for n in 0..5 {
            let peer: SocketAddr = format!("198.51.100.{}:4000", c * 5 + n + 1).parse().unwrap();
            let req = post_json("/api/auth/mfa/verify")
                .extension(ConnectInfo(peer))
                .body(Body::from(
                    json!({ "challenge_token": challenge, "code": wrong }).to_string(),
                ))
                .unwrap();
            let app = app.clone();
            guesses.push(tokio::spawn(async move { app.oneshot(req).await.unwrap().status() }));
        }
    }
    for guess in guesses {
        assert_eq!(guess.await.unwrap(), StatusCode::UNAUTHORIZED);
    }

    let locked: Option<String> = sqlx::query_scalar("SELECT locked_until FROM users")
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert!(locked.is_some(), "account was not locked");
    let evaluated: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_logs WHERE event_type IN ('mfa_verify_failed', 'account_locked')",
    )
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(evaluated, 5, "codes evaluated before the lock held");
}

async fn me_status(app: &Router, session: &Session) -> StatusCode {
    send(
        app,
        authed("GET", "/api/auth/me", session)
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .status()
}

// A7: password guessing through step-up reauth locks the account and kills the session.
#[tokio::test]
async fn test_reauth_wrong_passwords_lock_account_and_revoke_session() {
    let (app, _state) = setup_app(|_| {}).await;
    let admin = create_admin(&app).await;
    let wrong = || {
        authed("POST", "/api/auth/reauth", &admin)
            .body(Body::from(
                json!({ "current_password": "not the password 123" }).to_string(),
            ))
            .unwrap()
    };
    for _ in 0..4 {
        assert_eq!(send(&app, wrong()).await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(me_status(&app, &admin).await, StatusCode::OK);
    }
    let resp = send(&app, wrong()).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json(resp).await["code"], "UNAUTHORIZED");
    assert_eq!(me_status(&app, &admin).await, StatusCode::UNAUTHORIZED);
}

// A7: the same applies to change-password, and the lock refuses the real password afterwards.
#[tokio::test]
async fn test_change_password_wrong_passwords_lock_account_and_revoke_session() {
    let (app, _state) = setup_app(|_| {}).await;
    let admin = create_admin(&app).await;
    for _ in 0..5 {
        send(
            &app,
            authed("POST", "/api/auth/change-password", &admin)
                .body(Body::from(
                    json!({
                        "current_password": "not the password 123",
                        "new_password": "another long passphrase 99"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
    }
    assert_eq!(me_status(&app, &admin).await, StatusCode::UNAUTHORIZED);
    let resp = send(
        &app,
        post_json("/api/auth/login")
            .body(Body::from(
                json!({ "username": "admin", "password": PASSWORD }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// A15: periodic renewal keeps the CSRF token the SPA holds, and a request still carrying the
// replaced cookie succeeds within the grace window without triggering another renewal.
#[tokio::test]
async fn test_periodic_renewal_keeps_csrf_and_honours_previous_cookie() {
    let (app, state) = setup_app(|c| c.session_renewal_interval_secs = 0).await;
    let admin = create_admin(&app).await;

    let resp = send(
        &app,
        authed("GET", "/api/auth/me", &admin)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let renewed = Session {
        cookie: sid_cookie(&resp).expect("renewal sets a new cookie"),
        csrf: admin.csrf.clone(),
    };
    assert_ne!(renewed.cookie, admin.cookie);

    // A parallel request sent with the old cookie before the renewal response arrived.
    let resp = send(
        &app,
        authed("GET", "/api/auth/me", &admin)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(sid_cookie(&resp).is_none());

    // A mutating request with the new cookie and the CSRF token from login.
    let resp = send(
        &app,
        authed("POST", "/api/auth/sessions/revoke-others", &renewed)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);

    // That request renewed again, so `renewed` is now the previous token; past its grace
    // window it is refused.
    sqlx::query("UPDATE sessions SET previous_token_expires_at = '2000-01-01T00:00:00+00:00'")
        .execute(&state.pool)
        .await
        .unwrap();
    assert_eq!(me_status(&app, &renewed).await, StatusCode::UNAUTHORIZED);
}

// A16: when the extractor renews and the handler rotates in the same request, the browser
// must end up with the handler's cookie, not the renewal's already-dead one.
#[tokio::test]
async fn test_handler_rotation_cookie_wins_over_periodic_renewal() {
    let (app, _state) = setup_app(|c| c.session_renewal_interval_secs = 0).await;
    let admin = create_admin(&app).await;
    let resp = send(
        &app,
        authed("POST", "/api/auth/reauth", &admin)
            .body(Body::from(
                json!({ "current_password": PASSWORD }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let sid_cookies = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|v| v.to_str().unwrap().starts_with("sid="))
        .count();
    assert_eq!(sid_cookies, 1);
    let cookie = sid_cookie(&resp).unwrap();
    let csrf = read_json(resp).await["csrf_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        me_status(&app, &Session { cookie, csrf }).await,
        StatusCode::OK
    );
}

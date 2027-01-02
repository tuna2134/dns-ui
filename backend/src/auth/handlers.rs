use axum::{
    extract::{Path, State},
    http::{HeaderMap, HeaderValue},
    response::IntoResponse,
    Json,
};
use axum_extra::extract::CookieJar;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    audit,
    auth::{
        middleware::{AuthenticatedUser, ClientMeta},
        password::{
            dummy_hash, hash_password_async, validate_new_password, verify_password_async,
        },
        session::{
            build_clear_session_cookie, build_session_cookie, create_session,
            delete_other_sessions, delete_session_by_id, generate_opaque_token, hash_token,
            parse_rfc3339, rotate_session, SessionSummary,
        },
        totp,
    },
    crypto,
    error::{AppError, AppResult},
    AppState,
};

const LOCKOUT_THRESHOLD: i64 = 5;
const LOCKOUT_WINDOW_SECS: i64 = 900; // 15 minutes observation window
const MFA_CHALLENGE_MAX_ATTEMPTS: i64 = 5;
/// Login accepts a username (max 64) or an email; 254 is the longest valid email address.
const MAX_LOGIN_IDENTIFIER_LEN: usize = 254;

/// Serializes the read-then-write in `record_auth_failure`; without it parallel failures
/// overwrite each other's count and the lockout threshold is never reached.
static AUTH_FAILURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Counts one wrong password or TOTP code toward the account-bound lockout.
/// Returns the attempts in the current window and, when this failure locked the account,
/// the lock expiry. Refuses when the account is already locked, so requests that were in
/// flight when the lock landed are not counted or evaluated further.
async fn record_auth_failure(
    state: &AppState,
    user_id: &str,
    now: DateTime<Utc>,
) -> AppResult<(i64, Option<String>)> {
    let _guard = AUTH_FAILURE_LOCK.lock().await;
    let user = sqlx::query!(
        "SELECT failed_login_attempts, first_failed_at, lockout_count, locked_until FROM users WHERE id = ?1",
        user_id
    )
    .fetch_one(&state.pool)
    .await?;
    if is_locked(user.locked_until.as_deref(), now) {
        return Err(AppError::InvalidCredentials);
    }

    let within_window = user
        .first_failed_at
        .as_deref()
        .and_then(parse_rfc3339)
        .map(|first| now.signed_duration_since(first).num_seconds() <= LOCKOUT_WINDOW_SECS)
        .unwrap_or(false);

    let new_attempts = if within_window {
        user.failed_login_attempts + 1
    } else {
        1
    };
    let first_failed_at = if within_window {
        user.first_failed_at
            .unwrap_or_else(|| now.to_rfc3339())
    } else {
        now.to_rfc3339()
    };

    let (locked_until, new_lockout_count) = if new_attempts >= LOCKOUT_THRESHOLD {
        let count = user.lockout_count + 1;
        // Exponential lockout backoff: 60s -> 300s -> 900s (capped at 15 min)
        let secs = match count {
            1 => 60,
            2 => 300,
            _ => 900,
        };
        (
            Some((now + Duration::seconds(secs)).to_rfc3339()),
            count,
        )
    } else {
        (None, user.lockout_count)
    };

    let now_str = now.to_rfc3339();
    sqlx::query!(
        r#"
        UPDATE users
        SET failed_login_attempts = ?1,
            first_failed_at = ?2,
            locked_until = ?3,
            lockout_count = ?4,
            updated_at = ?5
        WHERE id = ?6
        "#,
        new_attempts,
        first_failed_at,
        locked_until,
        new_lockout_count,
        now_str,
        user_id
    )
    .execute(&state.pool)
    .await?;

    Ok((new_attempts, locked_until))
}

async fn reset_auth_failures(state: &AppState, user_id: &str, now: DateTime<Utc>) -> AppResult<()> {
    let now_str = now.to_rfc3339();
    sqlx::query!(
        r#"
        UPDATE users
        SET failed_login_attempts = 0,
            first_failed_at = NULL,
            locked_until = NULL,
            lockout_count = 0,
            updated_at = ?1
        WHERE id = ?2
        "#,
        now_str,
        user_id
    )
    .execute(&state.pool)
    .await?;
    Ok(())
}

/// Counts a wrong password or TOTP code entered from an existing session. Reaching the
/// lockout revokes that session, so a stolen session cannot keep guessing.
async fn record_session_auth_failure(state: &AppState, auth: &AuthenticatedUser) -> AppResult<()> {
    let (attempts, locked_until) = record_auth_failure(state, &auth.user.id, Utc::now()).await?;
    if locked_until.is_none() {
        return Ok(());
    }
    delete_session_by_id(&state.pool, &auth.session_id).await?;
    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "account_locked",
        "failure",
        &auth.ip_address,
        &auth.user_agent,
        None,
        Some(serde_json::json!({ "attempts": attempts, "locked_until": locked_until })),
    )
    .await;
    Err(AppError::Unauthorized)
}

/// Audits and refuses a password or TOTP check attempted while the account is locked.
async fn refuse_if_locked(
    state: &AppState,
    auth: &AuthenticatedUser,
    locked_until: Option<&str>,
    event_type: &str,
) -> bool {
    if !is_locked(locked_until, Utc::now()) {
        return false;
    }
    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        event_type,
        "blocked",
        &auth.ip_address,
        &auth.user_agent,
        None,
        Some(serde_json::json!({ "locked_until": locked_until })),
    )
    .await;
    true
}

fn is_locked(locked_until: Option<&str>, now: DateTime<Utc>) -> bool {
    locked_until
        .and_then(parse_rfc3339)
        .is_some_and(|until| now < until)
}

/// Accepts a TOTP code only if its time step is newer than the last one this user spent,
/// so an observed code cannot be replayed within its validity window.
async fn verify_totp_once(
    state: &AppState,
    user_id: &str,
    secret: &str,
    code: &str,
) -> AppResult<bool> {
    let Some(step) = totp::verify_code(secret, code) else {
        return Ok(false);
    };
    let res = sqlx::query!(
        "UPDATE users SET mfa_last_step = ?1 WHERE id = ?2 AND (mfa_last_step IS NULL OR mfa_last_step < ?1)",
        step,
        user_id
    )
    .execute(&state.pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

#[derive(Serialize)]
pub struct AuthStatusResponse {
    pub needs_setup: bool,
    pub min_password_length: usize,
    pub max_password_length: usize,
}

/// Checks whether initial administrator setup is required (0 users in DB).
pub async fn auth_status(State(state): State<AppState>) -> AppResult<Json<AuthStatusResponse>> {
    let count = sqlx::query_scalar!("SELECT COUNT(*) as count FROM users")
        .fetch_one(&state.pool)
        .await?;

    Ok(Json(AuthStatusResponse {
        needs_setup: count == 0,
        min_password_length: crate::auth::password::MIN_PASSWORD_LEN_NO_MFA,
        max_password_length: crate::auth::password::MAX_PASSWORD_LEN,
    }))
}

#[derive(Deserialize)]
pub struct SetupRequest {
    pub username: String,
    pub email: Option<String>,
    pub password: String,
}

#[derive(Serialize)]
pub struct UserDto {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub role: String,
    pub mfa_enabled: bool,
    pub is_active: bool,
    pub created_at: String,
}

#[derive(Serialize)]
pub struct MeResponse {
    pub user: UserDto,
    pub csrf_token: String,
    pub session_id: String,
    pub idle_expires_at: String,
    pub absolute_expires_at: String,
    pub reauth_valid: bool,
    pub reauth_window_secs: i64,
}

/// One-time initial administrator creation when the database has no users.
pub async fn setup_initial_admin(
    State(state): State<AppState>,
    ClientMeta { ip, ua }: ClientMeta,
    jar: CookieJar,
    Json(req): Json<SetupRequest>,
) -> AppResult<impl IntoResponse> {
    let count = sqlx::query_scalar!("SELECT COUNT(*) as count FROM users")
        .fetch_one(&state.pool)
        .await?;
    if count > 0 {
        return Err(AppError::Forbidden);
    }

    let username = req.username.trim().to_string();
    if username.len() < 3 || username.len() > 64 {
        return Err(AppError::BadRequest(
            "Username must be between 3 and 64 characters.".to_string(),
        ));
    }
    let email = req
        .email
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty());

    validate_new_password(&req.password, Some(&username), false)?;

    let user_id = Uuid::new_v4().to_string();
    let password_hash = hash_password_async(req.password).await?;
    let now = Utc::now().to_rfc3339();
    let role = "admin";

    // The COUNT above is only a fast path; this insert is what makes setup one-shot.
    let inserted = sqlx::query!(
        r#"
        INSERT INTO users (
            id, username, email, password_hash, role, is_active, mfa_enabled,
            created_at, updated_at
        )
        SELECT ?1, ?2, ?3, ?4, ?5, 1, 0, ?6, ?7
        WHERE NOT EXISTS (SELECT 1 FROM users)
        "#,
        user_id,
        username,
        email,
        password_hash,
        role,
        now,
        now
    )
    .execute(&state.pool)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(AppError::Forbidden);
    }

    let created = create_session(&state.pool, &state.config, &user_id, &ip, &ua).await?;
    let cookie = build_session_cookie(&state.config, created.raw_token);

    audit::record_event(
        &state.pool,
        Some(&user_id),
        Some(&username),
        "initial_admin_setup",
        "success",
        &ip,
        &ua,
        None,
        None,
    )
    .await;

    let body = MeResponse {
        user: UserDto {
            id: user_id,
            username,
            email,
            role: role.to_string(),
            mfa_enabled: false,
            is_active: true,
            created_at: now,
        },
        csrf_token: created.csrf_token,
        session_id: created.session_id,
        idle_expires_at: created.idle_expires_at,
        absolute_expires_at: created.absolute_expires_at,
        reauth_valid: true,
        reauth_window_secs: state.config.reauth_window_secs,
    };

    Ok((jar.add(cookie), Json(body)))
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LoginResponse {
    Authenticated {
        user: UserDto,
        csrf_token: String,
        session_id: String,
        idle_expires_at: String,
        absolute_expires_at: String,
        reauth_valid: bool,
        reauth_window_secs: i64,
    },
    MfaRequired {
        challenge_token: String,
    },
}

/// OWASP-compliant Login:
/// - IP rate limiting defense-in-depth
/// - Account-bound exponential lockout after threshold failures
/// - Constant-time Argon2id verification against dummy hash when user doesn't exist (no timing oracle)
/// - Generic error message + uniform HTTP 401 for nonexistent user, wrong password, disabled, or locked account
/// - Generates brand-new CSPRNG session ID on login (session fixation mitigation)
pub async fn login(
    State(state): State<AppState>,
    ClientMeta { ip, ua }: ClientMeta,
    jar: CookieJar,
    Json(req): Json<LoginRequest>,
) -> AppResult<impl IntoResponse> {
    // Reject before anything is written to the audit log or tracing
    if req.username.trim().len() > MAX_LOGIN_IDENTIFIER_LEN {
        return Err(AppError::InvalidCredentials);
    }

    if !state
        .rate_limiter
        .check_and_record(&format!("login:{}", ip), 20, 60)
        .await
    {
        audit::record_event(
            &state.pool,
            None,
            Some(req.username.trim()),
            "login_rate_limited",
            "blocked",
            &ip,
            &ua,
            None,
            None,
        )
        .await;
        return Err(AppError::TooManyRequests);
    }

    let identifier = req.username.trim().to_string();
    let user_opt = sqlx::query!(
        r#"
        SELECT id, username, email, password_hash, role, is_active, mfa_enabled,
               failed_login_attempts, first_failed_at, locked_until, lockout_count, created_at
        FROM users
        WHERE username = ?1 OR email = ?1
        "#,
        identifier
    )
    .fetch_optional(&state.pool)
    .await?;

    let now = Utc::now();

    let Some(user) = user_opt else {
        // Timing-attack equalization: perform full Argon2id work against dummy hash
        let _ = verify_password_async(req.password, dummy_hash().to_string()).await;
        audit::record_event(
            &state.pool,
            None,
            Some(&identifier),
            "login_failed",
            "failure",
            &ip,
            &ua,
            None,
            Some(serde_json::json!({ "reason": "unknown_account" })),
        )
        .await;
        return Err(AppError::InvalidCredentials);
    };

    // Check account lockout (still execute dummy hash to avoid revealing lockout timing)
    if let Some(locked_str) = &user.locked_until {
        if let Some(locked_until) = parse_rfc3339(locked_str) {
            if now < locked_until {
                let _ = verify_password_async(req.password, dummy_hash().to_string()).await;
                audit::record_event(
                    &state.pool,
                    Some(&user.id),
                    Some(&user.username),
                    "login_blocked_locked",
                    "blocked",
                    &ip,
                    &ua,
                    None,
                    Some(serde_json::json!({ "locked_until": locked_str })),
                )
                .await;
                return Err(AppError::InvalidCredentials);
            }
        }
    }

    let password_ok = verify_password_async(req.password, user.password_hash.clone()).await;

    if !password_ok || !user.is_active {
        let (new_attempts, locked_until) = record_auth_failure(&state, &user.id, now).await?;

        let event_type = if locked_until.is_some() {
            "account_locked"
        } else {
            "login_failed"
        };
        audit::record_event(
            &state.pool,
            Some(&user.id),
            Some(&user.username),
            event_type,
            "failure",
            &ip,
            &ua,
            None,
            Some(serde_json::json!({
                "attempts": new_attempts,
                "locked_until": locked_until,
                "active": user.is_active
            })),
        )
        .await;

        return Err(AppError::InvalidCredentials);
    }

    // Reset failed login counter on valid credentials. With MFA the password alone is not
    // valid credentials: verify_mfa_login resets it, so wrong TOTP codes keep accumulating.
    let now_str = now.to_rfc3339();
    if !user.mfa_enabled {
        reset_auth_failures(&state, &user.id, now).await?;
    }

    // If MFA is enabled, issue a short-lived single-use challenge token (5 min) instead of full session
    if user.mfa_enabled {
        let challenge_id = Uuid::new_v4().to_string();
        let raw_challenge = generate_opaque_token();
        let challenge_hash = hash_token(&raw_challenge);
        let expires_at = (now + Duration::minutes(5)).to_rfc3339();

        sqlx::query!(
            r#"
            INSERT INTO mfa_challenges (id, user_id, token_hash, ip_address, user_agent, expires_at, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            challenge_id,
            user.id,
            challenge_hash,
            ip,
            ua,
            expires_at,
            now_str
        )
        .execute(&state.pool)
        .await?;

        audit::record_event(
            &state.pool,
            Some(&user.id),
            Some(&user.username),
            "login_mfa_challenge",
            "success",
            &ip,
            &ua,
            None,
            None,
        )
        .await;

        return Ok((
            jar,
            Json(LoginResponse::MfaRequired {
                challenge_token: raw_challenge,
            }),
        ));
    }

    // Issue brand-new opaque session (session fixation protection)
    let created = create_session(&state.pool, &state.config, &user.id, &ip, &ua).await?;
    let cookie = build_session_cookie(&state.config, created.raw_token);

    audit::record_event(
        &state.pool,
        Some(&user.id),
        Some(&user.username),
        "login_success",
        "success",
        &ip,
        &ua,
        None,
        None,
    )
    .await;

    Ok((
        jar.add(cookie),
        Json(LoginResponse::Authenticated {
            user: UserDto {
                id: user.id,
                username: user.username,
                email: user.email,
                role: user.role,
                mfa_enabled: user.mfa_enabled,
                is_active: user.is_active,
                created_at: user.created_at,
            },
            csrf_token: created.csrf_token,
            session_id: created.session_id,
            idle_expires_at: created.idle_expires_at,
            absolute_expires_at: created.absolute_expires_at,
            reauth_valid: true,
            reauth_window_secs: state.config.reauth_window_secs,
        }),
    ))
}

#[derive(Deserialize)]
pub struct MfaVerifyRequest {
    pub challenge_token: String,
    pub code: String,
}

pub async fn verify_mfa_login(
    State(state): State<AppState>,
    ClientMeta { ip, ua }: ClientMeta,
    jar: CookieJar,
    Json(req): Json<MfaVerifyRequest>,
) -> AppResult<impl IntoResponse> {
    if !state
        .rate_limiter
        .check_and_record(&format!("mfa:{}", ip), 15, 60)
        .await
    {
        return Err(AppError::TooManyRequests);
    }

    let token_hash = hash_token(req.challenge_token.trim());
    let challenge = sqlx::query!(
        r#"
        SELECT c.id as challenge_id, c.user_id, c.expires_at,
               u.username, u.email, u.role, u.is_active, u.mfa_enabled, u.mfa_secret_enc, u.created_at,
               u.locked_until
        FROM mfa_challenges c
        INNER JOIN users u ON u.id = c.user_id
        WHERE c.token_hash = ?1
        "#,
        token_hash
    )
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::InvalidCredentials)?;

    let now = Utc::now();
    if !challenge.is_active
        || !challenge.mfa_enabled
        || parse_rfc3339(&challenge.expires_at).map_or(true, |exp| now > exp)
    {
        let _ = sqlx::query!(
            "DELETE FROM mfa_challenges WHERE id = ?1",
            challenge.challenge_id
        )
        .execute(&state.pool)
        .await;
        return Err(AppError::InvalidCredentials);
    }

    if is_locked(challenge.locked_until.as_deref(), now) {
        audit::record_event(
            &state.pool,
            Some(&challenge.user_id),
            Some(&challenge.username),
            "login_blocked_locked",
            "blocked",
            &ip,
            &ua,
            None,
            Some(serde_json::json!({ "locked_until": challenge.locked_until })),
        )
        .await;
        return Err(AppError::InvalidCredentials);
    }

    // Spend one of the challenge's attempts before checking the code, so concurrent
    // guesses cannot exceed the limit.
    let attempts = sqlx::query_scalar!(
        r#"
        UPDATE mfa_challenges SET failed_attempts = failed_attempts + 1
        WHERE id = ?1 AND failed_attempts < ?2
        RETURNING failed_attempts
        "#,
        challenge.challenge_id,
        MFA_CHALLENGE_MAX_ATTEMPTS
    )
    .fetch_optional(&state.pool)
    .await?
    .ok_or(AppError::InvalidCredentials)?;

    let secret_enc = challenge
        .mfa_secret_enc
        .as_deref()
        .ok_or(AppError::InvalidCredentials)?;
    let secret = crypto::decrypt_secret(&state.config.encryption_key, secret_enc)?;

    // Count the guess against the account before checking it (success resets the counter
    // below), so parallel guesses across challenges stop at the lockout threshold.
    let (failures, locked_until) = record_auth_failure(&state, &challenge.user_id, now).await?;

    if !verify_totp_once(&state, &challenge.user_id, &secret, &req.code).await? {
        if attempts >= MFA_CHALLENGE_MAX_ATTEMPTS {
            sqlx::query!(
                "DELETE FROM mfa_challenges WHERE id = ?1",
                challenge.challenge_id
            )
            .execute(&state.pool)
            .await?;
        }
        audit::record_event(
            &state.pool,
            Some(&challenge.user_id),
            Some(&challenge.username),
            if locked_until.is_some() { "account_locked" } else { "mfa_verify_failed" },
            "failure",
            &ip,
            &ua,
            None,
            Some(serde_json::json!({ "attempts": failures, "locked_until": locked_until })),
        )
        .await;
        return Err(AppError::InvalidCredentials);
    }

    // Consume single-use challenge
    sqlx::query!(
        "DELETE FROM mfa_challenges WHERE id = ?1",
        challenge.challenge_id
    )
    .execute(&state.pool)
    .await?;
    reset_auth_failures(&state, &challenge.user_id, now).await?;

    let created = create_session(&state.pool, &state.config, &challenge.user_id, &ip, &ua).await?;
    let cookie = build_session_cookie(&state.config, created.raw_token);

    audit::record_event(
        &state.pool,
        Some(&challenge.user_id),
        Some(&challenge.username),
        "login_mfa_success",
        "success",
        &ip,
        &ua,
        None,
        None,
    )
    .await;

    Ok((
        jar.add(cookie),
        Json(LoginResponse::Authenticated {
            user: UserDto {
                id: challenge.user_id,
                username: challenge.username,
                email: challenge.email,
                role: challenge.role,
                mfa_enabled: challenge.mfa_enabled,
                is_active: challenge.is_active,
                created_at: challenge.created_at,
            },
            csrf_token: created.csrf_token,
            session_id: created.session_id,
            idle_expires_at: created.idle_expires_at,
            absolute_expires_at: created.absolute_expires_at,
            reauth_valid: true,
            reauth_window_secs: state.config.reauth_window_secs,
        }),
    ))
}

pub async fn me(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> AppResult<Json<MeResponse>> {
    let user_row = sqlx::query!(
        "SELECT is_active, created_at FROM users WHERE id = ?1",
        auth.user.id
    )
    .fetch_one(&state.pool)
    .await?;

    let reauth_valid = auth
        .require_recent_reauth(state.config.reauth_window_secs)
        .is_ok();

    Ok(Json(MeResponse {
        user: UserDto {
            id: auth.user.id,
            username: auth.user.username,
            email: auth.user.email,
            role: auth.user.role,
            mfa_enabled: auth.user.mfa_enabled,
            is_active: user_row.is_active,
            created_at: user_row.created_at,
        },
        csrf_token: auth.csrf_token,
        session_id: auth.session_id,
        idle_expires_at: auth.idle_expires_at,
        absolute_expires_at: auth.absolute_expires_at,
        reauth_valid,
        reauth_window_secs: state.config.reauth_window_secs,
    }))
}

/// OWASP Session Management: destroys server-side session, expires cookie, and sends Clear-Site-Data header.
pub async fn logout(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    jar: CookieJar,
) -> AppResult<impl IntoResponse> {
    delete_session_by_id(&state.pool, &auth.session_id).await?;

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "logout",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        None,
        None,
    )
    .await;

    let clear_cookie = build_clear_session_cookie(&state.config);
    let mut headers = HeaderMap::new();
    headers.insert(
        "Clear-Site-Data",
        HeaderValue::from_static("\"cookies\", \"storage\""),
    );

    Ok((
        jar.add(clear_cookie),
        headers,
        Json(serde_json::json!({ "ok": true })),
    ))
}

#[derive(Deserialize)]
pub struct ReauthRequest {
    pub current_password: String,
    pub totp_code: Option<String>,
}

/// OWASP Re-authentication for sensitive features + session ID rotation upon re-authentication.
pub async fn reauthenticate(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    jar: CookieJar,
    Json(req): Json<ReauthRequest>,
) -> AppResult<impl IntoResponse> {
    let row = sqlx::query!(
        "SELECT password_hash, mfa_enabled, mfa_secret_enc, locked_until FROM users WHERE id = ?1",
        auth.user.id
    )
    .fetch_one(&state.pool)
    .await?;

    if refuse_if_locked(&state, &auth, row.locked_until.as_deref(), "reauth_blocked_locked").await {
        return Err(AppError::InvalidCredentials);
    }

    let pw_ok = verify_password_async(req.current_password, row.password_hash).await;
    if !pw_ok {
        audit::record_event(
            &state.pool,
            Some(&auth.user.id),
            Some(&auth.user.username),
            "reauth_failed",
            "failure",
            &auth.ip_address,
            &auth.user_agent,
            None,
            None,
        )
        .await;
        record_session_auth_failure(&state, &auth).await?;
        return Err(AppError::InvalidCredentials);
    }

    if row.mfa_enabled {
        let code = req.totp_code.as_deref().unwrap_or("");
        let secret_enc = row.mfa_secret_enc.as_deref().ok_or(AppError::InvalidCredentials)?;
        let secret = crypto::decrypt_secret(&state.config.encryption_key, secret_enc)?;
        if !verify_totp_once(&state, &auth.user.id, &secret, code).await? {
            audit::record_event(
                &state.pool,
                Some(&auth.user.id),
                Some(&auth.user.username),
                "reauth_mfa_failed",
                "failure",
                &auth.ip_address,
                &auth.user_agent,
                None,
                None,
            )
            .await;
            record_session_auth_failure(&state, &auth).await?;
            return Err(AppError::InvalidCredentials);
        }
    }
    reset_auth_failures(&state, &auth.user.id, Utc::now()).await?;

    // Rotate session ID & CSRF token after re-authentication (OWASP)
    let (new_raw_token, new_csrf_token) =
        rotate_session(&state.pool, &state.config, &auth.session_id).await?;
    let cookie = build_session_cookie(&state.config, new_raw_token);

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "reauth_success",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        None,
        None,
    )
    .await;

    Ok((
        jar.add(cookie),
        Json(serde_json::json!({
            "ok": true,
            "csrf_token": new_csrf_token,
            "reauth_window_secs": state.config.reauth_window_secs
        })),
    ))
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

/// OWASP Change Password:
/// - Requires active authenticated session
/// - Verifies current password
/// - Validates new password against NIST SP 800-63B / OWASP policy
/// - Invalidates all other sessions and rotates current session ID
pub async fn change_password(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    jar: CookieJar,
    Json(req): Json<ChangePasswordRequest>,
) -> AppResult<impl IntoResponse> {
    let row = sqlx::query!(
        "SELECT password_hash, mfa_enabled, locked_until FROM users WHERE id = ?1",
        auth.user.id
    )
    .fetch_one(&state.pool)
    .await?;

    let wrong_password = || AppError::BadRequest("Current password verification failed.".to_string());
    if refuse_if_locked(&state, &auth, row.locked_until.as_deref(), "password_change_blocked_locked").await {
        return Err(wrong_password());
    }

    let valid = verify_password_async(req.current_password, row.password_hash).await;
    if !valid {
        audit::record_event(
            &state.pool,
            Some(&auth.user.id),
            Some(&auth.user.username),
            "password_change_failed",
            "failure",
            &auth.ip_address,
            &auth.user_agent,
            None,
            None,
        )
        .await;
        record_session_auth_failure(&state, &auth).await?;
        return Err(wrong_password());
    }
    reset_auth_failures(&state, &auth.user.id, Utc::now()).await?;

    validate_new_password(&req.new_password, Some(&auth.user.username), row.mfa_enabled)?;

    let new_hash = hash_password_async(req.new_password).await?;
    let now = Utc::now().to_rfc3339();
    sqlx::query!(
        "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = ?3",
        new_hash,
        now,
        auth.user.id
    )
    .execute(&state.pool)
    .await?;

    // Revoke all other sessions and rotate the current session
    let revoked_count = delete_other_sessions(&state.pool, &auth.user.id, &auth.session_id).await?;
    let (new_raw_token, new_csrf_token) =
        rotate_session(&state.pool, &state.config, &auth.session_id).await?;
    let cookie = build_session_cookie(&state.config, new_raw_token);

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "password_changed",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        None,
        Some(serde_json::json!({ "revoked_other_sessions": revoked_count })),
    )
    .await;

    Ok((
        jar.add(cookie),
        Json(serde_json::json!({
            "ok": true,
            "csrf_token": new_csrf_token,
            "revoked_other_sessions": revoked_count
        })),
    ))
}

pub async fn list_sessions(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> AppResult<Json<Vec<SessionSummary>>> {
    let rows = sqlx::query!(
        r#"
        SELECT id, ip_address, user_agent, created_at, last_activity_at,
               idle_expires_at, absolute_expires_at
        FROM sessions
        WHERE user_id = ?1
        ORDER BY last_activity_at DESC
        "#,
        auth.user.id
    )
    .fetch_all(&state.pool)
    .await?;

    let list = rows
        .into_iter()
        .map(|r| SessionSummary {
            is_current: r.id == auth.session_id,
            id: r.id,
            ip_address: r.ip_address,
            user_agent: r.user_agent,
            created_at: r.created_at,
            last_activity_at: r.last_activity_at,
            idle_expires_at: r.idle_expires_at,
            absolute_expires_at: r.absolute_expires_at,
        })
        .collect();

    Ok(Json(list))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(session_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    let res = sqlx::query!(
        "DELETE FROM sessions WHERE id = ?1 AND user_id = ?2",
        session_id,
        auth.user.id
    )
    .execute(&state.pool)
    .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Session not found.".to_string()));
    }

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "session_revoked",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        Some(&session_id),
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn revoke_other_sessions(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> AppResult<Json<serde_json::Value>> {
    let count = delete_other_sessions(&state.pool, &auth.user.id, &auth.session_id).await?;

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "sessions_revoked_others",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        None,
        Some(serde_json::json!({ "revoked": count })),
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true, "revoked": count })))
}

#[derive(Serialize)]
pub struct MfaEnrollResponse {
    pub secret: String,
    pub otpauth_uri: String,
}

pub async fn mfa_enroll(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> AppResult<Json<MfaEnrollResponse>> {
    auth.require_recent_reauth(state.config.reauth_window_secs)?;

    let secret = totp::generate_secret();
    let enc = crypto::encrypt_secret(&state.config.encryption_key, &secret)?;
    let now = Utc::now().to_rfc3339();

    sqlx::query!(
        "UPDATE users SET mfa_pending_secret_enc = ?1, updated_at = ?2 WHERE id = ?3",
        enc,
        now,
        auth.user.id
    )
    .execute(&state.pool)
    .await?;

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "mfa_enrollment_started",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        None,
        None,
    )
    .await;

    let uri = totp::otpauth_uri("PowerDNS Web Client", &auth.user.username, &secret);
    Ok(Json(MfaEnrollResponse {
        secret,
        otpauth_uri: uri,
    }))
}

#[derive(Deserialize)]
pub struct MfaConfirmRequest {
    pub code: String,
}

pub async fn mfa_confirm(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    jar: CookieJar,
    Json(req): Json<MfaConfirmRequest>,
) -> AppResult<impl IntoResponse> {
    auth.require_recent_reauth(state.config.reauth_window_secs)?;

    let row = sqlx::query!(
        "SELECT mfa_pending_secret_enc FROM users WHERE id = ?1",
        auth.user.id
    )
    .fetch_one(&state.pool)
    .await?;

    let enc = row
        .mfa_pending_secret_enc
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("Start MFA enrollment first.".to_string()))?;
    let secret = crypto::decrypt_secret(&state.config.encryption_key, enc)?;

    let Some(step) = totp::verify_code(&secret, &req.code) else {
        return Err(AppError::BadRequest(
            "Invalid verification code. Please check your authenticator app clock.".to_string(),
        ));
    };

    // The stored step belongs to the previous secret; start the new secret at this code's step.
    let now = Utc::now().to_rfc3339();
    let swapped = sqlx::query!(
        r#"
        UPDATE users
        SET mfa_secret_enc = mfa_pending_secret_enc,
            mfa_pending_secret_enc = NULL,
            mfa_enabled = 1,
            mfa_last_step = ?1,
            updated_at = ?2
        WHERE id = ?3 AND mfa_pending_secret_enc = ?4
        "#,
        step,
        now,
        auth.user.id,
        enc
    )
    .execute(&state.pool)
    .await?;
    // A concurrent enroll replaced the pending secret after we verified against it
    if swapped.rows_affected() == 0 {
        return Err(AppError::BadRequest("Start MFA enrollment first.".to_string()));
    }

    // Rotate session ID on security level change (OWASP)
    let (new_raw, new_csrf) =
        rotate_session(&state.pool, &state.config, &auth.session_id).await?;
    let cookie = build_session_cookie(&state.config, new_raw);

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "mfa_enabled",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        None,
        None,
    )
    .await;

    Ok((
        jar.add(cookie),
        Json(serde_json::json!({ "ok": true, "csrf_token": new_csrf })),
    ))
}

pub async fn mfa_disable(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    jar: CookieJar,
) -> AppResult<impl IntoResponse> {
    auth.require_recent_reauth(state.config.reauth_window_secs)?;

    let now = Utc::now().to_rfc3339();
    sqlx::query!(
        "UPDATE users SET mfa_enabled = 0, mfa_secret_enc = NULL, mfa_pending_secret_enc = NULL, updated_at = ?1 WHERE id = ?2",
        now,
        auth.user.id
    )
    .execute(&state.pool)
    .await?;

    let (new_raw, new_csrf) =
        rotate_session(&state.pool, &state.config, &auth.session_id).await?;
    let cookie = build_session_cookie(&state.config, new_raw);

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "mfa_disabled",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        None,
        None,
    )
    .await;

    Ok((
        jar.add(cookie),
        Json(serde_json::json!({ "ok": true, "csrf_token": new_csrf })),
    ))
}

// --- Admin User Management ---

pub async fn list_users(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
) -> AppResult<Json<Vec<UserDto>>> {
    auth.require_role_at_least("admin")?;

    let rows = sqlx::query_as!(
        UserDto,
        r#"
        SELECT id, username, email, role, mfa_enabled, is_active, created_at
        FROM users
        ORDER BY created_at ASC
        "#
    )
    .fetch_all(&state.pool)
    .await?;

    Ok(Json(rows))
}

#[derive(Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub email: Option<String>,
    pub password: String,
    pub role: String,
}

pub async fn create_user(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<CreateUserRequest>,
) -> AppResult<Json<UserDto>> {
    auth.require_role_at_least("admin")?;
    auth.require_recent_reauth(state.config.reauth_window_secs)?;

    let username = req.username.trim().to_string();
    if username.len() < 3 || username.len() > 64 {
        return Err(AppError::BadRequest(
            "Username must be between 3 and 64 characters.".to_string(),
        ));
    }
    if !matches!(req.role.as_str(), "admin" | "operator" | "viewer") {
        return Err(AppError::BadRequest(
            "Role must be admin, operator, or viewer.".to_string(),
        ));
    }
    validate_new_password(&req.password, Some(&username), false)?;

    let email = req
        .email
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty());

    let id = Uuid::new_v4().to_string();
    let hash = hash_password_async(req.password).await?;
    let now = Utc::now().to_rfc3339();

    let insert = sqlx::query!(
        r#"
        INSERT INTO users (id, username, email, password_hash, role, is_active, mfa_enabled, created_at, updated_at)
        VALUES (?1, ?2, ?3, ?4, ?5, 1, 0, ?6, ?7)
        "#,
        id,
        username,
        email,
        hash,
        req.role,
        now,
        now
    )
    .execute(&state.pool)
    .await;

    if let Err(err) = insert {
        if err.to_string().contains("UNIQUE") {
            return Err(AppError::Conflict(
                "A user with that username or email already exists.".to_string(),
            ));
        }
        return Err(err.into());
    }

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "user_created",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        Some(&id),
        Some(serde_json::json!({ "target_username": username, "role": req.role })),
    )
    .await;

    Ok(Json(UserDto {
        id,
        username,
        email,
        role: req.role,
        mfa_enabled: false,
        is_active: true,
        created_at: now,
    }))
}

pub async fn delete_user(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(target_id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role_at_least("admin")?;
    auth.require_recent_reauth(state.config.reauth_window_secs)?;

    if target_id == auth.user.id {
        return Err(AppError::BadRequest(
            "You cannot delete your own account.".to_string(),
        ));
    }

    let res = sqlx::query!("DELETE FROM users WHERE id = ?1", target_id)
        .execute(&state.pool)
        .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("User not found.".to_string()));
    }

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "user_deleted",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        Some(&target_id),
        None,
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

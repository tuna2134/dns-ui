use axum_extra::extract::cookie::{Cookie, SameSite};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, Duration, Utc};
use rand::{rngs::SysRng, TryRng};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::{config::AppConfig, error::AppResult};

/// Generates a 256-bit (32 bytes) CSPRNG opaque token, Base64URL-encoded without padding (43 chars).
/// Exceeds OWASP Session Management Cheat Sheet minimum (>= 64 bits entropy, >= 128 bits recommended).
pub fn generate_opaque_token() -> String {
    let mut bytes = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut bytes)
        .expect("OS CSPRNG must succeed");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 hex digest stored server-side so a DB read compromise cannot leak raw session tokens.
pub fn hash_token(raw_token: &str) -> String {
    let digest = Sha256::digest(raw_token.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

/// Builds an OWASP-compliant session cookie:
/// - HttpOnly=true
/// - SameSite=Strict
/// - Path=/ (no Domain attribute => host-only)
/// - Secure=true (and `__Host-sid` name) when `config.cookie_secure` is enabled
/// - Non-persistent or bounded by idle/absolute timeout (we omit Max-Age/Expires or bound to absolute timeout;
///   OWASP recommends non-persistent session cookies or bounded Max-Age; we set Max-Age to absolute timeout
///   while strictly enforcing idle + absolute timeouts server-side).
pub fn build_session_cookie(config: &AppConfig, raw_token: String) -> Cookie<'static> {
    let mut builder = Cookie::build((config.session_cookie_name(), raw_token))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(time::Duration::seconds(config.session_absolute_timeout_secs));

    if config.cookie_secure {
        builder = builder.secure(true);
    }

    builder.build()
}

pub fn build_clear_session_cookie(config: &AppConfig) -> Cookie<'static> {
    let mut builder = Cookie::build((config.session_cookie_name(), ""))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(time::Duration::ZERO);

    if config.cookie_secure {
        builder = builder.secure(true);
    }

    builder.build()
}

#[derive(Debug, Clone)]
pub struct CreatedSession {
    pub session_id: String,
    pub raw_token: String,
    pub csrf_token: String,
    pub idle_expires_at: String,
    pub absolute_expires_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    pub id: String,
    pub ip_address: String,
    pub user_agent: String,
    pub created_at: String,
    pub last_activity_at: String,
    pub idle_expires_at: String,
    pub absolute_expires_at: String,
    pub is_current: bool,
}

pub async fn create_session(
    pool: &SqlitePool,
    config: &AppConfig,
    user_id: &str,
    ip_address: &str,
    user_agent: &str,
) -> AppResult<CreatedSession> {
    let session_id = Uuid::new_v4().to_string();
    let raw_token = generate_opaque_token();
    let token_hash = hash_token(&raw_token);
    let csrf_token = generate_opaque_token();

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let idle_expires = (now + Duration::seconds(config.session_idle_timeout_secs)).to_rfc3339();
    let abs_expires = (now + Duration::seconds(config.session_absolute_timeout_secs)).to_rfc3339();

    sqlx::query!(
        r#"
        INSERT INTO sessions (
            id, user_id, token_hash, csrf_token, ip_address, user_agent,
            created_at, last_activity_at, last_rotated_at, last_reauth_at,
            idle_expires_at, absolute_expires_at
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
        "#,
        session_id,
        user_id,
        token_hash,
        csrf_token,
        ip_address,
        user_agent,
        now_str,
        now_str,
        now_str,
        now_str,
        idle_expires,
        abs_expires
    )
    .execute(pool)
    .await?;

    Ok(CreatedSession {
        session_id,
        raw_token,
        csrf_token,
        idle_expires_at: idle_expires,
        absolute_expires_at: abs_expires,
    })
}

/// How long a token replaced by periodic renewal keeps working.
pub const PREVIOUS_TOKEN_GRACE_SECS: i64 = 30;

/// Rotates an existing session's token & CSRF token in place after step-up re-authentication
/// or a security level change (prevents session fixation). The old token stops working at once.
pub async fn rotate_session(
    pool: &SqlitePool,
    config: &AppConfig,
    session_id: &str,
) -> AppResult<(String, String)> {
    let new_raw_token = generate_opaque_token();
    let new_token_hash = hash_token(&new_raw_token);
    let new_csrf_token = generate_opaque_token();

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let new_idle = (now + Duration::seconds(config.session_idle_timeout_secs)).to_rfc3339();

    sqlx::query!(
        r#"
        UPDATE sessions
        SET token_hash = ?1,
            csrf_token = ?2,
            last_activity_at = ?3,
            last_rotated_at = ?4,
            last_reauth_at = ?5,
            idle_expires_at = ?6,
            previous_token_hash = NULL,
            previous_token_expires_at = NULL
        WHERE id = ?7
        "#,
        new_token_hash,
        new_csrf_token,
        now_str,
        now_str,
        now_str,
        new_idle,
        session_id
    )
    .execute(pool)
    .await?;

    Ok((new_raw_token, new_csrf_token))
}

/// Periodic renewal: replaces the session token but keeps the CSRF token, which the SPA only
/// learns from response bodies. The replaced token stays valid for `PREVIOUS_TOKEN_GRACE_SECS`
/// so concurrent requests still carrying it succeed. Returns `None` when another request
/// already renewed this token.
pub async fn renew_session_token(
    pool: &SqlitePool,
    config: &AppConfig,
    session_id: &str,
    current_token_hash: &str,
) -> AppResult<Option<String>> {
    let new_raw_token = generate_opaque_token();
    let new_token_hash = hash_token(&new_raw_token);

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let new_idle = (now + Duration::seconds(config.session_idle_timeout_secs)).to_rfc3339();
    let grace_until = (now + Duration::seconds(PREVIOUS_TOKEN_GRACE_SECS)).to_rfc3339();

    let res = sqlx::query!(
        r#"
        UPDATE sessions
        SET token_hash = ?1,
            previous_token_hash = token_hash,
            previous_token_expires_at = ?2,
            last_activity_at = ?3,
            last_rotated_at = ?4,
            idle_expires_at = ?5
        WHERE id = ?6 AND token_hash = ?7
        "#,
        new_token_hash,
        grace_until,
        now_str,
        now_str,
        new_idle,
        session_id,
        current_token_hash
    )
    .execute(pool)
    .await?;

    Ok((res.rows_affected() == 1).then_some(new_raw_token))
}

pub async fn delete_session_by_id(pool: &SqlitePool, session_id: &str) -> AppResult<()> {
    sqlx::query!("DELETE FROM sessions WHERE id = ?1", session_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn delete_other_sessions(
    pool: &SqlitePool,
    user_id: &str,
    keep_session_id: &str,
) -> AppResult<u64> {
    let res = sqlx::query!(
        "DELETE FROM sessions WHERE user_id = ?1 AND id != ?2",
        user_id,
        keep_session_id
    )
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

pub async fn delete_all_user_sessions(pool: &SqlitePool, user_id: &str) -> AppResult<u64> {
    let res = sqlx::query!("DELETE FROM sessions WHERE user_id = ?1", user_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

pub async fn cleanup_expired_sessions(pool: &SqlitePool) -> AppResult<()> {
    let now = Utc::now().to_rfc3339();
    sqlx::query!(
        "DELETE FROM sessions WHERE idle_expires_at < ?1 OR absolute_expires_at < ?1",
        now
    )
    .execute(pool)
    .await?;
    sqlx::query!("DELETE FROM mfa_challenges WHERE expires_at < ?1", now)
        .execute(pool)
        .await?;
    Ok(())
}

pub fn parse_rfc3339(ts: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

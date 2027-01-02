use axum::{
    extract::{ConnectInfo, FromRequestParts, Request, State},
    http::{header, request::Parts, HeaderValue, Method},
    middleware::Next,
    response::Response,
};
use axum_extra::extract::CookieJar;
use chrono::{Duration, Utc};
use ipnet::IpNet;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration as StdDuration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

use crate::{
    audit,
    auth::session::{build_session_cookie, delete_session_by_id, hash_token, parse_rfc3339, renew_session_token},
    error::AppError,
    AppState,
};

#[derive(Debug, Clone)]
pub struct SessionUser {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub role: String,
    pub mfa_enabled: bool,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub user: SessionUser,
    pub session_id: String,
    pub csrf_token: String,
    pub last_reauth_at: String,
    pub idle_expires_at: String,
    pub absolute_expires_at: String,
    pub ip_address: String,
    pub user_agent: String,
    pub rotated_token: Option<String>,
}

impl AuthenticatedUser {
    /// Enforces OWASP "Require Re-authentication for Sensitive Features" within configured window.
    pub fn require_recent_reauth(&self, reauth_window_secs: i64) -> Result<(), AppError> {
        let Some(last_reauth) = parse_rfc3339(&self.last_reauth_at) else {
            return Err(AppError::ReauthRequired);
        };
        let elapsed = Utc::now().signed_duration_since(last_reauth).num_seconds();
        if elapsed > reauth_window_secs {
            return Err(AppError::ReauthRequired);
        }
        Ok(())
    }

    pub fn require_role_at_least(&self, required: &str) -> Result<(), AppError> {
        let rank = |r: &str| match r {
            "admin" => 3,
            "operator" => 2,
            "viewer" => 1,
            _ => 0,
        };
        if rank(&self.user.role) < rank(required) {
            return Err(AppError::Forbidden);
        }
        Ok(())
    }
}

/// Client IP is the socket peer. `X-Forwarded-For` is honoured only when the peer is a
/// configured trusted proxy; the client is then the rightmost entry that is not itself a
/// trusted proxy, since entries to its left are whatever the client chose to send.
fn client_ip(parts: &Parts, trusted_proxies: &[IpNet]) -> String {
    let Some(peer) = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_canonical())
    else {
        return "unknown".to_string();
    };
    let is_trusted = |ip: &IpAddr| trusted_proxies.iter().any(|net| net.contains(ip));
    if !is_trusted(&peer) {
        return peer.to_string();
    }

    let forwarded = parts
        .headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    let mut client = peer;
    for hop in forwarded.rsplit(',') {
        let Ok(hop) = hop.trim().parse::<IpAddr>() else {
            break;
        };
        client = hop;
        if !is_trusted(&hop) {
            break;
        }
    }
    client.to_string()
}

pub fn extract_client_meta(parts: &Parts, trusted_proxies: &[IpNet]) -> (String, String) {
    let ip = client_ip(parts, trusted_proxies);

    let ua = parts
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(256).collect::<String>())
        .unwrap_or_else(|| "unknown".to_string());

    (ip, ua)
}

/// Client IP and User-Agent for handlers that run before a session exists.
pub struct ClientMeta {
    pub ip: String,
    pub ua: String,
}

impl FromRequestParts<AppState> for ClientMeta {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let (ip, ua) = extract_client_meta(parts, &state.config.trusted_proxies);
        Ok(ClientMeta { ip, ua })
    }
}

impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let (ip_address, user_agent) = extract_client_meta(parts, &state.config.trusted_proxies);

        let cookie_name = state.config.session_cookie_name();
        let raw_token = jar
            .get(cookie_name)
            .map(|c| c.value().to_string())
            .filter(|v| v.len() >= 32 && v.len() <= 128)
            .ok_or(AppError::Unauthorized)?;

        let token_hash = hash_token(&raw_token);

        let row = sqlx::query!(
            r#"
            SELECT
                s.id as session_id,
                s.user_id,
                s.token_hash,
                s.previous_token_expires_at,
                s.csrf_token,
                s.ip_address as session_ip,
                s.last_activity_at,
                s.last_rotated_at,
                s.last_reauth_at,
                s.idle_expires_at,
                s.absolute_expires_at,
                u.username,
                u.email,
                u.role,
                u.is_active,
                u.mfa_enabled
            FROM sessions s
            INNER JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?1 OR s.previous_token_hash = ?1
            "#,
            token_hash
        )
        .fetch_optional(&state.pool)
        .await?
        .ok_or(AppError::Unauthorized)?;

        if !row.is_active {
            let _ = delete_session_by_id(&state.pool, &row.session_id).await;
            return Err(AppError::Unauthorized);
        }

        let now = Utc::now();

        // A token replaced by periodic renewal is honoured only within its grace window
        let via_previous_token = row.token_hash != token_hash;
        if via_previous_token
            && row
                .previous_token_expires_at
                .as_deref()
                .and_then(parse_rfc3339)
                .is_none_or(|exp| now > exp)
        {
            return Err(AppError::Unauthorized);
        }

        let idle_exp = parse_rfc3339(&row.idle_expires_at).ok_or(AppError::Unauthorized)?;
        let abs_exp = parse_rfc3339(&row.absolute_expires_at).ok_or(AppError::Unauthorized)?;

        // Enforce idle timeout AND absolute timeout server-side
        if now > idle_exp || now > abs_exp {
            let _ = delete_session_by_id(&state.pool, &row.session_id).await;
            audit::record_event(
                &state.pool,
                Some(&row.user_id),
                Some(&row.username),
                "session_expired",
                "blocked",
                &ip_address,
                &user_agent,
                None,
                Some(serde_json::json!({
                    "reason": if now > abs_exp { "absolute_timeout" } else { "idle_timeout" }
                })),
            )
            .await;
            return Err(AppError::Unauthorized);
        }

        // Enforce Synchronizer CSRF token on all state-changing HTTP methods
        let is_mutating = matches!(
            parts.method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        );
        if is_mutating {
            let provided_csrf = parts
                .headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let valid_csrf = provided_csrf.len() == row.csrf_token.len()
                && bool::from(provided_csrf.as_bytes().ct_eq(row.csrf_token.as_bytes()));
            if !valid_csrf {
                audit::record_event(
                    &state.pool,
                    Some(&row.user_id),
                    Some(&row.username),
                    "csrf_violation",
                    "blocked",
                    &ip_address,
                    &user_agent,
                    Some(parts.uri.path()),
                    None,
                )
                .await;
                return Err(AppError::InvalidCsrf);
            }
        }

        // Anomaly logging: log IP change (OWASP Session Attacks Detection) without hard-breaking roaming
        if row.session_ip != ip_address {
            audit::record_event(
                &state.pool,
                Some(&row.user_id),
                Some(&row.username),
                "session_ip_changed",
                "success",
                &ip_address,
                &user_agent,
                None,
                Some(serde_json::json!({
                    "previous_ip": row.session_ip,
                    "new_ip": ip_address
                })),
            )
            .await;
        }

        // Sliding idle timeout + periodic renewal rotation (OWASP Renewal Timeout)
        let last_rotated = parse_rfc3339(&row.last_rotated_at).unwrap_or(now);
        let needs_rotation = !via_previous_token
            && now.signed_duration_since(last_rotated).num_seconds()
                >= state.config.session_renewal_interval_secs;

        let new_idle_expires_at =
            (now + Duration::seconds(state.config.session_idle_timeout_secs)).to_rfc3339();
        let now_str = now.to_rfc3339();

        let rotated_token = if needs_rotation {
            let renewed =
                renew_session_token(&state.pool, &state.config, &row.session_id, &token_hash)
                    .await?;
            if let (Some(new_raw), Some(slot)) =
                (&renewed, parts.extensions.get::<RotatedCookieSlot>())
            {
                *slot.0.lock().await = Some(new_raw.clone());
            }
            renewed
        } else {
            sqlx::query!(
                r#"
                UPDATE sessions
                SET last_activity_at = ?1, idle_expires_at = ?2
                WHERE id = ?3
                "#,
                now_str,
                new_idle_expires_at,
                row.session_id
            )
            .execute(&state.pool)
            .await?;
            None
        };

        Ok(AuthenticatedUser {
            user: SessionUser {
                id: row.user_id,
                username: row.username,
                email: row.email,
                role: row.role,
                mfa_enabled: row.mfa_enabled,
            },
            session_id: row.session_id,
            csrf_token: row.csrf_token,
            last_reauth_at: row.last_reauth_at,
            idle_expires_at: new_idle_expires_at,
            absolute_expires_at: row.absolute_expires_at,
            ip_address,
            user_agent,
            rotated_token,
        })
    }
}

#[derive(Clone, Default)]
pub struct RotatedCookieSlot(pub Arc<Mutex<Option<String>>>);

/// Defense-in-depth in-memory sliding-window IP rate limiter for auth endpoints.
#[derive(Clone, Default)]
pub struct IpRateLimiter {
    buckets: Arc<Mutex<HashMap<String, Vec<Instant>>>>,
}

impl IpRateLimiter {
    pub async fn check_and_record(&self, key: &str, max_requests: usize, window_secs: u64) -> bool {
        let mut map = self.buckets.lock().await;
        let now = Instant::now();
        let cutoff = now - StdDuration::from_secs(window_secs);

        let entry = map.entry(key.to_string()).or_default();
        entry.retain(|t| *t > cutoff);
        if entry.len() >= max_requests {
            return false;
        }
        entry.push(now);
        true
    }

    /// Drops buckets with no request newer than `max_window`, so the map does not grow with
    /// every address ever seen.
    pub async fn prune(&self, max_window: StdDuration) {
        let cutoff = Instant::now() - max_window;
        self.buckets
            .lock()
            .await
            .retain(|_, hits| hits.last().is_some_and(|t| *t > cutoff));
    }
}

/// Applies OWASP security headers and strict anti-caching headers on all `/api/*` responses,
/// plus attaches rotated session cookies if periodic renewal occurred during the request.
pub async fn security_headers_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let slot = RotatedCookieSlot::default();
    req.extensions_mut().insert(slot.clone());

    let mut response = next.run(req).await;
    let headers = response.headers_mut();

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );

    if is_api {
        // OWASP Session Management: Prevent browser/proxy caching of authenticated data
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
        );
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }

    // A handler that rotated the session itself already set the live cookie; the renewal
    // token it replaced is dead and must not be appended after it.
    let cookie_prefix = format!("{}=", state.config.session_cookie_name());
    let handler_set_session_cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|v| v.as_bytes().starts_with(cookie_prefix.as_bytes()));

    if let Some(new_raw) = slot.0.lock().await.take().filter(|_| !handler_set_session_cookie) {
        let cookie = build_session_cookie(&state.config, new_raw);
        if let Ok(val) = HeaderValue::from_str(&cookie.to_string()) {
            headers.append(header::SET_COOKIE, val);
        }
    }

    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_rate_limiter_prune_evicts_stale_buckets() {
        let limiter = IpRateLimiter::default();
        assert!(limiter.check_and_record("login:198.51.100.1", 20, 60).await);
        limiter.prune(StdDuration::from_secs(60)).await;
        assert_eq!(limiter.buckets.lock().await.len(), 1);
        limiter.prune(StdDuration::ZERO).await;
        assert!(limiter.buckets.lock().await.is_empty());
    }
}

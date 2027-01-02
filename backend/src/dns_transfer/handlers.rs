use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    audit,
    auth::middleware::AuthenticatedUser,
    dns_transfer::{
        bind::format_bind_zone,
        wire::{execute_axfr, execute_ixfr, AxfrResult, IxfrResult, TsigConfig},
    },
    error::{AppError, AppResult},
    pdns::handlers::resolve_pdns_client,
    AppState,
};

#[derive(Debug, Deserialize)]
pub struct TransferTsigInput {
    /// Name of a TSIG key stored in the selected PowerDNS server (auto-fetched via API)
    pub pdns_key_id: Option<String>,
    /// Or manually provided TSIG key details
    pub name: Option<String>,
    pub algorithm: Option<String>,
    pub secret_base64: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AxfrRequest {
    pub server_id: Option<String>,
    pub zone: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub tsig: Option<TransferTsigInput>,
}

#[derive(Debug, Deserialize)]
pub struct IxfrRequest {
    pub server_id: Option<String>,
    pub zone: String,
    /// Client SOA serial to compare against. If omitted, uses the most recent saved transfer serial for this zone.
    pub client_serial: Option<u32>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub tsig: Option<TransferTsigInput>,
}

#[derive(Debug, Serialize)]
pub struct TransferHistorySummary {
    pub id: String,
    pub pdns_server_id: Option<String>,
    pub zone_name: String,
    pub transfer_type: String,
    pub target_host: String,
    pub target_port: i64,
    pub tsig_key_name: Option<String>,
    pub client_serial: Option<i64>,
    pub server_serial: Option<i64>,
    pub fallback_to_axfr: bool,
    pub status: String,
    pub record_count: i64,
    pub added_count: i64,
    pub removed_count: i64,
    pub duration_ms: i64,
    pub error_message: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct TransferDetailResponse {
    pub summary: TransferHistorySummary,
    pub result: serde_json::Value,
    pub bind_zone: Option<String>,
}

async fn resolve_target_and_tsig(
    state: &AppState,
    auth: &AuthenticatedUser,
    server_id: Option<&str>,
    host_override: Option<&str>,
    port_override: Option<u16>,
    tsig_input: Option<&TransferTsigInput>,
) -> AppResult<(String, u16, Option<TsigConfig>)> {
    let mut host = host_override
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut port = port_override;
    let mut pdns_client = None;
    let mut custom_target = host.is_some() || port.is_some();

    if let Some(sid) = server_id.filter(|s| !s.trim().is_empty()) {
        let (dto, client) = resolve_pdns_client(state, sid).await?;
        let configured_port = dto.dns_port as u16;
        custom_target = host.as_deref().is_some_and(|h| h != dto.dns_host)
            || port.is_some_and(|p| p != configured_port);
        if host.is_none() {
            host = Some(dto.dns_host);
        }
        if port.is_none() {
            port = Some(configured_port);
        }
        pdns_client = Some(client);
    }

    // A caller-chosen target turns the server into a network probe (SSRF / port scan).
    if custom_target {
        auth.require_role_at_least("operator")?;
    }

    let final_host = host.ok_or_else(|| {
        AppError::BadRequest(
            "Target DNS host is required (or select a configured PowerDNS server).".to_string(),
        )
    })?;
    let final_port = port.unwrap_or(53);

    let tsig_cfg = if let Some(input) = tsig_input {
        if let Some(key_id) = input.pdns_key_id.as_deref().filter(|s| !s.trim().is_empty()) {
            // Same rank as reading the key directly (pdns::handlers::get_tsigkey).
            auth.require_role_at_least("operator")?;
            let client = pdns_client.as_ref().ok_or_else(|| {
                AppError::BadRequest(
                    "Select a PowerDNS server to use one of its TSIG keys.".to_string(),
                )
            })?;
            if custom_target {
                return Err(AppError::BadRequest(
                    "Stored TSIG keys can only be used with the selected server's own DNS host and port."
                        .to_string(),
                ));
            }
            let key = client.get_tsigkey(key_id).await?;
            audit::record_event(
                &state.pool,
                Some(&auth.user.id),
                Some(&auth.user.username),
                "tsigkey_used",
                "success",
                &auth.ip_address,
                &auth.user_agent,
                Some(&key.name),
                Some(serde_json::json!({
                    "algorithm": key.algorithm,
                    "target": format!("{}:{}", final_host, final_port)
                })),
            )
            .await;
            let secret = key.key.ok_or_else(|| {
                AppError::BadRequest(
                    "Selected PowerDNS TSIG key did not include a secret.".to_string(),
                )
            })?;
            Some(TsigConfig {
                name: key.name,
                algorithm: key.algorithm,
                secret_base64: secret,
            })
        } else if let (Some(name), Some(secret)) = (
            input.name.as_deref().filter(|s| !s.trim().is_empty()),
            input
                .secret_base64
                .as_deref()
                .filter(|s| !s.trim().is_empty()),
        ) {
            Some(TsigConfig {
                name: name.trim().to_string(),
                algorithm: input
                    .algorithm
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("hmac-sha256")
                    .to_string(),
                secret_base64: secret.trim().to_string(),
            })
        } else {
            None
        }
    } else {
        None
    };

    Ok((final_host, final_port, tsig_cfg))
}

#[derive(Serialize)]
pub struct AxfrResponse {
    pub transfer_id: String,
    pub result: AxfrResult,
    pub bind_zone: String,
}

pub async fn run_axfr(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<AxfrRequest>,
) -> AppResult<Json<AxfrResponse>> {
    auth.require_role_at_least("viewer")?;
    let zone = req.zone.trim().to_string();
    if zone.is_empty() {
        return Err(AppError::BadRequest("Zone name is required.".to_string()));
    }

    let (host, port, tsig_cfg) = resolve_target_and_tsig(
        &state,
        &auth,
        req.server_id.as_deref(),
        req.host.as_deref(),
        req.port,
        req.tsig.as_ref(),
    )
    .await?;

    let tsig_name = tsig_cfg.as_ref().map(|t| t.name.clone());
    let transfer_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let port_i64 = port as i64;

    match execute_axfr(&host, port, &zone, tsig_cfg.as_ref()).await {
        Ok(res) => {
            let bind_zone = format_bind_zone(&res.zone, &res.records);
            let record_count = res.records.len() as i64;
            let server_serial = res.soa_serial.map(|s| s as i64);
            let result_json = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string());
            let duration_ms = res.duration_ms;

            sqlx::query!(
                r#"
                INSERT INTO zone_transfers (
                    id, pdns_server_id, user_id, zone_name, transfer_type,
                    target_host, target_port, tsig_key_name, client_serial, server_serial,
                    fallback_to_axfr, status, record_count, added_count, removed_count,
                    duration_ms, result_json, error_message, created_at
                )
                VALUES (?1, ?2, ?3, ?4, 'AXFR', ?5, ?6, ?7, NULL, ?8, 0, 'success', ?9, 0, 0, ?10, ?11, NULL, ?12)
                "#,
                transfer_id,
                req.server_id,
                auth.user.id,
                res.zone,
                host,
                port_i64,
                tsig_name,
                server_serial,
                record_count,
                duration_ms,
                result_json,
                now
            )
            .execute(&state.pool)
            .await?;

            audit::record_event(
                &state.pool,
                Some(&auth.user.id),
                Some(&auth.user.username),
                "dns_axfr",
                "success",
                &auth.ip_address,
                &auth.user_agent,
                Some(&res.zone),
                Some(serde_json::json!({
                    "target": format!("{}:{}", host, port),
                    "records": record_count,
                    "soa_serial": server_serial,
                    "tsig_verified": res.tsig_verified
                })),
            )
            .await;

            Ok(Json(AxfrResponse {
                transfer_id,
                result: res,
                bind_zone,
            }))
        }
        Err(err) => {
            let err_msg = err.to_string();
            let canonical_zone = if zone.ends_with('.') {
                zone.clone()
            } else {
                format!("{}.", zone)
            };
            let _ = sqlx::query!(
                r#"
                INSERT INTO zone_transfers (
                    id, pdns_server_id, user_id, zone_name, transfer_type,
                    target_host, target_port, tsig_key_name, client_serial, server_serial,
                    fallback_to_axfr, status, record_count, added_count, removed_count,
                    duration_ms, result_json, error_message, created_at
                )
                VALUES (?1, ?2, ?3, ?4, 'AXFR', ?5, ?6, ?7, NULL, NULL, 0, 'error', 0, 0, 0, 0, '{}', ?8, ?9)
                "#,
                transfer_id,
                req.server_id,
                auth.user.id,
                canonical_zone,
                host,
                port_i64,
                tsig_name,
                err_msg,
                now
            )
            .execute(&state.pool)
            .await;

            audit::record_event(
                &state.pool,
                Some(&auth.user.id),
                Some(&auth.user.username),
                "dns_axfr",
                "failure",
                &auth.ip_address,
                &auth.user_agent,
                Some(&canonical_zone),
                Some(serde_json::json!({ "target": format!("{}:{}", host, port), "error": err_msg })),
            )
            .await;

            Err(err)
        }
    }
}

#[derive(Serialize)]
pub struct IxfrResponse {
    pub transfer_id: String,
    pub result: IxfrResult,
    pub bind_zone: Option<String>,
}

pub async fn run_ixfr(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<IxfrRequest>,
) -> AppResult<Json<IxfrResponse>> {
    auth.require_role_at_least("viewer")?;
    let zone = req.zone.trim().to_string();
    if zone.is_empty() {
        return Err(AppError::BadRequest("Zone name is required.".to_string()));
    }
    let canonical_zone = if zone.ends_with('.') {
        zone.clone()
    } else {
        format!("{}.", zone)
    };

    // If client_serial is omitted, look up latest known server_serial from DB history
    let client_serial = match req.client_serial {
        Some(s) => s,
        None => {
            let latest = sqlx::query_scalar!(
                r#"
                SELECT server_serial
                FROM zone_transfers
                WHERE zone_name = ?1 AND server_serial IS NOT NULL AND status IN ('success', 'up_to_date')
                ORDER BY created_at DESC
                LIMIT 1
                "#,
                canonical_zone
            )
            .fetch_optional(&state.pool)
            .await?
            .flatten();
            latest.map(|v| v as u32).ok_or_else(|| {
                AppError::BadRequest(
                    "Specify a client SOA serial for IXFR (or run an AXFR first to record a baseline serial)."
                        .to_string(),
                )
            })?
        }
    };

    let (host, port, tsig_cfg) = resolve_target_and_tsig(
        &state,
        &auth,
        req.server_id.as_deref(),
        req.host.as_deref(),
        req.port,
        req.tsig.as_ref(),
    )
    .await?;

    let tsig_name = tsig_cfg.as_ref().map(|t| t.name.clone());
    let transfer_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let port_i64 = port as i64;
    let client_serial_i64 = client_serial as i64;

    match execute_ixfr(&host, port, &canonical_zone, client_serial, tsig_cfg.as_ref()).await {
        Ok(res) => {
            let bind_zone = if res.fallback_to_axfr && !res.full_records.is_empty() {
                Some(format_bind_zone(&res.zone, &res.full_records))
            } else {
                None
            };
            let record_count = res.full_records.len() as i64;
            let added_count = res.added.len() as i64;
            let removed_count = res.removed.len() as i64;
            let server_serial = res.server_serial.map(|s| s as i64);
            let result_json = serde_json::to_string(&res).unwrap_or_else(|_| "{}".to_string());
            let duration_ms = res.duration_ms;

            sqlx::query!(
                r#"
                INSERT INTO zone_transfers (
                    id, pdns_server_id, user_id, zone_name, transfer_type,
                    target_host, target_port, tsig_key_name, client_serial, server_serial,
                    fallback_to_axfr, status, record_count, added_count, removed_count,
                    duration_ms, result_json, error_message, created_at
                )
                VALUES (?1, ?2, ?3, ?4, 'IXFR', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, NULL, ?17)
                "#,
                transfer_id,
                req.server_id,
                auth.user.id,
                res.zone,
                host,
                port_i64,
                tsig_name,
                client_serial_i64,
                server_serial,
                res.fallback_to_axfr,
                res.status,
                record_count,
                added_count,
                removed_count,
                duration_ms,
                result_json,
                now
            )
            .execute(&state.pool)
            .await?;

            audit::record_event(
                &state.pool,
                Some(&auth.user.id),
                Some(&auth.user.username),
                "dns_ixfr",
                "success",
                &auth.ip_address,
                &auth.user_agent,
                Some(&res.zone),
                Some(serde_json::json!({
                    "target": format!("{}:{}", host, port),
                    "client_serial": client_serial,
                    "server_serial": server_serial,
                    "status": res.status,
                    "fallback_to_axfr": res.fallback_to_axfr,
                    "added": added_count,
                    "removed": removed_count,
                    "tsig_verified": res.tsig_verified
                })),
            )
            .await;

            Ok(Json(IxfrResponse {
                transfer_id,
                result: res,
                bind_zone,
            }))
        }
        Err(err) => {
            let err_msg = err.to_string();
            let _ = sqlx::query!(
                r#"
                INSERT INTO zone_transfers (
                    id, pdns_server_id, user_id, zone_name, transfer_type,
                    target_host, target_port, tsig_key_name, client_serial, server_serial,
                    fallback_to_axfr, status, record_count, added_count, removed_count,
                    duration_ms, result_json, error_message, created_at
                )
                VALUES (?1, ?2, ?3, ?4, 'IXFR', ?5, ?6, ?7, ?8, NULL, 0, 'error', 0, 0, 0, 0, '{}', ?9, ?10)
                "#,
                transfer_id,
                req.server_id,
                auth.user.id,
                canonical_zone,
                host,
                port_i64,
                tsig_name,
                client_serial_i64,
                err_msg,
                now
            )
            .execute(&state.pool)
            .await;

            audit::record_event(
                &state.pool,
                Some(&auth.user.id),
                Some(&auth.user.username),
                "dns_ixfr",
                "failure",
                &auth.ip_address,
                &auth.user_agent,
                Some(&canonical_zone),
                Some(serde_json::json!({ "target": format!("{}:{}", host, port), "error": err_msg })),
            )
            .await;

            Err(err)
        }
    }
}

#[derive(Deserialize)]
pub struct ListTransfersQuery {
    pub zone: Option<String>,
    pub limit: Option<i64>,
}

pub async fn list_transfers(
    State(state): State<AppState>,
    _auth: AuthenticatedUser,
    Query(query): Query<ListTransfersQuery>,
) -> AppResult<Json<Vec<TransferHistorySummary>>> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let rows = if let Some(zone) = query.zone.filter(|z| !z.trim().is_empty()) {
        let canonical = if zone.ends_with('.') {
            zone
        } else {
            format!("{}.", zone)
        };
        sqlx::query_as!(
            TransferHistorySummary,
            r#"
            SELECT id, pdns_server_id, zone_name, transfer_type, target_host, target_port,
                   tsig_key_name, client_serial, server_serial, fallback_to_axfr, status,
                   record_count, added_count, removed_count, duration_ms, error_message, created_at
            FROM zone_transfers
            WHERE zone_name = ?1
            ORDER BY created_at DESC
            LIMIT ?2
            "#,
            canonical,
            limit
        )
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as!(
            TransferHistorySummary,
            r#"
            SELECT id, pdns_server_id, zone_name, transfer_type, target_host, target_port,
                   tsig_key_name, client_serial, server_serial, fallback_to_axfr, status,
                   record_count, added_count, removed_count, duration_ms, error_message, created_at
            FROM zone_transfers
            ORDER BY created_at DESC
            LIMIT ?1
            "#,
            limit
        )
        .fetch_all(&state.pool)
        .await?
    };

    Ok(Json(rows))
}

pub async fn get_transfer_detail(
    State(state): State<AppState>,
    _auth: AuthenticatedUser,
    Path(id): Path<String>,
) -> AppResult<Json<TransferDetailResponse>> {
    let row = sqlx::query!(
        r#"
        SELECT id, pdns_server_id, zone_name, transfer_type, target_host, target_port,
               tsig_key_name, client_serial, server_serial, fallback_to_axfr, status,
               record_count, added_count, removed_count, duration_ms, result_json,
               error_message, created_at
        FROM zone_transfers
        WHERE id = ?1
        "#,
        id
    )
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::NotFound("Transfer record not found.".to_string()))?;

    let result: serde_json::Value =
        serde_json::from_str(&row.result_json).unwrap_or(serde_json::json!({}));

    let bind_zone = if row.transfer_type == "AXFR" {
        serde_json::from_str::<AxfrResult>(&row.result_json)
            .ok()
            .map(|r| format_bind_zone(&r.zone, &r.records))
    } else {
        serde_json::from_str::<IxfrResult>(&row.result_json)
            .ok()
            .filter(|r| r.fallback_to_axfr && !r.full_records.is_empty())
            .map(|r| format_bind_zone(&r.zone, &r.full_records))
    };

    Ok(Json(TransferDetailResponse {
        summary: TransferHistorySummary {
            id: row.id,
            pdns_server_id: row.pdns_server_id,
            zone_name: row.zone_name,
            transfer_type: row.transfer_type,
            target_host: row.target_host,
            target_port: row.target_port,
            tsig_key_name: row.tsig_key_name,
            client_serial: row.client_serial,
            server_serial: row.server_serial,
            fallback_to_axfr: row.fallback_to_axfr,
            status: row.status,
            record_count: row.record_count,
            added_count: row.added_count,
            removed_count: row.removed_count,
            duration_ms: row.duration_ms,
            error_message: row.error_message,
            created_at: row.created_at,
        },
        result,
        bind_zone,
    }))
}

pub async fn delete_transfer(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(id): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role_at_least("operator")?;
    let res = sqlx::query!("DELETE FROM zone_transfers WHERE id = ?1", id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Transfer record not found.".to_string()));
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

use axum::{
    extract::{Path, State},
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use uuid::Uuid;

use crate::{
    audit,
    auth::middleware::AuthenticatedUser,
    error::{AppError, AppResult},
    pdns::{client::PdnsClient, handlers::resolve_pdns_client, models::UpdateZoneRequest},
    AppState,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferPolicyGroupDto {
    pub id: String,
    pub server_id: String,
    pub name: String,
    pub description: String,
    pub zone_role: String, // "primary" | "secondary"
    pub allow_axfr_from: Vec<String>,
    pub master_tsig_key_ids: Vec<String>,
    pub also_notify: Vec<String>,
    pub ixfr_enabled: bool,
    pub slave_tsig_key_id: String,
    pub axfr_source: String,
    pub zone_ids: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertTransferPolicyGroupRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_zone_role")]
    pub zone_role: String,
    #[serde(default)]
    pub allow_axfr_from: Vec<String>,
    #[serde(default)]
    pub master_tsig_key_ids: Vec<String>,
    #[serde(default)]
    pub also_notify: Vec<String>,
    #[serde(default)]
    pub ixfr_enabled: bool,
    #[serde(default)]
    pub slave_tsig_key_id: String,
    #[serde(default)]
    pub axfr_source: String,
    #[serde(default)]
    pub zone_ids: Vec<String>,
    #[serde(default)]
    pub apply_immediately: bool,
}

fn default_zone_role() -> String {
    "primary".to_string()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ApplyTransferPolicyGroupRequest {
    #[serde(default)]
    pub zone_ids: Vec<String>,
    #[serde(default)]
    pub add_to_group: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ZoneApplyOutcome {
    pub zone_id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferPolicyApplyResult {
    pub group_id: String,
    pub group_name: String,
    pub total: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub results: Vec<ZoneApplyOutcome>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferPolicyGroupMutationResponse {
    pub group: TransferPolicyGroupDto,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apply_result: Option<TransferPolicyApplyResult>,
}

const MAX_GROUP_ZONES: usize = 500;
const MAX_LIST_ITEMS: usize = 64;
const MAX_ITEM_LEN: usize = 255;
const MAX_DESCRIPTION_CHARS: usize = 500;

fn check_zone_ids(zone_ids: &[String]) -> AppResult<()> {
    if zone_ids.len() > MAX_GROUP_ZONES || zone_ids.iter().any(|z| z.len() > MAX_ITEM_LEN) {
        return Err(AppError::BadRequest(format!(
            "zone_ids accepts at most {MAX_GROUP_ZONES} zones of at most {MAX_ITEM_LEN} bytes each."
        )));
    }
    Ok(())
}

fn check_request_size(req: &UpsertTransferPolicyGroupRequest) -> AppResult<()> {
    check_zone_ids(&req.zone_ids)?;
    let lists = [
        &req.allow_axfr_from,
        &req.master_tsig_key_ids,
        &req.also_notify,
    ];
    let scalars = [&req.slave_tsig_key_id, &req.axfr_source];
    if lists.iter().any(|l| l.len() > MAX_LIST_ITEMS)
        || lists
            .iter()
            .copied()
            .flatten()
            .chain(scalars)
            .any(|v| v.len() > MAX_ITEM_LEN)
    {
        return Err(AppError::BadRequest(format!(
            "Each policy list accepts at most {MAX_LIST_ITEMS} entries of at most {MAX_ITEM_LEN} bytes each."
        )));
    }
    if req.description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(AppError::BadRequest(format!(
            "description accepts at most {MAX_DESCRIPTION_CHARS} characters."
        )));
    }
    Ok(())
}

fn clean_list(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn normalize_zone_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        String::new()
    } else if trimmed.ends_with('.') {
        trimmed.to_string()
    } else {
        format!("{}.", trimmed)
    }
}

fn clean_zone_ids(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        let norm = normalize_zone_id(&item);
        if !norm.is_empty() && seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

fn parse_json_vec(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

async fn load_group_by_id(
    pool: &sqlx::SqlitePool,
    server_id: &str,
    group_id: &str,
) -> AppResult<TransferPolicyGroupDto> {
    let row = sqlx::query!(
        r#"
        SELECT id, server_id, name, description, zone_role,
               allow_axfr_from_json, master_tsig_key_ids_json, also_notify_json,
               ixfr_enabled, slave_tsig_key_id, axfr_source,
               created_at, updated_at
        FROM transfer_policy_groups
        WHERE id = ?1 AND server_id = ?2
        "#,
        group_id,
        server_id
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| AppError::NotFound("Transfer policy group not found.".to_string()))?;

    let zone_rows = sqlx::query!(
        r#"
        SELECT zone_id
        FROM transfer_policy_group_zones
        WHERE group_id = ?1
        ORDER BY zone_id ASC
        "#,
        group_id
    )
    .fetch_all(pool)
    .await?;

    Ok(TransferPolicyGroupDto {
        id: row.id,
        server_id: row.server_id,
        name: row.name,
        description: row.description,
        zone_role: row.zone_role,
        allow_axfr_from: parse_json_vec(&row.allow_axfr_from_json),
        master_tsig_key_ids: parse_json_vec(&row.master_tsig_key_ids_json),
        also_notify: parse_json_vec(&row.also_notify_json),
        ixfr_enabled: row.ixfr_enabled,
        slave_tsig_key_id: row.slave_tsig_key_id,
        axfr_source: row.axfr_source,
        zone_ids: zone_rows.into_iter().map(|r| r.zone_id).collect(),
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

async fn apply_group_policy_to_zone(
    client: &PdnsClient,
    group: &TransferPolicyGroupDto,
    zone_id: &str,
) -> AppResult<()> {
    if group.zone_role == "secondary" {
        let ixfr_meta = if group.ixfr_enabled {
            vec!["1".to_string()]
        } else {
            vec![]
        };
        let src_meta = if group.axfr_source.trim().is_empty() {
            vec![]
        } else {
            vec![group.axfr_source.trim().to_string()]
        };
        let slave_keys = if group.slave_tsig_key_id.trim().is_empty() {
            vec![]
        } else {
            vec![group.slave_tsig_key_id.trim().to_string()]
        };

        client.set_metadata(zone_id, "IXFR", ixfr_meta).await?;
        client.set_metadata(zone_id, "AXFR-SOURCE", src_meta).await?;
        client
            .update_zone(
                zone_id,
                &UpdateZoneRequest {
                    slave_tsig_key_ids: Some(slave_keys),
                    ..Default::default()
                },
            )
            .await?;
    } else {
        client
            .set_metadata(zone_id, "ALLOW-AXFR-FROM", group.allow_axfr_from.clone())
            .await?;
        client
            .set_metadata(zone_id, "ALSO-NOTIFY", group.also_notify.clone())
            .await?;
        client
            .update_zone(
                zone_id,
                &UpdateZoneRequest {
                    master_tsig_key_ids: Some(group.master_tsig_key_ids.clone()),
                    ..Default::default()
                },
            )
            .await?;
    }
    Ok(())
}

async fn apply_group_to_target_zones(
    client: &PdnsClient,
    group: &TransferPolicyGroupDto,
    target_zones: &[String],
) -> TransferPolicyApplyResult {
    let mut results = Vec::with_capacity(target_zones.len());
    let mut succeeded = 0usize;
    let mut failed = 0usize;

    for zone_id in target_zones {
        match apply_group_policy_to_zone(client, group, zone_id).await {
            Ok(()) => {
                succeeded += 1;
                results.push(ZoneApplyOutcome {
                    zone_id: zone_id.clone(),
                    ok: true,
                    error: None,
                });
            }
            Err(err) => {
                failed += 1;
                results.push(ZoneApplyOutcome {
                    zone_id: zone_id.clone(),
                    ok: false,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    TransferPolicyApplyResult {
        group_id: group.id.clone(),
        group_name: group.name.clone(),
        total: target_zones.len(),
        succeeded,
        failed,
        results,
    }
}

fn policy_json(group: &TransferPolicyGroupDto) -> serde_json::Value {
    serde_json::json!({
        "zone_role": group.zone_role,
        "allow_axfr_from": group.allow_axfr_from,
        "master_tsig_key_ids": group.master_tsig_key_ids,
        "also_notify": group.also_notify,
        "ixfr_enabled": group.ixfr_enabled,
        "slave_tsig_key_id": group.slave_tsig_key_id,
        "axfr_source": group.axfr_source,
    })
}

/// Applies the group and records the audit event in a task of its own: a client that
/// disconnects mid-apply drops the handler, and must not drop the audit event with it.
async fn apply_and_audit(
    state: &AppState,
    auth: &AuthenticatedUser,
    client: PdnsClient,
    group: TransferPolicyGroupDto,
    targets: Vec<String>,
) -> AppResult<TransferPolicyApplyResult> {
    let pool = state.pool.clone();
    let auth = auth.clone();
    tokio::spawn(async move {
        let apply_res = apply_group_to_target_zones(&client, &group, &targets).await;
        audit::record_event(
            &pool,
            Some(&auth.user.id),
            Some(&auth.user.username),
            "transfer_policy_group_applied",
            if apply_res.failed == 0 {
                "success"
            } else {
                "failure"
            },
            &auth.ip_address,
            &auth.user_agent,
            Some(&group.name),
            Some(serde_json::json!({
                "server_id": group.server_id,
                "group_id": group.id,
                "policy": policy_json(&group),
                "total": apply_res.total,
                "succeeded": apply_res.succeeded,
                "failed": apply_res.failed,
                "zones": targets
            })),
        )
        .await;
        apply_res
    })
    .await
    .map_err(|e| AppError::Internal(e.into()))
}

pub async fn list_transfer_policy_groups(
    State(state): State<AppState>,
    _auth: AuthenticatedUser,
    Path(server_id): Path<String>,
) -> AppResult<Json<Vec<TransferPolicyGroupDto>>> {
    // Validate server exists
    let _ = resolve_pdns_client(&state, &server_id).await?;

    let rows = sqlx::query!(
        r#"
        SELECT id, server_id, name, description, zone_role,
               allow_axfr_from_json, master_tsig_key_ids_json, also_notify_json,
               ixfr_enabled, slave_tsig_key_id, axfr_source,
               created_at, updated_at
        FROM transfer_policy_groups
        WHERE server_id = ?1
        ORDER BY name ASC
        "#,
        server_id
    )
    .fetch_all(&state.pool)
    .await?;

    let zone_rows = sqlx::query!(
        r#"
        SELECT z.group_id, z.zone_id
        FROM transfer_policy_group_zones z
        INNER JOIN transfer_policy_groups g ON g.id = z.group_id
        WHERE g.server_id = ?1
        ORDER BY z.zone_id ASC
        "#,
        server_id
    )
    .fetch_all(&state.pool)
    .await?;

    let mut zone_map: HashMap<String, Vec<String>> = HashMap::new();
    for zr in zone_rows {
        zone_map.entry(zr.group_id).or_default().push(zr.zone_id);
    }

    let groups = rows
        .into_iter()
        .map(|row| {
            let zone_ids = zone_map.remove(&row.id).unwrap_or_default();
            TransferPolicyGroupDto {
                id: row.id,
                server_id: row.server_id,
                name: row.name,
                description: row.description,
                zone_role: row.zone_role,
                allow_axfr_from: parse_json_vec(&row.allow_axfr_from_json),
                master_tsig_key_ids: parse_json_vec(&row.master_tsig_key_ids_json),
                also_notify: parse_json_vec(&row.also_notify_json),
                ixfr_enabled: row.ixfr_enabled,
                slave_tsig_key_id: row.slave_tsig_key_id,
                axfr_source: row.axfr_source,
                zone_ids,
                created_at: row.created_at,
                updated_at: row.updated_at,
            }
        })
        .collect();

    Ok(Json(groups))
}

pub async fn create_transfer_policy_group(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(server_id): Path<String>,
    Json(req): Json<UpsertTransferPolicyGroupRequest>,
) -> AppResult<Json<TransferPolicyGroupMutationResponse>> {
    auth.require_role_at_least("operator")?;
    check_request_size(&req)?;
    let (_, client) = resolve_pdns_client(&state, &server_id).await?;

    let name = req.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(AppError::BadRequest(
            "グループ名は 1〜80 文字で入力してください。".to_string(),
        ));
    }

    let zone_role = req.zone_role.trim().to_ascii_lowercase();
    if zone_role != "primary" && zone_role != "secondary" {
        return Err(AppError::BadRequest(
            "zone_role must be 'primary' or 'secondary'.".to_string(),
        ));
    }

    let existing = sqlx::query!(
        "SELECT id FROM transfer_policy_groups WHERE server_id = ?1 AND name = ?2",
        server_id,
        name
    )
    .fetch_optional(&state.pool)
    .await?;
    if existing.is_some() {
        return Err(AppError::Conflict(format!(
            "グループ名 '{}' はすでに存在します。",
            name
        )));
    }

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let description = req.description.trim().to_string();
    let allow_axfr_from = clean_list(req.allow_axfr_from);
    let master_tsig_key_ids = clean_list(req.master_tsig_key_ids);
    let also_notify = clean_list(req.also_notify);
    let slave_tsig_key_id = req.slave_tsig_key_id.trim().to_string();
    let axfr_source = req.axfr_source.trim().to_string();
    let zone_ids = clean_zone_ids(req.zone_ids);

    let allow_json = serde_json::to_string(&allow_axfr_from).unwrap_or_else(|_| "[]".to_string());
    let master_tsig_json =
        serde_json::to_string(&master_tsig_key_ids).unwrap_or_else(|_| "[]".to_string());
    let also_notify_json =
        serde_json::to_string(&also_notify).unwrap_or_else(|_| "[]".to_string());

    let mut tx = state.pool.begin().await?;
    sqlx::query!(
        r#"
        INSERT INTO transfer_policy_groups (
            id, server_id, name, description, zone_role,
            allow_axfr_from_json, master_tsig_key_ids_json, also_notify_json,
            ixfr_enabled, slave_tsig_key_id, axfr_source,
            created_at, updated_at
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
        "#,
        id,
        server_id,
        name,
        description,
        zone_role,
        allow_json,
        master_tsig_json,
        also_notify_json,
        req.ixfr_enabled,
        slave_tsig_key_id,
        axfr_source,
        now,
        now
    )
    .execute(&mut *tx)
    .await?;

    for z in &zone_ids {
        sqlx::query!(
            r#"
            INSERT OR IGNORE INTO transfer_policy_group_zones (group_id, zone_id, added_at)
            VALUES (?1, ?2, ?3)
            "#,
            id,
            z,
            now
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let group = load_group_by_id(&state.pool, &server_id, &id).await?;

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "transfer_policy_group_created",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        Some(&group.name),
        Some(serde_json::json!({
            "server_id": server_id,
            "group_id": group.id,
            "policy": policy_json(&group),
            "zone_count": group.zone_ids.len()
        })),
    )
    .await;

    let apply_result = if req.apply_immediately && !group.zone_ids.is_empty() {
        let targets = group.zone_ids.clone();
        Some(apply_and_audit(&state, &auth, client, group.clone(), targets).await?)
    } else {
        None
    };

    Ok(Json(TransferPolicyGroupMutationResponse {
        group,
        apply_result,
    }))
}

pub async fn update_transfer_policy_group(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path((server_id, group_id)): Path<(String, String)>,
    Json(req): Json<UpsertTransferPolicyGroupRequest>,
) -> AppResult<Json<TransferPolicyGroupMutationResponse>> {
    auth.require_role_at_least("operator")?;
    check_request_size(&req)?;
    let (_, client) = resolve_pdns_client(&state, &server_id).await?;

    // Verify group exists
    let _ = load_group_by_id(&state.pool, &server_id, &group_id).await?;

    let name = req.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(AppError::BadRequest(
            "グループ名は 1〜80 文字で入力してください。".to_string(),
        ));
    }

    let zone_role = req.zone_role.trim().to_ascii_lowercase();
    if zone_role != "primary" && zone_role != "secondary" {
        return Err(AppError::BadRequest(
            "zone_role must be 'primary' or 'secondary'.".to_string(),
        ));
    }

    let dup = sqlx::query!(
        "SELECT id FROM transfer_policy_groups WHERE server_id = ?1 AND name = ?2 AND id != ?3",
        server_id,
        name,
        group_id
    )
    .fetch_optional(&state.pool)
    .await?;
    if dup.is_some() {
        return Err(AppError::Conflict(format!(
            "グループ名 '{}' はすでに別のグループで使用されています。",
            name
        )));
    }

    let now = Utc::now().to_rfc3339();
    let description = req.description.trim().to_string();
    let allow_axfr_from = clean_list(req.allow_axfr_from);
    let master_tsig_key_ids = clean_list(req.master_tsig_key_ids);
    let also_notify = clean_list(req.also_notify);
    let slave_tsig_key_id = req.slave_tsig_key_id.trim().to_string();
    let axfr_source = req.axfr_source.trim().to_string();
    let zone_ids = clean_zone_ids(req.zone_ids);

    let allow_json = serde_json::to_string(&allow_axfr_from).unwrap_or_else(|_| "[]".to_string());
    let master_tsig_json =
        serde_json::to_string(&master_tsig_key_ids).unwrap_or_else(|_| "[]".to_string());
    let also_notify_json =
        serde_json::to_string(&also_notify).unwrap_or_else(|_| "[]".to_string());

    let mut tx = state.pool.begin().await?;
    sqlx::query!(
        r#"
        UPDATE transfer_policy_groups
        SET name = ?1,
            description = ?2,
            zone_role = ?3,
            allow_axfr_from_json = ?4,
            master_tsig_key_ids_json = ?5,
            also_notify_json = ?6,
            ixfr_enabled = ?7,
            slave_tsig_key_id = ?8,
            axfr_source = ?9,
            updated_at = ?10
        WHERE id = ?11 AND server_id = ?12
        "#,
        name,
        description,
        zone_role,
        allow_json,
        master_tsig_json,
        also_notify_json,
        req.ixfr_enabled,
        slave_tsig_key_id,
        axfr_source,
        now,
        group_id,
        server_id
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        "DELETE FROM transfer_policy_group_zones WHERE group_id = ?1",
        group_id
    )
    .execute(&mut *tx)
    .await?;

    for z in &zone_ids {
        sqlx::query!(
            r#"
            INSERT OR IGNORE INTO transfer_policy_group_zones (group_id, zone_id, added_at)
            VALUES (?1, ?2, ?3)
            "#,
            group_id,
            z,
            now
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    let group = load_group_by_id(&state.pool, &server_id, &group_id).await?;

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "transfer_policy_group_updated",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        Some(&group.name),
        Some(serde_json::json!({
            "server_id": server_id,
            "group_id": group.id,
            "policy": policy_json(&group),
            "zone_count": group.zone_ids.len()
        })),
    )
    .await;

    let apply_result = if req.apply_immediately && !group.zone_ids.is_empty() {
        let targets = group.zone_ids.clone();
        Some(apply_and_audit(&state, &auth, client, group.clone(), targets).await?)
    } else {
        None
    };

    Ok(Json(TransferPolicyGroupMutationResponse {
        group,
        apply_result,
    }))
}

pub async fn delete_transfer_policy_group(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path((server_id, group_id)): Path<(String, String)>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role_at_least("operator")?;
    let group = load_group_by_id(&state.pool, &server_id, &group_id).await?;

    sqlx::query!(
        "DELETE FROM transfer_policy_groups WHERE id = ?1 AND server_id = ?2",
        group_id,
        server_id
    )
    .execute(&state.pool)
    .await?;

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "transfer_policy_group_deleted",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        Some(&group.name),
        Some(serde_json::json!({ "server_id": server_id, "group_id": group_id })),
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn apply_transfer_policy_group(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path((server_id, group_id)): Path<(String, String)>,
    body: Option<Json<ApplyTransferPolicyGroupRequest>>,
) -> AppResult<Json<TransferPolicyApplyResult>> {
    auth.require_role_at_least("operator")?;
    let (_, client) = resolve_pdns_client(&state, &server_id).await?;
    let mut group = load_group_by_id(&state.pool, &server_id, &group_id).await?;

    let req = body.map(|b| b.0).unwrap_or_default();
    check_zone_ids(&req.zone_ids)?;
    let requested_zones = clean_zone_ids(req.zone_ids);

    if req.add_to_group && !requested_zones.is_empty() {
        let members: BTreeSet<&String> = group.zone_ids.iter().chain(&requested_zones).collect();
        if members.len() > MAX_GROUP_ZONES {
            return Err(AppError::BadRequest(format!(
                "A group accepts at most {MAX_GROUP_ZONES} zones."
            )));
        }
        let now = Utc::now().to_rfc3339();
        for z in &requested_zones {
            sqlx::query!(
                r#"
                INSERT OR IGNORE INTO transfer_policy_group_zones (group_id, zone_id, added_at)
                VALUES (?1, ?2, ?3)
                "#,
                group_id,
                z,
                now
            )
            .execute(&state.pool)
            .await?;
        }
        group = load_group_by_id(&state.pool, &server_id, &group_id).await?;
    }

    let targets = if requested_zones.is_empty() {
        group.zone_ids.clone()
    } else {
        requested_zones
    };

    if targets.is_empty() {
        return Err(AppError::BadRequest(
            "適用対象のゾーンがありません。グループにゾーンを 1 件以上追加してください。".to_string(),
        ));
    }

    let apply_res = apply_and_audit(&state, &auth, client, group, targets).await?;

    Ok(Json(apply_res))
}

pub async fn remove_zone_from_transfer_policy_group(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path((server_id, group_id, zone_id)): Path<(String, String, String)>,
) -> AppResult<Json<serde_json::Value>> {
    auth.require_role_at_least("operator")?;
    let group = load_group_by_id(&state.pool, &server_id, &group_id).await?;
    let norm = normalize_zone_id(&zone_id);

    let removed = sqlx::query!(
        "DELETE FROM transfer_policy_group_zones WHERE group_id = ?1 AND (zone_id = ?2 OR zone_id = ?3)",
        group_id,
        zone_id,
        norm
    )
    .execute(&state.pool)
    .await?
    .rows_affected();
    if removed == 0 {
        return Ok(Json(serde_json::json!({ "ok": true })));
    }

    audit::record_event(
        &state.pool,
        Some(&auth.user.id),
        Some(&auth.user.username),
        "transfer_policy_group_zone_removed",
        "success",
        &auth.ip_address,
        &auth.user_agent,
        Some(&group.name),
        Some(serde_json::json!({ "server_id": server_id, "group_id": group_id, "zone_id": norm })),
    )
    .await;

    Ok(Json(serde_json::json!({ "ok": true })))
}

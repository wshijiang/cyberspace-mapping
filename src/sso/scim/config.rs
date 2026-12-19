use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use deadpool_postgres::{GenericClient, Pool};
use openssl::{memcmp, rand::rand_bytes, sha::sha256};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::super::{Actor, lifecycle, optional_text};
use crate::audit::{self, AuditContext};
use crate::login_allowlist::{
    IpGroup, LoginIpPolicy, MAX_EFFECTIVE_ENTRIES, MAX_LOGIN_ALLOWLIST_ENTRIES,
    MAX_LOGIN_IP_GROUPS, display_login_allowlist, normalize_login_allowlist,
};
use crate::open_api::{ApiError, Result};

const TOKEN_PREFIX: &str = "nm_scim_";
const CONFIGURATION_RESOURCE: &str = "sso_scim";

pub(super) struct ScimSettings {
    pub enabled: bool,
    pub allow_profile_sync: bool,
    pub ip_policy: LoginIpPolicy,
    pub token_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::sso) struct UpdateInput {
    pub enabled: bool,
    pub allow_profile_sync: bool,
    #[serde(default)]
    pub ip_allowlist: Vec<String>,
    #[serde(default)]
    pub ip_group_ids: Vec<Uuid>,
    #[serde(default)]
    pub change_reason: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::sso) struct ReasonInput {
    #[serde(default)]
    pub change_reason: String,
}

pub(super) async fn load(client: &impl GenericClient) -> Result<ScimSettings> {
    let row = client
        .query_one(
            "SELECT s.enabled, s.allow_profile_sync, s.ip_allowlist, s.ip_group_ids, s.token_hash,
                    (SELECT COALESCE(
                         jsonb_agg(jsonb_build_object('id', g.id, 'name', g.name, 'values', g.entries) ORDER BY g.id),
                         '[]'::jsonb
                     )
                     FROM user_config_group g
                     JOIN users owner ON owner.id = g.owner_id
                     WHERE g.id = ANY(s.ip_group_ids) AND g.kind = 'ip' AND owner.role = 1
                    ) AS ip_groups
             FROM sso_scim_settings s WHERE s.singleton",
            &[],
        )
        .await?;
    let groups: Vec<IpGroup> =
        serde_json::from_value(row.get("ip_groups")).map_err(|_| ApiError::unavailable())?;
    Ok(ScimSettings {
        enabled: row.get("enabled"),
        allow_profile_sync: row.get("allow_profile_sync"),
        ip_policy: LoginIpPolicy {
            entries: row.get("ip_allowlist"),
            group_ids: row.get("ip_group_ids"),
            groups,
        },
        token_hash: row.get("token_hash"),
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub(super) fn hash_token(token: &str) -> String {
    hex_encode(&sha256(token.as_bytes()))
}

pub(super) fn verify_token(expected_hash: Option<&str>, candidate: &str) -> bool {
    let Some(expected) = expected_hash else {
        return false;
    };
    if !candidate.starts_with(TOKEN_PREFIX) || candidate.len() != TOKEN_PREFIX.len() + 64 {
        return false;
    }
    if !candidate[TOKEN_PREFIX.len()..]
        .bytes()
        .all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    let actual = hash_token(candidate);
    expected.len() == actual.len() && memcmp::eq(expected.as_bytes(), actual.as_bytes())
}

fn generate_token() -> Result<(String, String, String)> {
    let mut bytes = [0u8; 32];
    rand_bytes(&mut bytes).map_err(|_| ApiError::unavailable())?;
    let token = format!("{TOKEN_PREFIX}{}", hex_encode(&bytes));
    let prefix = token[..16].to_owned();
    let hash = hash_token(&token);
    Ok((token, prefix, hash))
}

pub(in crate::sso) async fn read(pool: &Pool) -> Result<Value> {
    let client = pool.get().await?;
    let row = client
        .query_one(
            "SELECT s.enabled, s.allow_profile_sync, s.ip_allowlist, s.ip_group_ids,
                    (SELECT COALESCE(
                         jsonb_agg(jsonb_build_object('id', g.id, 'name', g.name, 'values', g.entries) ORDER BY g.id),
                         '[]'::jsonb
                     )
                     FROM user_config_group g
                     JOIN users owner ON owner.id = g.owner_id
                     WHERE g.id = ANY(s.ip_group_ids) AND g.kind = 'ip' AND owner.role = 1
                    ) AS ip_groups,
                    s.token_hash IS NOT NULL AS has_token,
                    s.token_prefix, s.token_created_at, s.token_last_used_at,
                    a.active_revision IS NOT NULL AS sso_active
             FROM sso_scim_settings s CROSS JOIN sso_activation a
             WHERE s.singleton AND a.singleton",
            &[],
        )
        .await?;
    let groups: Vec<IpGroup> =
        serde_json::from_value(row.get("ip_groups")).map_err(|_| ApiError::unavailable())?;
    let ip_policy = LoginIpPolicy {
        entries: row.get("ip_allowlist"),
        group_ids: row.get("ip_group_ids"),
        groups,
    };
    let ip_groups = ip_policy
        .group_ids
        .iter()
        .map(|id| {
            let group = ip_policy.groups.iter().find(|group| group.id == *id);
            json!({
                "id": id,
                "name": group.map(|group| group.name.as_str()).unwrap_or(""),
                "available": group.is_some_and(|group| !group.values.is_empty()),
                "item_count": group.map(|group| group.values.len()).unwrap_or(0),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "enabled": row.get::<_, bool>("enabled"),
        "allow_profile_sync": row.get::<_, bool>("allow_profile_sync"),
        "ip_allowlist": display_login_allowlist(&ip_policy.entries),
        "ip_group_ids": ip_policy.group_ids,
        "ip_groups": ip_groups,
        "ip_allowlist_valid": ip_policy.effective().is_ok(),
        "has_token": row.get::<_, bool>("has_token"),
        "token_prefix": row.get::<_, Option<String>>("token_prefix"),
        "token_created_at": row.get::<_, Option<DateTime<Utc>>>("token_created_at"),
        "token_last_used_at": row.get::<_, Option<DateTime<Utc>>>("token_last_used_at"),
        "endpoint_path": super::BASE_PATH,
        "sso_active": row.get::<_, bool>("sso_active"),
        "max_ip_allowlist_entries": MAX_LOGIN_ALLOWLIST_ENTRIES,
        "max_ip_groups": MAX_LOGIN_IP_GROUPS,
        "max_effective_ip_allowlist_entries": MAX_EFFECTIVE_ENTRIES,
    }))
}

pub(in crate::sso) async fn update(
    pool: &Pool,
    input: UpdateInput,
    caller: Actor<'_>,
    context: &AuditContext,
) -> Result<Value> {
    if !optional_text(&input.change_reason, 500) {
        return Err(ApiError::bad("变更原因最多 500 字节"));
    }
    let ip_allowlist =
        normalize_login_allowlist(&input.ip_allowlist).map_err(|e| ApiError::bad(e.to_string()))?;
    let group_ids: Vec<Uuid> = input
        .ip_group_ids
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if group_ids.len() > MAX_LOGIN_IP_GROUPS {
        return Err(ApiError::bad("白名单最多允许 50 个 IP 组"));
    }
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let (user_id, mut event) = lifecycle::actor(&tx, caller, "config.sso.scim.update").await?;
    let current = tx
        .query_one(
            "SELECT token_hash, ip_group_ids FROM sso_scim_settings WHERE singleton FOR UPDATE",
            &[],
        )
        .await?;
    let token_hash: Option<String> = current.get("token_hash");
    let old_group_ids: Vec<Uuid> = current.get("ip_group_ids");
    if input.enabled && token_hash.is_none() {
        return Err(ApiError::bad("启用 SCIM v2 前请先生成访问令牌"));
    }
    let group_rows = if group_ids.is_empty() {
        Vec::new()
    } else {
        match caller {
            Actor::Admin(user, _) => {
                tx.query(
                    "SELECT g.id, g.name, g.entries
                     FROM user_config_group g
                     JOIN users owner ON owner.id = g.owner_id
                     WHERE g.id = ANY($1) AND g.kind = 'ip'
                       AND (g.owner_id = $2 OR (g.id = ANY($3) AND owner.role = 1))
                     ORDER BY g.id FOR SHARE",
                    &[&group_ids, &user.id, &old_group_ids],
                )
                .await?
            }
            Actor::Cli => {
                tx.query(
                    "SELECT g.id, g.name, g.entries
                     FROM user_config_group g
                     JOIN users owner ON owner.id = g.owner_id
                     WHERE g.id = ANY($1) AND g.kind = 'ip' AND owner.role = 1
                     ORDER BY g.id FOR SHARE",
                    &[&group_ids],
                )
                .await?
            }
        }
    };
    let groups = group_rows
        .into_iter()
        .map(|row| {
            Ok(IpGroup {
                id: row.get("id"),
                name: row.get("name"),
                values: serde_json::from_value(row.get("entries"))
                    .map_err(|_| ApiError::unavailable())?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let ip_policy = LoginIpPolicy {
        entries: ip_allowlist,
        group_ids,
        groups,
    };
    ip_policy
        .effective()
        .map_err(|e| ApiError::bad(e.to_string()))?;
    tx.execute(
        "UPDATE sso_scim_settings
         SET enabled=$1, allow_profile_sync=$2, ip_allowlist=$3, ip_group_ids=$4,
             updated_at=NOW(), updated_by_user_id=$5
         WHERE singleton",
        &[
            &input.enabled,
            &input.allow_profile_sync,
            &ip_policy.entries,
            &ip_policy.group_ids,
            &user_id,
        ],
    )
    .await?;
    event = event.resource("configuration", CONFIGURATION_RESOURCE);
    event.metadata = json!({
        "enabled": input.enabled,
        "allow_profile_sync": input.allow_profile_sync,
        "ip_allowlist_count": ip_policy.entries.len(),
        "ip_group_count": ip_policy.group_ids.len(),
        "change_reason": input.change_reason,
    });
    audit::write(&tx, context, &event).await?;
    tx.commit().await?;
    drop(client);
    read(pool).await
}

pub(in crate::sso) async fn rotate_token(
    pool: &Pool,
    change_reason: &str,
    caller: Actor<'_>,
    context: &AuditContext,
) -> Result<Value> {
    if !optional_text(change_reason, 500) {
        return Err(ApiError::bad("变更原因最多 500 字节"));
    }
    let (token, prefix, hash) = generate_token()?;
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let (user_id, mut event) =
        lifecycle::actor(&tx, caller, "config.sso.scim.token_rotate").await?;
    tx.query_one(
        "SELECT singleton FROM sso_scim_settings WHERE singleton FOR UPDATE",
        &[],
    )
    .await?;
    tx.execute(
        "UPDATE sso_scim_settings
         SET token_hash=$1, token_prefix=$2, token_created_at=NOW(), token_last_used_at=NULL,
             updated_at=NOW(), updated_by_user_id=$3
         WHERE singleton",
        &[&hash, &prefix, &user_id],
    )
    .await?;
    event = event.resource("configuration", CONFIGURATION_RESOURCE);
    event.metadata = json!({
        "token_prefix": prefix,
        "change_reason": change_reason,
    });
    audit::write(&tx, context, &event).await?;
    tx.commit().await?;
    drop(client);
    let scim = read(pool).await?;
    Ok(json!({
        "token": token,
        "scim": scim,
    }))
}

pub(in crate::sso) async fn revoke_token(
    pool: &Pool,
    change_reason: &str,
    caller: Actor<'_>,
    context: &AuditContext,
) -> Result<Value> {
    if !optional_text(change_reason, 500) {
        return Err(ApiError::bad("变更原因最多 500 字节"));
    }
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let (user_id, mut event) =
        lifecycle::actor(&tx, caller, "config.sso.scim.token_revoke").await?;
    tx.query_one(
        "SELECT singleton FROM sso_scim_settings WHERE singleton FOR UPDATE",
        &[],
    )
    .await?;
    tx.execute(
        "UPDATE sso_scim_settings
         SET token_hash=NULL, token_prefix=NULL, token_created_at=NULL, token_last_used_at=NULL,
             enabled=FALSE, updated_at=NOW(), updated_by_user_id=$1
         WHERE singleton",
        &[&user_id],
    )
    .await?;
    event = event.resource("configuration", CONFIGURATION_RESOURCE);
    event.metadata = json!({
        "change_reason": change_reason,
    });
    audit::write(&tx, context, &event).await?;
    tx.commit().await?;
    drop(client);
    read(pool).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_generation_and_verification_are_strict() {
        let (token, prefix, hash) = generate_token().unwrap();
        assert!(token.starts_with(TOKEN_PREFIX));
        assert_eq!(token.len(), TOKEN_PREFIX.len() + 64);
        assert_eq!(prefix, &token[..16]);
        assert!(verify_token(Some(&hash), &token));
        assert!(!verify_token(Some(&hash), "wrong"));
        assert!(!verify_token(None, &token));
        let mut tampered = token.clone();
        let last = if tampered.ends_with('0') { '1' } else { '0' };
        tampered.pop();
        tampered.push(last);
        assert!(!verify_token(Some(&hash), &tampered));
    }
}

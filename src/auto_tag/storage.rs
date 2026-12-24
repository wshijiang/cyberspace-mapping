use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use deadpool_postgres::{GenericClient, Pool};
use serde_json::{Value, json};

use super::matcher::{
    AutoTagTarget, CompiledPolicy, MatchKind, RuleSpec, cached_policy_if_fresh, parse_options,
    update_cache,
};

pub(crate) async fn load_policy<C: GenericClient + Sync>(
    client: &C,
) -> Result<Arc<CompiledPolicy>, tokio_postgres::Error> {
    if let Some(cached) = cached_policy_if_fresh() {
        return Ok(cached);
    }
    let rows = client
        .query(
            "SELECT r.id, r.name, r.enabled, r.priority, r.match_kind, r.match_values, \
                    r.options, r.tag_id, t.name AS tag_name, t.kind AS tag_kind, r.ttl_months \
             FROM asset_tag_rule r \
             JOIN asset_tag t ON t.id = r.tag_id AND t.is_active \
             JOIN asset_tag_category c ON c.id = t.category_id AND c.is_active \
             WHERE r.enabled \
             ORDER BY r.priority ASC, r.id ASC;",
            &[],
        )
        .await?;
    let specs = rows
        .into_iter()
        .filter_map(|row| {
            let kind_str: String = row.get("match_kind");
            let match_kind = MatchKind::parse(&kind_str).ok()?;
            let raw_values: Value = row.get("match_values");
            let match_values =
                serde_json::from_value::<Vec<String>>(raw_values).unwrap_or_default();
            let options = parse_options(row.try_get::<_, Value>("options").ok());
            Some(RuleSpec {
                id: row.get("id"),
                name: row.get("name"),
                enabled: row.get("enabled"),
                priority: row.get("priority"),
                match_kind,
                match_values,
                options,
                tag_id: row.get("tag_id"),
                tag_name: row.get("tag_name"),
                tag_kind: row.get("tag_kind"),
                ttl_months: row.get("ttl_months"),
            })
        })
        .collect::<Vec<_>>();
    let compiled = Arc::new(CompiledPolicy::compile(&specs));
    update_cache(Arc::clone(&compiled));
    Ok(compiled)
}

pub(crate) async fn load_policy_from_pool(pool: &Pool) -> Result<Arc<CompiledPolicy>, String> {
    if let Some(cached) = cached_policy_if_fresh() {
        return Ok(cached);
    }
    let connection = pool.get().await.map_err(|e| e.to_string())?;
    load_policy(&connection).await.map_err(|e| e.to_string())
}

/// Applies compiled auto-tag rules to a batch of scan observations inside the
/// current ingest transaction (before `load_asset_tags` reads them for ES).
/// Returns the number of upserted tag assignments.
pub(crate) async fn apply_for_observations<C: GenericClient + Sync>(
    client: &C,
    targets: &[AutoTagTarget],
) -> Result<u64, tokio_postgres::Error> {
    apply_targets(client, targets, false).await
}

/// Applies compiled auto-tag rules to newly resolved DNS `(ip, domains)` pairs
/// and enqueues affected IPs in `search_index_outbox` for ES projection.
pub(crate) async fn apply_for_dns_resolutions<C: GenericClient + Sync>(
    client: &C,
    targets: &[AutoTagTarget],
) -> Result<u64, tokio_postgres::Error> {
    apply_targets(client, targets, true).await
}

async fn apply_targets<C: GenericClient + Sync>(
    client: &C,
    targets: &[AutoTagTarget],
    enqueue_outbox: bool,
) -> Result<u64, tokio_postgres::Error> {
    if targets.is_empty() {
        return Ok(0);
    }
    let policy = load_policy(client).await?;
    if policy.is_empty() {
        return Ok(0);
    }

    // Deduplicate matched (ip, tag_id) pairs across the batch, keeping the highest priority match.
    let mut assignments: HashMap<(IpAddr, i64), (i64, i32, String)> = HashMap::new();
    for target in targets {
        for matched in policy.evaluate(target) {
            assignments.entry((target.ip, matched.tag_id)).or_insert((
                matched.rule_id,
                matched.ttl_months,
                matched.tag_kind,
            ));
        }
    }
    if assignments.is_empty() {
        return Ok(0);
    }

    let rows = assignments
        .into_iter()
        .map(|((ip, tag_id), (rule_id, ttl_months, tag_kind))| {
            json!({
                "ip": ip.to_string(),
                "tag_id": tag_id,
                "rule_id": rule_id,
                "ttl_months": ttl_months,
                "tag_kind": tag_kind,
            })
        })
        .collect::<Vec<_>>();
    let payload = json!(rows);

    let sql = if enqueue_outbox {
        r#"
WITH candidates AS (
    SELECT ip::INET AS ip_address, tag_id, rule_id, ttl_months, tag_kind
    FROM jsonb_to_recordset($1) AS b(ip TEXT, tag_id BIGINT, rule_id BIGINT, ttl_months INT, tag_kind TEXT)
),
eligible AS (
    SELECT c.ip_address, c.tag_id, c.rule_id, c.ttl_months
    FROM candidates c
    WHERE NOT (
        c.tag_kind IN ('malicious', 'benign')
        AND EXISTS (
            SELECT 1
            FROM asset_ip_tag existing
            JOIN asset_tag t ON t.id = existing.tag_id AND t.is_active
            WHERE existing.ip_address = c.ip_address
              AND t.kind = CASE WHEN c.tag_kind = 'malicious' THEN 'benign' ELSE 'malicious' END
        )
    )
    AND (
        EXISTS (
            SELECT 1 FROM asset_ip_tag cur
            WHERE cur.ip_address = c.ip_address AND cur.tag_id = c.tag_id
        )
        OR (
            SELECT COUNT(*)
            FROM asset_ip_tag cur
            JOIN asset_tag t ON t.id = cur.tag_id AND t.is_active
            WHERE cur.ip_address = c.ip_address
        ) < 20
    )
),
upserted AS (
    INSERT INTO asset_ip_tag (ip_address, tag_id, assigned_by, assigned_at, expires_at, source, rule_id)
    SELECT e.ip_address, e.tag_id, NULL, NOW(),
           CASE WHEN e.ttl_months > 0 THEN NOW() + make_interval(months => e.ttl_months) ELSE NULL END,
           'policy_rule', e.rule_id
    FROM eligible e
    ON CONFLICT (ip_address, tag_id) DO UPDATE
    SET assigned_at = NOW(),
        expires_at = CASE
            WHEN EXCLUDED.expires_at IS NULL THEN NULL
            WHEN asset_ip_tag.expires_at IS NULL THEN NULL
            ELSE GREATEST(asset_ip_tag.expires_at, EXCLUDED.expires_at)
        END,
        source = 'policy_rule',
        rule_id = EXCLUDED.rule_id
    WHERE asset_ip_tag.source <> 'manual'
    RETURNING ip_address
)
INSERT INTO search_index_outbox (event_kind, aggregate_key, payload)
SELECT DISTINCT 'ip', host(u.ip_address), JSONB_BUILD_OBJECT('ip', host(u.ip_address))
FROM upserted u
WHERE NOT EXISTS (
    SELECT 1 FROM search_index_outbox o
    WHERE o.event_kind = 'ip'
      AND o.aggregate_key = host(u.ip_address)
      AND o.processed_at IS NULL
)
"#
    } else {
        r#"
WITH candidates AS (
    SELECT ip::INET AS ip_address, tag_id, rule_id, ttl_months, tag_kind
    FROM jsonb_to_recordset($1) AS b(ip TEXT, tag_id BIGINT, rule_id BIGINT, ttl_months INT, tag_kind TEXT)
),
eligible AS (
    SELECT c.ip_address, c.tag_id, c.rule_id, c.ttl_months
    FROM candidates c
    WHERE NOT (
        c.tag_kind IN ('malicious', 'benign')
        AND EXISTS (
            SELECT 1
            FROM asset_ip_tag existing
            JOIN asset_tag t ON t.id = existing.tag_id AND t.is_active
            WHERE existing.ip_address = c.ip_address
              AND t.kind = CASE WHEN c.tag_kind = 'malicious' THEN 'benign' ELSE 'malicious' END
        )
    )
    AND (
        EXISTS (
            SELECT 1 FROM asset_ip_tag cur
            WHERE cur.ip_address = c.ip_address AND cur.tag_id = c.tag_id
        )
        OR (
            SELECT COUNT(*)
            FROM asset_ip_tag cur
            JOIN asset_tag t ON t.id = cur.tag_id AND t.is_active
            WHERE cur.ip_address = c.ip_address
        ) < 20
    )
)
INSERT INTO asset_ip_tag (ip_address, tag_id, assigned_by, assigned_at, expires_at, source, rule_id)
SELECT e.ip_address, e.tag_id, NULL, NOW(),
       CASE WHEN e.ttl_months > 0 THEN NOW() + make_interval(months => e.ttl_months) ELSE NULL END,
       'policy_rule', e.rule_id
FROM eligible e
ON CONFLICT (ip_address, tag_id) DO UPDATE
SET assigned_at = NOW(),
    expires_at = CASE
        WHEN EXCLUDED.expires_at IS NULL THEN NULL
        WHEN asset_ip_tag.expires_at IS NULL THEN NULL
        ELSE GREATEST(asset_ip_tag.expires_at, EXCLUDED.expires_at)
    END,
    source = 'policy_rule',
    rule_id = EXCLUDED.rule_id
WHERE asset_ip_tag.source <> 'manual'
"#
    };

    client.execute(sql, &[&payload]).await
}

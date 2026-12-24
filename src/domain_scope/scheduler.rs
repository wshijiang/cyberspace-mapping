//! Scope scheduler: queues module runs, hands due assets to scanners as DNS /
//! port tasks, and reconciles finished tasks back into the ES asset index.
//! Runs single-instance under a session advisory lock.
use super::config::{Mode, ScopeConfig};
use super::modules::seeds;
use super::store::Scope;
use super::{AssetUpsert, DnsResolution, MODULES, PortScanFamily, SOURCE_SEED, TASK_STRATEGY};
use crate::clock::get_unix_epoch_ms;
use crate::config::DEFAULT_COMMON_SCAN_PORTS;
use crate::elasticsearch::ElasticsearchService;
use crate::scan_control::{creation::build_scan_plan, dispatch::refresh_task_aggregate};
use crate::system_maintenance::SystemMaintenanceState;
use actix_web::web;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use deadpool_postgres::{GenericClient, Pool, Transaction};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::time::Duration;
use uuid::Uuid;

const DNS_PROFILE: &str = "dns_records";
const PORT_PROFILE: &str = "port_only";
const MAX_ACTIVE_JOBS_GLOBAL: i64 = 100;
const RECONCILE_PER_TICK: i64 = 20;
/// Assets handed to a task are not re-queued until reconciled or this expires.
const PENDING_HOURS: i64 = 6;
type Error = Box<dyn std::error::Error + Send + Sync>;

pub(crate) async fn run(
    pool: Pool,
    es: ElasticsearchService,
    maintenance: web::Data<SystemMaintenanceState>,
) {
    loop {
        let paused = maintenance.snapshot().await.enabled;
        if es.enabled()
            && !es.is_restore_mode()
            && let Err(error) = tick(&pool, &es, paused).await
        {
            tracing::warn!(event = "DomainScopeTickFailed", %error, "域名发现范围调度稍后重试");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn tick(pool: &Pool, es: &ElasticsearchService, paused: bool) -> Result<(), Error> {
    let client = pool.get().await?;
    let locked: bool = client
        .query_one("SELECT pg_try_advisory_lock(831920, 0)", &[])
        .await?
        .get(0);
    if !locked {
        return Ok(());
    }
    let result = async {
        revoke(pool).await?;
        purge_deleted(pool, es).await?;
        sync_seeds(pool, es).await?;
        reconcile(pool, es).await?;
        admit_related_roots(pool, es).await?;
        mark_stale(pool, es).await?;
        super::notify::run(pool, es).await?;
        let limits = super::runtime::read(pool).await;
        if !paused && limits.enabled {
            schedule_jobs(pool, &limits).await?;
            refill_dns(pool, es, &limits).await?;
            refill_ports(pool, es, &limits).await?;
        }
        Ok::<_, Error>(())
    }
    .await;
    client
        .execute("SELECT pg_advisory_unlock(831920, 0)", &[])
        .await?;
    result
}

async fn active_scopes(
    client: &impl GenericClient,
    stage: Option<&str>,
) -> Result<Vec<Scope>, Error> {
    let rows = client
        .query(
            "SELECT s.* FROM domain_scope s JOIN users u ON u.id = s.owner_id
             LEFT JOIN LATERAL (
                 SELECT MAX(created_at) AS last FROM domain_scope_task st
                 WHERE st.scope_id = s.id AND st.stage = $1
             ) t ON TRUE
             WHERE s.enabled AND s.deleted_at IS NULL AND s.config->>'mode' <> 'paused'
               AND u.disabled_at IS NULL AND u.deleted_at IS NULL
             ORDER BY t.last NULLS FIRST, s.created_at",
            &[&stage.unwrap_or("")],
        )
        .await?;
    Ok(rows
        .iter()
        .filter_map(|row| Scope::from_row(row).ok())
        .collect())
}

/// Last stale sweep (unix seconds); sweeps run at most every 30 minutes.
static LAST_STALE_SWEEP: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Lifecycle sweep: assets unseen for `budget.stale_days` become `stale`.
async fn mark_stale(pool: &Pool, es: &ElasticsearchService) -> Result<(), Error> {
    use std::sync::atomic::Ordering;
    let now = Utc::now().timestamp();
    let last = LAST_STALE_SWEEP.load(Ordering::Relaxed);
    if now - last < 1_800
        || LAST_STALE_SWEEP
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return Ok(());
    }
    for scope in active_scopes(&pool.get().await?, None).await? {
        es.mark_stale_assets(scope.id, scope.config.budget.stale_days)
            .await?;
    }
    Ok(())
}

/// Admits pending related roots of active scopes (cheap SQL; ES only on admission).
async fn admit_related_roots(pool: &Pool, es: &ElasticsearchService) -> Result<(), Error> {
    let ids: Vec<Uuid> = pool
        .get()
        .await?
        .query(
            "SELECT DISTINCT r.scope_id FROM domain_related_root r JOIN domain_scope s ON s.id = r.scope_id
             WHERE r.status='pending' AND r.strong AND s.enabled AND s.deleted_at IS NULL
               AND s.config->>'root_inclusion' <> 'manual' LIMIT 20",
            &[],
        )
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect();
    for id in ids {
        if let Err(error) = super::related::admit_pending(pool, es, id).await {
            tracing::warn!(event = "RelatedRootAdmissionFailed", scope = %id, code = error.code);
        }
    }
    Ok(())
}

/// Cancels jobs and scanner tasks that the current scope state no longer allows.
async fn revoke(pool: &Pool) -> Result<(), Error> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    tx.execute(
        "UPDATE domain_discovery_job SET status='cancelled', last_error='scope_changed',
             claim_token=NULL, lease_until=NULL, updated_at=NOW()
         WHERE scope_id IS NOT NULL AND status IN ('pending','running')
           AND NOT domain_scope_job_active(scope_id, scope_revision)",
        &[],
    )
    .await?;
    let tasks = tx
        .query(
            "WITH revoked AS (
                 SELECT e.id FROM scan_task t JOIN scan_task_execution e ON e.task_id = t.id
                 WHERE (t.generation_strategy = $2 OR t.generation_strategy = 'dns_resolution')
                   AND t.task_status IN ('pending','running')
                   AND (e.execution_status = 'pending'
                     OR (e.execution_status = 'running' AND NOT e.cancel_requested))
                   AND NOT dns_scan_task_enabled(t)
                 ORDER BY e.id FOR UPDATE OF e SKIP LOCKED LIMIT 250
             )
             UPDATE scan_task_execution e
             SET execution_status = CASE WHEN e.execution_status = 'pending' THEN 'cancelled'
                                          ELSE e.execution_status END,
                 task_end_time = CASE WHEN e.execution_status = 'pending' THEN $1 ELSE e.task_end_time END,
                 cancel_requested = (e.execution_status = 'running')
             FROM revoked WHERE e.id = revoked.id RETURNING e.task_id",
            &[&get_unix_epoch_ms(), &TASK_STRATEGY],
        )
        .await?;
    for id in tasks
        .into_iter()
        .map(|row| row.get(0))
        .collect::<HashSet<i32>>()
    {
        refresh_task_aggregate(&tx, id).await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn purge_deleted(pool: &Pool, es: &ElasticsearchService) -> Result<(), Error> {
    let client = pool.get().await?;
    for row in client
        .query(
            "SELECT id FROM domain_scope WHERE deleted_at IS NOT NULL AND purged_at IS NULL LIMIT 5",
            &[],
        )
        .await?
    {
        let id: Uuid = row.get(0);
        es.delete_scope_domain_assets(id).await?;
        client
            .execute("UPDATE domain_scope SET purged_at=NOW() WHERE id=$1", &[&id])
            .await?;
    }
    Ok(())
}

/// Applies seeds and exclusions of new scope revisions to the ES assets.
async fn sync_seeds(pool: &Pool, es: &ElasticsearchService) -> Result<(), Error> {
    let client = pool.get().await?;
    let rows = client
        .query(
            "SELECT * FROM domain_scope WHERE deleted_at IS NULL AND seeded_revision < revision
             ORDER BY updated_at LIMIT 10",
            &[],
        )
        .await?;
    for row in rows {
        let scope = Scope::from_row(&row).map_err(|_| "invalid scope config")?;
        let assets = seed_assets(&scope.config);
        let assets = super::modules::drop_globally_excluded(pool, assets).await?;
        es.upsert_domain_assets(scope.id, scope.owner_id, &assets)
            .await?;
        es.apply_domain_exclusions(
            scope.id,
            &scope.config.excluded_domains,
            &scope.config.suffixes,
        )
        .await?;
        client
            .execute(
                "UPDATE domain_scope SET seeded_revision=$2 WHERE id=$1 AND seeded_revision < $2",
                &[&scope.id, &scope.revision],
            )
            .await?;
    }
    Ok(())
}

pub(crate) fn seed_assets(config: &ScopeConfig) -> Vec<AssetUpsert> {
    config
        .suffixes
        .iter()
        .map(|domain| AssetUpsert {
            domain: domain.clone(),
            suffix: domain.clone(),
            source: SOURCE_SEED.to_owned(),
            depth: 0,
            excluded: config.excluded(domain),
        })
        .collect()
}

/// Inserts a module job unless one is already pending/running for the same seed.
pub(crate) async fn queue_job(
    tx: &Transaction<'_>,
    scope: &Scope,
    module: &str,
    seed: &str,
    trigger: &str,
) -> Result<Option<Value>, tokio_postgres::Error> {
    if let Some(row) = tx
        .query_opt(
            "SELECT * FROM domain_discovery_job WHERE scope_id=$1 AND module=$2 AND seed=$3
               AND status IN ('pending','running') LIMIT 1",
            &[&scope.id, &module, &seed],
        )
        .await?
    {
        return Ok(Some(super::store::job_json(&row)));
    }
    let row = tx
        .query_one(
            "INSERT INTO domain_discovery_job (id, owner_id, seed, scope_id, scope_revision, module, run_trigger)
             VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *",
            &[&Uuid::now_v7(), &scope.owner_id, &seed, &scope.id, &scope.revision, &module, &trigger],
        )
        .await?;
    Ok(Some(super::store::job_json(&row)))
}

struct LastJob {
    status: String,
    revision: Option<i64>,
    updated_at: DateTime<Utc>,
}

/// True when a module run for this seed should start now.
fn job_due(
    last: Option<&LastJob>,
    revision: i64,
    interval: u32,
    retry: u32,
    now: DateTime<Utc>,
) -> bool {
    let Some(last) = last else { return true };
    if matches!(last.status.as_str(), "pending" | "running") {
        return false;
    }
    if last.revision != Some(revision) {
        return true;
    }
    let wait = if last.status == "failed" {
        retry
    } else {
        interval
    };
    last.updated_at + ChronoDuration::seconds(i64::from(wait)) <= now
}

async fn schedule_jobs(
    pool: &Pool,
    limits: &super::runtime::DomainDiscoveryConfig,
) -> Result<(), Error> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let admitted: bool = tx
        .query_one("SELECT pg_try_advisory_xact_lock(831918, 0)", &[])
        .await?
        .get(0);
    if !admitted {
        return Ok(());
    }
    let active = tx
        .query_one(
            "SELECT COUNT(*) FILTER (WHERE scope_id IS NOT NULL AND run_trigger <> 'manual') AS managed, COUNT(*) AS total
             FROM domain_discovery_job WHERE status IN ('pending','running')",
            &[],
        )
        .await?;
    let total: i64 = active.get("total");
    let mut capacity = (i64::from(limits.max_active_runs) - active.get::<_, i64>("managed"))
        .min(MAX_ACTIVE_JOBS_GLOBAL - total);
    if capacity <= 0 {
        return Ok(tx.commit().await?);
    }
    let scopes = active_scopes(&tx, None).await?;
    let ids: Vec<Uuid> = scopes.iter().map(|scope| scope.id).collect();
    let mut last = BTreeMap::new();
    for row in tx
        .query(
            "SELECT DISTINCT ON (scope_id, module, seed) scope_id, module, seed, status, scope_revision, updated_at
             FROM domain_discovery_job WHERE scope_id = ANY($1)
             ORDER BY scope_id, module, seed, created_at DESC",
            &[&ids],
        )
        .await?
    {
        last.insert(
            (row.get::<_, Uuid>("scope_id"), row.get::<_, Option<String>>("module").unwrap_or_default(), row.get::<_, String>("seed")),
            LastJob {
                status: row.get("status"),
                revision: row.get("scope_revision"),
                updated_at: row.get("updated_at"),
            },
        );
    }
    let now = Utc::now();
    let mut due = Vec::new();
    for scope in &scopes {
        let passive_roots = super::modules::passive_roots(&tx, scope.id).await?;
        for module in MODULES {
            let Some(schedule) = scope.config.modules.get(module).filter(|m| m.enabled) else {
                continue;
            };
            for seed in seeds(&scope.config, module, &passive_roots) {
                if !super::modules::applicable(&scope.config, module, &seed) {
                    continue;
                }
                let previous = last.get(&(scope.id, module.to_owned(), seed.clone()));
                if job_due(
                    previous,
                    scope.revision,
                    schedule.interval_seconds,
                    scope.config.budget.retry_seconds,
                    now,
                ) {
                    due.push((previous.map(|job| job.updated_at), scope, module, seed));
                }
            }
        }
    }
    due.sort_by_key(|(updated, ..)| *updated);
    for (_, scope, module, seed) in due {
        if capacity <= 0 {
            break;
        }
        queue_job(&tx, scope, module, &seed, "schedule").await?;
        capacity -= 1;
    }
    tx.commit().await?;
    Ok(())
}

async fn active_task_count(client: &impl GenericClient, kind: &str) -> Result<i64, Error> {
    // Active enumeration tasks have their own cap (see `enumeration`).
    Ok(client
        .query_one(
            "SELECT COUNT(*) FROM scan_task WHERE generation_strategy = $1 AND task_kind = $2
               AND scan_profile <> 'dns_enum' AND task_status IN ('pending','running')",
            &[&TASK_STRATEGY, &kind],
        )
        .await?
        .get(0))
}

/// Names already handed to unreconciled tasks of this scope/stage.
async fn in_flight(
    client: &impl GenericClient,
    scope: Uuid,
    stage: &str,
    family: Option<PortScanFamily>,
) -> Result<BTreeSet<String>, Error> {
    Ok(client
        .query(
            "SELECT DISTINCT unnest(st.domains) FROM domain_scope_task st JOIN scan_task t ON t.id=st.task_id
             WHERE st.scope_id=$1 AND st.stage=$2 AND st.reconciled_at IS NULL
               AND ($3::TEXT IS NULL OR t.address_family=$3)",
            &[&scope, &stage, &family.map(PortScanFamily::as_str)],
        )
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect())
}

fn metadata(scope: &Scope, stage: &str) -> Value {
    json!({"domain_scope": {"scope_id": scope.id, "revision": scope.revision.to_string(), "stage": stage, "scope_name": scope.name}})
}

async fn scope_dns_resolvers(
    client: &impl GenericClient,
    resolver_id: &str,
) -> Result<Option<Value>, tokio_postgres::Error> {
    Ok(client
        .query_one("SELECT domain_scope_resolvers($1::TEXT)", &[&resolver_id])
        .await?
        .get(0))
}

pub(super) async fn dns_resolution_blocker(
    client: &impl GenericClient,
    scope: &Scope,
    maintenance: bool,
) -> Result<Option<&'static str>, Error> {
    if !scope.config.mode.resolves() {
        return Ok(None);
    }
    if !scope.enabled {
        return Ok(Some("scope_disabled"));
    }
    if maintenance {
        return Ok(Some("maintenance"));
    }
    if !super::runtime::read_from(client).await?.enabled {
        return Ok(Some("discovery_disabled"));
    }
    let Some(resolvers) = scope_dns_resolvers(client, &scope.config.resolver_id).await? else {
        return Ok(Some("resolver_unavailable"));
    };
    let plan = build_scan_plan(DNS_PROFILE)?;
    let available = scanner_available(
        client,
        "ipv4",
        DNS_PROFILE,
        &plan,
        &resolvers,
        scope.owner_id,
    )
    .await?;
    Ok((!available).then_some("no_dns_scanner"))
}

async fn refill_dns(
    pool: &Pool,
    es: &ElasticsearchService,
    limits: &super::runtime::DomainDiscoveryConfig,
) -> Result<(), Error> {
    let mut client = pool.get().await?;
    let mut slots = (i64::from(limits.max_active_dns_tasks)
        - active_task_count(&client, "dns").await?)
        .min(i64::from(limits.tasks_per_tick));
    if slots <= 0 {
        return Ok(());
    }
    let plan = build_scan_plan(DNS_PROFILE)?;
    for scope in active_scopes(&client, Some("dns")).await? {
        if slots <= 0 {
            break;
        }
        if !scope.config.mode.resolves() {
            continue;
        }
        let Some(resolvers) = scope_dns_resolvers(&client, &scope.config.resolver_id).await? else {
            continue;
        };
        let busy = in_flight(&client, scope.id, "dns", None).await?;
        let due = es
            .due_domain_resolutions(scope.id, usize::from(scope.config.budget.dns_batch_size))
            .await?;
        let candidates: Vec<String> = due
            .into_iter()
            .filter(|name| !busy.contains(name))
            .collect();
        if candidates.is_empty() {
            continue;
        }
        let tx = client.transaction().await?;
        let allowed: Vec<String> = tx
            .query(
                "SELECT d FROM domain_scope_allowed_names($2, $1::TEXT[]) d",
                &[&candidates, &json!(scope.config)],
            )
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        let rejected: Vec<String> = candidates
            .iter()
            .filter(|name| !allowed.contains(name))
            .cloned()
            .collect();
        if allowed.is_empty()
            || !scanner_available(&tx, "ipv4", DNS_PROFILE, &plan, &resolvers, scope.owner_id)
                .await?
        {
            tx.commit().await?;
            skip_resolutions(es, &scope, &rejected).await?;
            continue;
        }
        let task_id = Uuid::now_v7().to_string();
        let id: i32 = tx
            .query_one(
                "INSERT INTO scan_task (
                     user_id, task_id, task_initiator, task_target, dns_targets, task_kind, task_port,
                     scan_profile, scan_plan, dns_resolvers, task_source, generation_strategy, generation_metadata, remarks
                 ) VALUES ($1,$2,'system',ARRAY[]::INET[],$3,'dns','53',$4,$5,$6,'automatic',$7,$8,$9)
                 RETURNING id",
                &[&scope.owner_id, &task_id, &allowed, &DNS_PROFILE, &plan, &resolvers, &TASK_STRATEGY,
                  &metadata(&scope, "dns"), &format!("域名发现范围「{}」DNS 验证", scope.name)],
            )
            .await?
            .get(0);
        insert_execution(&tx, id).await?;
        tx.execute(
            "INSERT INTO domain_scope_task (task_id, scope_id, stage, domains) VALUES ($1,$2,'dns',$3)",
            &[&id, &scope.id, &allowed],
        )
        .await?;
        system_audit(
            &tx,
            "domain_scope.dns_task",
            &task_id,
            json!({"scope_id": scope.id, "domains": allowed.len()}),
        )
        .await?;
        tx.commit().await?;
        es.mark_domain_assets_pending(
            scope.id,
            &allowed,
            None,
            &task_id,
            Utc::now() + ChronoDuration::hours(PENDING_HOURS),
        )
        .await?;
        skip_resolutions(es, &scope, &rejected).await?;
        slots -= 1;
    }
    Ok(())
}

/// Pushes names the scope no longer allows to the next refresh window.
async fn skip_resolutions(
    es: &ElasticsearchService,
    scope: &Scope,
    names: &[String],
) -> Result<(), Error> {
    if names.is_empty() {
        return Ok(());
    }
    let items: Vec<DnsResolution> = names
        .iter()
        .map(|domain| DnsResolution {
            domain: domain.clone(),
            addresses: Vec::new(),
            cname: None,
            authorized: false,
            cdn: None,
            cdn_fronting: "none".to_owned(),
        })
        .collect();
    let next =
        Utc::now() + ChronoDuration::seconds(i64::from(scope.config.budget.dns_refresh_seconds));
    es.reconcile_domain_resolutions(scope.id, &items, false, next)
        .await?;
    Ok(())
}

async fn refill_ports(
    pool: &Pool,
    es: &ElasticsearchService,
    limits: &super::runtime::DomainDiscoveryConfig,
) -> Result<(), Error> {
    let mut client = pool.get().await?;
    let mut slots = (i64::from(limits.max_active_port_tasks)
        - active_task_count(&client, "ip").await?)
        .min(i64::from(limits.tasks_per_tick));
    if slots <= 0 {
        return Ok(());
    }
    let Some(policy) = client
        .query_opt(
            "SELECT document FROM runtime_configuration WHERE namespace='dns_follow_up'",
            &[],
        )
        .await?
        .map(|row| row.get::<_, Value>(0))
    else {
        return Ok(());
    };
    if policy["enabled"] != true {
        return Ok(());
    }
    let platform_batch = policy["max_targets_per_task"]
        .as_u64()
        .unwrap_or(100)
        .clamp(1, 500) as usize;
    let common_ports: Option<String> = client
        .query_opt("SELECT document->>'common_ports' FROM runtime_configuration WHERE namespace='automatic_target'", &[])
        .await?
        .and_then(|row| row.get(0));
    let plan = build_scan_plan(PORT_PROFILE)?;
    let no_resolvers = json!([]);
    let scopes = active_scopes(&client, Some("port")).await?;
    // Give the other family the first slot when only one task can be queued.
    let last_family: Option<String> = client
        .query_opt(
            "SELECT t.address_family FROM domain_scope_task st JOIN scan_task t ON t.id=st.task_id
             WHERE st.stage='port' ORDER BY st.created_at DESC, st.task_id DESC LIMIT 1",
            &[],
        )
        .await?
        .map(|row| row.get(0));
    let families = if last_family.as_deref() == Some("ipv4") {
        [PortScanFamily::V6, PortScanFamily::V4]
    } else {
        [PortScanFamily::V4, PortScanFamily::V6]
    };
    for family in families {
        for scope in &scopes {
            if slots <= 0 {
                return Ok(());
            }
            if scope.config.mode != Mode::Scan {
                continue;
            }
            let batch = usize::from(scope.config.budget.port_batch_size).min(platform_batch);
            let busy = in_flight(&client, scope.id, "port", Some(family)).await?;
            let due: Vec<(String, Vec<String>)> = es
                .due_domain_port_scans(scope.id, family, batch)
                .await?
                .into_iter()
                .filter(|(domain, _)| !busy.contains(domain))
                .collect();
            if due.is_empty() {
                continue;
            }
            let family_number = match family {
                PortScanFamily::V4 => 4_i32,
                PortScanFamily::V6 => 6_i32,
            };
            let addresses: Vec<&str> = due
                .iter()
                .flat_map(|(_, list)| list.iter().map(String::as_str))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let allowed: BTreeSet<String> = client
                .query(
                    "SELECT host(ip) FROM unnest($1::TEXT[]) value, LATERAL (SELECT value::INET AS ip) v
                     WHERE family(ip)=$4 AND domain_scope_ip_allowed($2, $3, ip)",
                    &[&addresses, &json!(scope.config), &policy, &family_number],
                )
                .await?
                .iter()
                .map(|row| row.get(0))
                .collect();
            let unscannable: Vec<String> = due
                .iter()
                .filter(|(_, list)| !list.iter().any(|ip| allowed.contains(ip)))
                .map(|(domain, _)| domain.clone())
                .collect();
            defer_ports(es, scope, family, &unscannable).await?;
            if allowed.is_empty() {
                continue;
            }
            let tx = client.transaction().await?;
            if !scanner_available(
                &tx,
                family.as_str(),
                PORT_PROFILE,
                &plan,
                &no_resolvers,
                scope.owner_id,
            )
            .await?
            {
                continue;
            }

            let mut targets = BTreeSet::new();
            let mut domains = Vec::new();
            for (domain, list) in &due {
                let own: Vec<&String> = list.iter().filter(|ip| allowed.contains(*ip)).collect();
                if own.is_empty() {
                    continue;
                }
                let fresh = own.iter().filter(|ip| !targets.contains(**ip)).count();
                if targets.len() + fresh > batch && !targets.is_empty() {
                    break;
                }
                targets.extend(own.into_iter().cloned());
                domains.push(domain.clone());
            }
            let targets: Vec<String> = targets.into_iter().take(batch).collect();
            let parsed_targets: Vec<std::net::IpAddr> =
                targets.iter().filter_map(|s| s.parse().ok()).collect();
            let cdn_settings = crate::cdn::settings::read(pool).await;
            let cdn_matcher = crate::cdn::active_matcher();
            let cdn_decision = crate::cdn::policy::apply_ip_policy(
                &parsed_targets,
                cdn_settings.scan_policy.domain_scope,
                &cdn_matcher,
            );
            let effective_targets: Vec<String> = match cdn_settings.scan_policy.domain_scope {
                crate::cdn::settings::ScanPolicyMode::Full => targets.clone(),
                crate::cdn::settings::ScanPolicyMode::Skip => cdn_decision
                    .normal_ips
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                crate::cdn::settings::ScanPolicyMode::WebPorts => targets.clone(),
            };
            if effective_targets.is_empty() {
                tx.rollback().await?;
                defer_ports(es, scope, family, &domains).await?;
                continue;
            }
            let base_port = if scope.config.ports.is_empty() {
                common_ports
                    .clone()
                    .filter(|ports| !ports.is_empty())
                    .unwrap_or_else(|| DEFAULT_COMMON_SCAN_PORTS.to_owned())
            } else {
                scope.config.ports.clone()
            };
            let port = if cdn_settings.scan_policy.domain_scope
                == crate::cdn::settings::ScanPolicyMode::WebPorts
                && cdn_decision.normal_ips.is_empty()
                && cdn_decision.downgraded_count > 0
            {
                if !cdn_decision.cloudflare_ips.is_empty() {
                    crate::cdn::policy::CLOUDFLARE_WEB_PORTS.to_owned()
                } else {
                    crate::cdn::policy::CDN_WEB_PORTS.to_owned()
                }
            } else {
                base_port
            };
            let task_id = Uuid::now_v7().to_string();
            let mut meta = metadata(scope, "port");
            meta["domain_scope"]["domains"] = json!(domains.len());
            meta["cdn_policy_applied"] = cdn_decision.applied_summary();
            let id: i32 = tx
                .query_one(
                    "INSERT INTO scan_task (
                         user_id,task_id,task_initiator,task_target,task_port,scan_profile,scan_plan,
                         address_family,task_source,generation_strategy,generation_metadata,remarks
                     ) VALUES ($1,$2,'system',ARRAY(SELECT value::INET FROM unnest($3::TEXT[]) value),
                               $4,$5,$6,$7,'automatic',$8,$9,$10)
                     RETURNING id",
                    &[
                        &scope.owner_id,
                        &task_id,
                        &effective_targets,
                        &port,
                        &PORT_PROFILE,
                        &plan,
                        &family.as_str(),
                        &TASK_STRATEGY,
                        &meta,
                        &format!("域名发现范围「{}」端口扫描", scope.name),
                    ],
                )
                .await?
                .get(0);
            insert_execution(&tx, id).await?;
            tx.execute(
                "INSERT INTO domain_scope_task (task_id, scope_id, stage, domains) VALUES ($1,$2,'port',$3)",
                &[&id, &scope.id, &domains],
            )
            .await?;
            system_audit(
                &tx,
                "domain_scope.port_task",
                &task_id,
                json!({"scope_id": scope.id, "addresses": targets.len()}),
            )
            .await?;
            tx.commit().await?;
            es.mark_domain_assets_pending(
                scope.id,
                &domains,
                Some(family),
                &task_id,
                Utc::now() + ChronoDuration::hours(PENDING_HOURS * 4),
            )
            .await?;
            slots -= 1;
        }
    }
    Ok(())
}

async fn defer_ports(
    es: &ElasticsearchService,
    scope: &Scope,
    family: PortScanFamily,
    domains: &[String],
) -> Result<(), Error> {
    if domains.is_empty() {
        return Ok(());
    }
    let next =
        Utc::now() + ChronoDuration::seconds(i64::from(scope.config.budget.port_refresh_seconds));
    es.reconcile_domain_port_scans(scope.id, domains, family, false, next)
        .await?;
    Ok(())
}

/// Builds per-domain outcomes from current DNS records of a finished task.
pub(crate) fn resolutions(
    config: &ScopeConfig,
    domains: &[String],
    records: &[Value],
) -> Vec<DnsResolution> {
    let mut by_domain: BTreeMap<&str, (BTreeSet<IpAddr>, Option<String>)> = domains
        .iter()
        .map(|domain| (domain.as_str(), Default::default()))
        .collect();
    for record in records {
        let Some(entry) = record["domain"]
            .as_str()
            .and_then(|domain| by_domain.get_mut(domain))
        else {
            continue;
        };
        match record["record_type"].as_str() {
            Some("A" | "AAAA") => {
                if let Some(ip) = record["ip"].as_str().and_then(|ip| ip.parse().ok()) {
                    entry.0.insert(ip);
                }
            }
            Some("CNAME") if entry.1.is_none() => {
                entry.1 = record["target_domain"].as_str().map(str::to_owned);
            }
            _ => {}
        }
    }
    let matcher = crate::cdn::active_matcher();
    let now_ms = Utc::now().timestamp_millis();
    by_domain
        .into_iter()
        .map(|(domain, (addresses, cname))| {
            let addrs: Vec<std::net::IpAddr> = addresses.into_iter().collect();
            let cname_chain: Vec<String> = cname.iter().cloned().collect();
            let (cdn, fronting) = crate::cdn::infer_domain(
                domain,
                &cname_chain,
                &addrs,
                &std::collections::BTreeMap::new(),
                &matcher,
                now_ms,
            );
            DnsResolution {
                domain: domain.to_owned(),
                authorized: addrs.iter().any(|ip| {
                    config.ip_authorized(*ip) && !matcher.is_dedicated_non_self_operated_cdn_ip(*ip)
                }),
                addresses: addrs,
                cname,
                cdn: Some(cdn),
                cdn_fronting: fronting.as_str().to_owned(),
            }
        })
        .collect()
}

async fn reconcile(pool: &Pool, es: &ElasticsearchService) -> Result<(), Error> {
    let client = pool.get().await?;
    let rows = client
        .query(
            "SELECT st.task_id, st.scope_id, st.stage, st.domains, st.module, st.depth, t.task_id AS public_task_id,
                    t.task_status, t.task_create_time, t.address_family, s.config, s.owner_id
             FROM domain_scope_task st JOIN scan_task t ON t.id = st.task_id
             JOIN domain_scope s ON s.id = st.scope_id
             WHERE st.reconciled_at IS NULL AND st.stage IN ('enum','dns','port')
               AND t.task_status NOT IN ('pending','running')
             ORDER BY st.created_at LIMIT $1",
            &[&RECONCILE_PER_TICK],
        )
        .await?;
    for row in rows {
        let task: i32 = row.get("task_id");
        let scope: Uuid = row.get("scope_id");
        let domains: Vec<String> = row.get("domains");
        let completed = matches!(row.get::<_, &str>("task_status"), "succeeded" | "partial");
        let config: ScopeConfig = serde_json::from_value(row.get("config"))?;
        let now = Utc::now();
        let retry = now + ChronoDuration::seconds(i64::from(config.budget.retry_seconds));
        if row.get::<_, &str>("stage") == "enum" {
            if completed {
                reconcile_enumeration(pool, es, &row, &config).await?;
            }
        } else if row.get::<_, &str>("stage") == "dns" {
            let view = if config.resolver_id.is_empty() {
                "system"
            } else {
                config.resolver_id.as_str()
            };
            let records = if completed {
                es.current_domain_records(
                    &domains,
                    view,
                    row.get::<_, Option<i64>>("task_create_time").unwrap_or(0),
                )
                .await?
            } else {
                Vec::new()
            };
            let items = resolutions(&config, &domains, &records);
            let next = if completed {
                now + ChronoDuration::seconds(i64::from(config.budget.dns_refresh_seconds))
            } else {
                retry
            };
            es.reconcile_domain_resolutions(scope, &items, completed, next)
                .await?;
        } else {
            let next = if completed {
                now + ChronoDuration::seconds(i64::from(config.budget.port_refresh_seconds))
            } else {
                retry
            };
            let family = if row.get::<_, &str>("address_family") == "ipv6" {
                PortScanFamily::V6
            } else {
                PortScanFamily::V4
            };
            es.reconcile_domain_port_scans(scope, &domains, family, completed, next)
                .await?;
        }
        client
            .execute(
                "UPDATE domain_scope_task SET reconciled_at=NOW() WHERE task_id=$1",
                &[&task],
            )
            .await?;
    }
    Ok(())
}

/// Turns the hits of a finished enumeration task into assets and, since the
/// scanner already resolved them, into resolved assets.
async fn reconcile_enumeration(
    pool: &Pool,
    es: &ElasticsearchService,
    row: &tokio_postgres::Row,
    config: &ScopeConfig,
) -> Result<(), Error> {
    let scope: Uuid = row.get("scope_id");
    let owner: i32 = row.get("owner_id");
    let module: String = row
        .get::<_, Option<String>>("module")
        .unwrap_or_else(|| super::MODULE_BRUTEFORCE.to_owned());
    let depth = row.get::<_, i16>("depth").clamp(0, 5) as u8;
    let view = if config.resolver_id.is_empty() {
        "system"
    } else {
        config.resolver_id.as_str()
    };
    let records = es
        .task_domain_records(row.get("public_task_id"), view)
        .await?;
    if module == super::MODULE_REVERSE_PTR {
        return reconcile_ptr(pool, es, scope, owner, config, &records).await;
    }
    let found: BTreeSet<String> = records
        .iter()
        .filter_map(|record| record["domain"].as_str().map(str::to_owned))
        .collect();
    let assets = super::modules::to_assets(config, found, &module, depth, false);
    let assets = super::modules::drop_globally_excluded(pool, assets).await?;
    let outcome = es.upsert_domain_assets(scope, owner, &assets).await?;
    let names: Vec<String> = assets
        .iter()
        .filter(|asset| !asset.excluded)
        .map(|asset| asset.domain.clone())
        .collect();
    let items = resolutions(config, &names, &records);
    let next = Utc::now() + ChronoDuration::seconds(i64::from(config.budget.dns_refresh_seconds));
    es.reconcile_domain_resolutions(scope, &items, true, next)
        .await?;
    if !outcome.created.is_empty() {
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        system_audit(
            &tx,
            "domain_scope.enum_hits",
            &scope.to_string(),
            json!({"module": module, "hits": assets.len(), "new_domains": outcome.created.len()}),
        )
        .await?;
        tx.commit().await?;
    }
    Ok(())
}

/// Hostnames from the PTR answers of a finished sweep: in-scope names become
/// assets, the registrable roots of the others are strong relations (their
/// address lies in a seed network) handled by the inclusion policy.
async fn reconcile_ptr(
    pool: &Pool,
    es: &ElasticsearchService,
    scope: Uuid,
    owner: i32,
    config: &ScopeConfig,
    records: &[Value],
) -> Result<(), Error> {
    let names: BTreeSet<String> = records
        .iter()
        .filter(|record| record["record_type"] == "PTR")
        .filter_map(|record| record["value"].as_str())
        .filter_map(|value| crate::dns::canonical_scan_domain(value).ok())
        .collect();
    let shared = super::related::global_shared_extra(pool).await;
    let relations: Vec<super::related::Relation> = names
        .iter()
        .filter(|name| config.matching_suffix(name).is_none())
        .filter_map(|name| {
            let root = super::related::registrable_root(name)?;
            (!super::related::shared_infrastructure(&root, &shared) && !config.excluded(&root))
                .then(|| super::related::Relation {
                    root,
                    module: super::MODULE_REVERSE_PTR.to_owned(),
                    relation: "ptr".into(),
                    strong: true,
                    sample: name.clone(),
                    depth: 1,
                })
        })
        .collect();
    let assets = super::modules::to_assets(config, names, super::MODULE_REVERSE_PTR, 0, true);
    let assets = super::modules::drop_globally_excluded(pool, assets).await?;
    let outcome = es.upsert_domain_assets(scope, owner, &assets).await?;
    super::related::record(pool, config, scope, relations)
        .await
        .map_err(|error| error.code)?;
    super::related::admit_pending(pool, es, scope)
        .await
        .map_err(|error| error.code)?;
    if !outcome.created.is_empty() {
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        system_audit(
            &tx,
            "domain_scope.enum_hits",
            &scope.to_string(),
            json!({"module": super::MODULE_REVERSE_PTR, "hits": assets.len(), "new_domains": outcome.created.len()}),
        )
        .await?;
        tx.commit().await?;
    }
    Ok(())
}

pub(super) async fn scanner_available(
    client: &impl GenericClient,
    family: &str,
    profile: &str,
    plan: &Value,
    resolvers: &Value,
    owner: i32,
) -> Result<bool, tokio_postgres::Error> {
    let engine_gate = crate::scanner_config::required_stage_engine_gate("s", "$2::jsonb");
    let health_seconds = crate::scanner_health::seconds_sql();
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM scanner_info s
            WHERE s.is_enable AND s.deleted_at IS NULL AND s.accepting_tasks
              AND s.runtime_state NOT IN ('stopping','offline')
              AND s.last_seen_at >= NOW() - ({health_seconds}) * INTERVAL '1 second'
              AND (s.dispatch_scope = 'shared' OR (s.dispatch_scope = 'dedicated' AND s.dispatch_owner_id = $4))
              AND s.supports_{family} AND s.{family}_ready AND s.scan_capabilities->'profiles' ? $1
              AND (jsonb_array_length($3::jsonb) = 0
                OR COALESCE((s.scan_capabilities->>'explicit_dns_resolvers')::BOOLEAN, FALSE))
              AND (NOT EXISTS(SELECT 1 FROM jsonb_array_elements($3::jsonb) r WHERE r->>'ip' LIKE '%:%')
                OR (s.supports_ipv6 AND s.ipv6_ready))
              {engine_gate})"
    );
    Ok(client
        .query_one(&sql, &[&profile, plan, resolvers, &owner])
        .await?
        .get(0))
}

pub(super) async fn insert_execution(
    tx: &Transaction<'_>,
    task: i32,
) -> Result<(), tokio_postgres::Error> {
    tx.execute(
        "INSERT INTO scan_task_execution (execution_id,task_id) VALUES ($1,$2)",
        &[&Uuid::now_v7().to_string(), &task],
    )
    .await?;
    Ok(())
}

pub(crate) async fn system_audit(
    tx: &Transaction<'_>,
    action: &str,
    id: &str,
    metadata: Value,
) -> Result<(), tokio_postgres::Error> {
    let context = crate::audit::AuditContext {
        request_id: Uuid::new_v4(),
        source_ip: None,
        user_agent: None,
        http_method: "SYSTEM".into(),
        request_path: "system://domain-scope".into(),
    };
    let mut event =
        crate::audit::AuditEvent::system("task", action, "success").resource("task", id);
    event.actor_name = Some("system".into());
    event.metadata = metadata;
    crate::audit::write(tx, &context, &event).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn last(status: &str, revision: i64, minutes_ago: i64) -> LastJob {
        LastJob {
            status: status.into(),
            revision: Some(revision),
            updated_at: Utc::now() - ChronoDuration::minutes(minutes_ago),
        }
    }

    #[test]
    fn jobs_are_due_by_interval_retry_and_revision() {
        let now = Utc::now();
        assert!(job_due(None, 1, 3600, 60, now));
        assert!(!job_due(Some(&last("running", 1, 999)), 1, 3600, 60, now));
        assert!(!job_due(Some(&last("succeeded", 1, 30)), 1, 3600, 60, now));
        assert!(job_due(Some(&last("succeeded", 1, 61)), 1, 3600, 60, now));
        assert!(job_due(Some(&last("failed", 1, 2)), 1, 3600, 60, now));
        assert!(
            job_due(Some(&last("succeeded", 1, 1)), 2, 3600, 60, now),
            "config change reruns"
        );
    }

    #[test]
    fn resolutions_collect_addresses_cnames_and_authorization() {
        let config = ScopeConfig {
            domains: ["example.com".into()].into(),
            authorized_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
            ..Default::default()
        }
        .normalize()
        .unwrap();
        let domains = vec![
            "a.example.com".to_owned(),
            "b.example.com".to_owned(),
            "c.example.com".to_owned(),
        ];
        let records = vec![
            json!({"domain": "a.example.com", "record_type": "A", "ip": "203.0.113.5"}),
            json!({"domain": "a.example.com", "record_type": "A", "ip": "198.51.100.1"}),
            json!({"domain": "b.example.com", "record_type": "CNAME", "target_domain": "edge.cdn.test"}),
            json!({"domain": "zzz.example.com", "record_type": "A", "ip": "203.0.113.9"}),
        ];
        let items = resolutions(&config, &domains, &records);
        assert_eq!(items.len(), 3);
        assert!(items[0].resolved() && items[0].authorized && items[0].addresses.len() == 2);
        assert!(items[1].resolved() && !items[1].authorized);
        assert_eq!(items[1].cname.as_deref(), Some("edge.cdn.test"));
        assert!(!items[2].resolved());
    }

    #[test]
    fn seed_assets_cover_every_suffix() {
        let config = ScopeConfig {
            domains: ["example.com".into(), "example.org".into()].into(),
            excluded_domains: ["example.org".into()].into(),
            ..Default::default()
        }
        .normalize()
        .unwrap();
        let seeds = seed_assets(&config);
        assert_eq!(seeds.len(), 2);
        assert!(
            seeds
                .iter()
                .all(|seed| seed.source == SOURCE_SEED && seed.depth == 0)
        );
        assert!(seeds[1].excluded);
    }

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn sql_guards_scheduling_and_revocation_follow_scope_state() {
        let mut connection: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let (admin, task) = connection.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move { task.await.unwrap() });
        let schema = format!("domain_scope_{}", Uuid::new_v4().simple());
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        connection.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(
            connection,
            tokio_postgres::NoTls,
        ))
        .max_size(3)
        .build()
        .unwrap();
        let init = concat!(env!("CARGO_MANIFEST_DIR"), "/source/database/init.sql");
        let result = async move {
            // The full startup chain twice: migrations must be idempotent.
            for _ in 0..2 {
                crate::db::init_database_table(&pool, init).await.unwrap();
            }
            let mut client = pool.get().await.unwrap();
            client
                .batch_execute(
                    "INSERT INTO users(id,username,password,role) VALUES (42,'scope-owner','unused',2);
                     INSERT INTO runtime_configuration(namespace,document) VALUES ('dns_follow_up',
                       '{\"enabled\":true,\"authorized_cidrs\":[\"192.0.2.0/24\"],\"excluded_cidrs\":[\"192.0.2.9/32\"],\"excluded_domains\":[\"*.blocked.example.com\"],\"max_targets_per_task\":10}')
                     ON CONFLICT (namespace) DO UPDATE SET document=EXCLUDED.document;",
                )
                .await
                .unwrap();
            let config = ScopeConfig {
                mode: Mode::Scan,
                domains: ["example.com".into(), "example.org".into()].into(),
                excluded_domains: ["private.example.com".into()].into(),
                authorized_cidrs: vec!["192.0.2.0/25".parse().unwrap()],
                ..Default::default()
            }
            .normalize()
            .unwrap();
            let id = Uuid::now_v7();
            client
                .execute(
                    "INSERT INTO domain_scope (id,name,owner_id,config) VALUES ($1,'test',42,$2)",
                    &[&id, &json!(config)],
                )
                .await
                .unwrap();
            let scope = Scope::from_row(
                &client
                    .query_one("SELECT * FROM domain_scope WHERE id=$1", &[&id])
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                dns_resolution_blocker(&client, &scope, false)
                    .await
                    .unwrap(),
                Some("no_dns_scanner")
            );
            assert_eq!(
                dns_resolution_blocker(&client, &scope, true).await.unwrap(),
                Some("maintenance")
            );
            let tx = client.transaction().await.unwrap();
            tx.execute(
                "INSERT INTO scanner_info (scanner_id,create_user,is_enable,accepting_tasks,
                     last_seen_at,runtime_state,supports_ipv4,ipv4_ready,scan_capabilities,dispatch_scope)
                 VALUES ($1,42,true,true,NOW(),'idle',true,true,$2,'shared')",
                &[&Uuid::now_v7().to_string(), &json!({"profiles": ["dns_records"], "plan_versions": [1, 2, 3, 4]})],
            )
            .await
            .unwrap();
            assert_eq!(
                dns_resolution_blocker(&tx, &scope, false).await.unwrap(),
                None
            );
            tx.rollback().await.unwrap();

            let config_json = json!(config);
            // Keep a reference implementation to verify the batched suffix
            // lookup against the former per-name scan, including boundaries.
            client.batch_execute(
                "CREATE FUNCTION domain_scope_name_allowed_legacy(config JSONB, candidate TEXT)
                 RETURNS BOOLEAN LANGUAGE SQL STABLE AS $$
                 SELECT (EXISTS (SELECT 1 FROM jsonb_array_elements_text(config->'suffixes') s
                    WHERE candidate=s OR right(candidate,length(s)+1)='.'||s)
                    OR COALESCE((config->>'network_domains')::BOOLEAN,FALSE))
                 AND NOT dns_domain_excluded(candidate)
                 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(config->'excluded_domains') s
                    WHERE candidate=s OR right(candidate,length(s)+1)='.'||s) $$;"
            ).await.unwrap();
            let candidates = [
                "example.com",
                "a.example.com",
                "www.example.com",
                "notexample.com",
                "example.org",
                "a.private.example.com",
                "x.blocked.example.com",
                "example.com.evil",
                "EXAMPLE.COM",
                "",
                ".",
            ];
            for network_domains in [false, true] {
                for suffixes in [json!([]), json!(["example.com", "example.org"])] {
                    let mut cfg = config_json.clone();
                    cfg["network_domains"] = json!(network_domains);
                    cfg["suffixes"] = suffixes;
                    for names in std::iter::once(Vec::<String>::new()).chain(
                        candidates
                            .iter()
                            .map(|name| vec!["www.example.com".into(), (*name).into()]),
                    ) {
                        let row = client.query_one(
                            "SELECT domain_scope_names_allowed($1,$2) = NOT EXISTS (
                               SELECT 1 FROM unnest($2::TEXT[]) d WHERE NOT domain_scope_name_allowed_legacy($1,d)),
                               ARRAY(SELECT d FROM domain_scope_allowed_names($1,$2) d) =
                               ARRAY(SELECT d FROM unnest($2::TEXT[]) d WHERE domain_scope_name_allowed_legacy($1,d))",
                            &[&cfg, &names]
                        ).await.unwrap();
                        assert!(row.get::<_, bool>(0), "cfg={cfg}, names={names:?}");
                        assert!(row.get::<_, bool>(1), "filtered cfg={cfg}, names={names:?}");
                    }
                }
            }
            let null_denied: bool = client
                .query_one(
                    "SELECT NOT domain_scope_names_allowed($1,ARRAY[NULL]::TEXT[])",
                    &[&config_json],
                )
                .await
                .unwrap()
                .get(0);
            assert!(null_denied);
            for (name, expected) in [
                ("www.example.com", true),
                ("example.org", true),
                ("private.example.com", false),
                ("a.private.example.com", false),
                ("x.blocked.example.com", false),
                ("other.net", false),
            ] {
                let allowed: bool = client
                    .query_one(
                        "SELECT domain_scope_name_allowed($1, $2)",
                        &[&config_json, &name],
                    )
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(allowed, expected, "{name}");
            }
            let policy: Value = client
                .query_one(
                    "SELECT document FROM runtime_configuration WHERE namespace='dns_follow_up'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            let broad = json!({"enabled": true, "authorized_cidrs": ["0.0.0.0/0", "::/0"], "excluded_cidrs": []});
            for &(ip, expected) in crate::dns_follow_up::AUTOMATIC_ADDRESS_CASES {
                let row = client.query_one(
                    "SELECT dns_scan_ip_safe($1::TEXT::INET), domain_scope_ip_allowed($2,$2,$1::TEXT::INET)",
                    &[&ip, &broad],
                ).await.unwrap();
                assert_eq!(row.get::<_, bool>(0), expected, "SQL floor {ip}");
                assert_eq!(row.get::<_, bool>(1), expected, "SQL authorization {ip}");
            }
            let safe_batch: Vec<String> = client.query(
                "SELECT host(ip) FROM unnest($1::TEXT[]) value, LATERAL (SELECT value::INET AS ip) v
                 WHERE family(ip)=4 AND domain_scope_ip_allowed($2,$2,ip)",
                &[&vec!["0.0.0.0", "192.0.2.5", "0.0.0.1", "127.0.0.1"], &broad],
            ).await.unwrap().iter().map(|row| row.get(0)).collect();
            assert_eq!(safe_batch, vec!["192.0.2.5"]);
            for ip in ["0.0.0.0/0", "::/0", "126.0.0.0/7"] {
                assert!(
                    !client
                        .query_one("SELECT dns_scan_ip_safe($1::TEXT::INET)", &[&ip])
                        .await
                        .unwrap()
                        .get::<_, bool>(0)
                );
            }
            for (ip, expected) in [
                ("192.0.2.5", true),
                ("192.0.2.9", false),
                ("192.0.2.200", false),
            ] {
                let allowed: bool = client
                    .query_one(
                        "SELECT domain_scope_ip_allowed($1, $2, $3::TEXT::INET)",
                        &[&config_json, &policy, &ip],
                    )
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(allowed, expected, "{ip}");
            }

            // Scanner tasks are valid only for the current revision and boundaries.
            let scope = Scope {
                id,
                name: "test".into(),
                owner_id: 42,
                enabled: true,
                config: config.clone(),
                revision: 1,
            };
            let insert_task = |kind: &'static str, targets: Vec<String>, ips: Vec<String>| {
                let meta = metadata(&scope, kind);
                let client = &client;
                async move {
                    client
                        .query_one(
                            "INSERT INTO scan_task (user_id,task_id,task_initiator,task_target,dns_targets,task_kind,task_port,
                                 scan_profile,generation_strategy,generation_metadata)
                             VALUES (42,$1,'system',ARRAY(SELECT v::INET FROM unnest($2::TEXT[]) v),$3,$4,'53',$5,'domain_scope',$6)
                             RETURNING id",
                            &[&Uuid::now_v7().to_string(), &ips, &targets,
                              &if kind == "dns" { "dns" } else { "ip" },
                              &if kind == "dns" { DNS_PROFILE } else { PORT_PROFILE }, &meta],
                        )
                        .await
                        .unwrap()
                        .get::<_, i32>(0)
                }
            };
            let enabled = |task: i32| {
                let client = &client;
                async move {
                    client
                        .query_one(
                            "SELECT dns_scan_task_enabled(t) FROM scan_task t WHERE id=$1",
                            &[&task],
                        )
                        .await
                        .unwrap()
                        .get::<_, bool>(0)
                }
            };
            let dns = insert_task("dns", vec!["www.example.com".into()], vec![]).await;
            let bad_dns = insert_task("dns", vec!["private.example.com".into()], vec![]).await;
            let port = insert_task("port", vec![], vec!["192.0.2.5".into()]).await;
            let bad_port = insert_task("port", vec![], vec!["192.0.2.200".into()]).await;
            assert!(enabled(dns).await && enabled(port).await);
            assert!(!enabled(bad_dns).await && !enabled(bad_port).await);

            // Legacy DNS follow-up tasks must be cancelled, rather than remain
            // permanently pending behind the new dispatch safety guard.
            let mut legacy_follow_ups = Vec::new();
            for ip in ["0.0.0.1", "192.0.2.5"] {
                let task = client.query_one(
                    "INSERT INTO scan_task(user_id,task_id,task_initiator,task_target,task_port,
                        scan_profile,task_source,generation_strategy)
                     VALUES(42,$1,'system',ARRAY[$2::TEXT::INET],'80','port_only','dns_follow_up','dns_resolution') RETURNING id",
                    &[&Uuid::now_v7().to_string(), &ip],
                ).await.unwrap().get::<_,i32>(0);
                client
                    .execute(
                        "INSERT INTO scan_task_execution(execution_id,task_id) VALUES($1,$2)",
                        &[&Uuid::now_v7().to_string(), &task],
                    )
                    .await
                    .unwrap();
                legacy_follow_ups.push(task);
            }
            assert!(!enabled(legacy_follow_ups[0]).await);
            assert!(enabled(legacy_follow_ups[1]).await);

            // Scheduling: one crt.sh job per suffix plus one job per scope-wide module, no duplicates.
            schedule_jobs(&pool, &Default::default()).await.unwrap();
            schedule_jobs(&pool, &Default::default()).await.unwrap();
            let jobs: Vec<(String, String)> = client
                .query("SELECT module, seed FROM domain_discovery_job WHERE scope_id=$1 ORDER BY module, seed", &[&id])
                .await
                .unwrap()
                .iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect();
            assert_eq!(
                jobs,
                vec![
                    ("ct_crtsh".to_owned(), "example.com".to_owned()),
                    ("ct_crtsh".to_owned(), "example.org".to_owned()),
                    (
                        "dns_graph".to_owned(),
                        crate::domain_scope::modules::SCOPE_SEED.to_owned()
                    ),
                    (
                        "local_inventory".to_owned(),
                        crate::domain_scope::modules::SCOPE_SEED.to_owned()
                    ),
                    (
                        "tls_san".to_owned(),
                        crate::domain_scope::modules::SCOPE_SEED.to_owned()
                    ),
                    (
                        "web_harvest".to_owned(),
                        crate::domain_scope::modules::SCOPE_SEED.to_owned()
                    ),
                ]
            );

            // A config edit invalidates queued jobs and in-flight tasks.
            client
                .execute(
                    "UPDATE domain_scope SET revision=revision+1 WHERE id=$1",
                    &[&id],
                )
                .await
                .unwrap();
            assert!(!enabled(dns).await);
            for task in [dns, port] {
                client
                    .execute(
                        "INSERT INTO scan_task_execution (execution_id,task_id) VALUES ($1,$2)",
                        &[&Uuid::now_v7().to_string(), &task],
                    )
                    .await
                    .unwrap();
            }
            client
                .batch_execute(
                    "WITH tasks AS (
                    INSERT INTO scan_task(user_id,task_id,task_initiator,task_target,task_port,
                        scan_profile,task_source,generation_strategy,generation_key)
                    SELECT 42,gen_random_uuid()::TEXT,'system',ARRAY['0.0.0.1'::INET],'80',
                        'port_only','dns_follow_up','dns_resolution','revoke-batch-'||n
                    FROM generate_series(1,260) n RETURNING id
                 ) INSERT INTO scan_task_execution(execution_id,task_id)
                   SELECT gen_random_uuid()::TEXT,id FROM tasks",
                )
                .await
                .unwrap();
            revoke(&pool).await.unwrap();
            let remaining = client.query_one(
                "SELECT COUNT(*) FROM scan_task WHERE generation_key LIKE 'revoke-batch-%' AND task_status='pending'",&[]
            ).await.unwrap().get::<_,i64>(0);
            assert_eq!(
                remaining, 13,
                "a sweep must bound its work and resume the remainder"
            );
            let legacy_statuses: Vec<String> = client
                .query(
                    "SELECT task_status FROM scan_task WHERE id=ANY($1) ORDER BY id",
                    &[&legacy_follow_ups],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            assert_eq!(legacy_statuses, vec!["cancelled", "pending"]);
            let cancelled: i64 = client
                .query_one("SELECT COUNT(*) FROM domain_discovery_job WHERE scope_id=$1 AND status='cancelled'", &[&id])
                .await
                .unwrap()
                .get(0);
            assert_eq!(cancelled, 6);
            let statuses: Vec<String> = client
                .query(
                    "SELECT task_status FROM scan_task WHERE id = ANY($1) ORDER BY id",
                    &[&vec![dns, port]],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            assert_eq!(statuses, vec!["cancelled", "cancelled"]);
            revoke(&pool).await.unwrap();
            assert_eq!(client.query_one(
                "SELECT COUNT(*) FROM scan_task WHERE generation_key LIKE 'revoke-batch-%' AND task_status='pending'",&[]
            ).await.unwrap().get::<_,i64>(0),0);
        };
        let outcome = tokio::spawn(result).await;
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
        outcome.unwrap();
    }
}

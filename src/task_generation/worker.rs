use super::{
    Policy, hash,
    resources::{self, CatalogueCache},
    selector::{self, Catalogue},
    service,
};
use crate::{
    config::AutomaticTargetConfig, maxmind::MaxMindState, runtime_config::RuntimeConfig,
    system_maintenance::SystemMaintenanceState,
};
use actix_web::web;
use deadpool_postgres::Pool;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub(crate) const GENERATION_LOCK: i64 = 0x004e_4d47_454e;

/// A zero daily budget disables that limit, while positive limits remain exact.
pub(crate) fn budget_exceeded(used: i64, additional: i64, limit: i64) -> bool {
    limit > 0 && used.saturating_add(additional) > limit
}

/// Use the persisted application timezone, independently of the DB session or
/// process timezone. The optional instant allows deterministic calendar tests.
pub(super) async fn daily_usage(
    tx: &tokio_postgres::Transaction<'_>,
    scanner: &str,
    instant: Option<chrono::DateTime<chrono::Utc>>,
    platform_totals: bool,
) -> Result<[i64; 4]> {
    let row = tx
        .query_one(
            "WITH settings AS (
                SELECT COALESCE((SELECT document->>'timezone' FROM runtime_configuration
                    WHERE namespace='general'),$3::TEXT) AS timezone,
                    COALESCE($2::TIMESTAMPTZ,NOW()) AS instant
            ), bounds AS (
                SELECT date_trunc('day',instant AT TIME ZONE timezone) AT TIME ZONE timezone AS start_at,
                    (date_trunc('day',instant AT TIME ZONE timezone)+INTERVAL '1 day') AT TIME ZONE timezone AS end_at
                FROM settings
            )
            SELECT COALESCE(SUM(generated) FILTER(WHERE scanner_id=$1),0)::BIGINT,
                COALESCE(SUM(addresses) FILTER(WHERE scanner_id=$1),0)::BIGINT,
                CASE WHEN $4 THEN COALESCE(SUM(generated),0)::BIGINT ELSE 0::BIGINT END,
                CASE WHEN $4 THEN COALESCE(SUM(addresses),0)::BIGINT ELSE 0::BIGINT END
            FROM task_generation_run,bounds WHERE created_at>=start_at AND created_at<end_at
                AND ($4::BOOLEAN OR scanner_id=$1)",
            &[&scanner, &instant, &crate::system_time::DEFAULT_TIMEZONE, &platform_totals],
        )
        .await?;
    Ok([row.get(0), row.get(1), row.get(2), row.get(3)])
}

pub(crate) async fn run(
    pool: Pool,
    data: web::Data<super::GenerationData>,
    config: RuntimeConfig<AutomaticTargetConfig>,
    maintenance: web::Data<SystemMaintenanceState>,
) {
    let mut cache = CatalogueCache::default();
    loop {
        match data.refresh().await {
            Ok(true) => cache.clear(),
            Ok(false) => {}
            Err(error) => tracing::warn!(event="GenerationDataReloadError",%error),
        }
        let maxmind = data.get().await;
        if !maintenance.snapshot().await.blocks_new_work()
            && let Err(error) = tick(&pool, &maxmind, &config.get().await.value, &mut cache).await
        {
            tracing::warn!(event="ScannerTaskGenerationError",%error);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

pub(crate) async fn tick(
    pool: &Pool,
    maxmind: &web::Data<MaxMindState>,
    global: &AutomaticTargetConfig,
    cache: &mut CatalogueCache,
) -> Result<()> {
    let round_started = Instant::now();
    let mut c = pool.get().await?;
    c.execute("DELETE FROM task_generation_run WHERE id IN (SELECT id FROM task_generation_run WHERE created_at<NOW()-INTERVAL '90 days' ORDER BY created_at LIMIT 1000)",&[]).await?;
    c.execute("DELETE FROM task_generation_catalogue WHERE id IN (SELECT c.id FROM task_generation_catalogue c WHERE c.created_at<NOW()-INTERVAL '90 days' AND NOT EXISTS(SELECT 1 FROM scan_task t WHERE t.generation_snapshot=c.id) ORDER BY c.created_at LIMIT 20)",&[]).await?;
    {
        // This checks all bindings; doing it in every scanner refill made a
        // round quadratic in the number of scanners and queued tasks.
        let tx = c.transaction().await?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&GENERATION_LOCK])
            .await?;
        service::cancel_pending(&tx).await?;
        tx.commit().await?;
    }
    let rows=c.query("SELECT b.scanner_id,b.policy_id,b.policy_revision,b.task_revision,r.document FROM scanner_generation_binding b JOIN task_generation_policy p ON p.id=b.policy_id JOIN task_generation_policy_revision r ON r.policy_id=b.policy_id AND r.revision=b.policy_revision WHERE b.mode='custom' AND NOT p.archived AND NOT b.paused AND b.next_run_at<=NOW() ORDER BY b.next_run_at,b.scanner_id LIMIT 100", &[]).await?;
    drop(c);
    for (visited, row) in rows.into_iter().enumerate() {
        // A soft wall-time budget also bounds background DB work on slower
        // machines. Always make progress on one binding; never preempt a TX.
        if visited > 0 && round_started.elapsed() >= Duration::from_millis(250) {
            break;
        }
        let scanner: String = row.get("scanner_id");
        let mut policy: Policy = match serde_json::from_value(row.get("document")) {
            Ok(policy) => policy,
            Err(_) => {
                record_error(
                    pool,
                    &scanner,
                    "generation_failed",
                    "策略文档无效，请保存新的策略版本",
                )
                .await?;
                continue;
            }
        };
        if let Err(error) = policy.validate() {
            record_error(pool, &scanner, "generation_failed", &error).await?;
            continue;
        }

        let versions = maxmind.generation_versions(&policy);
        let catalogue = match versions {
            Err(error) => Err(error),
            Ok(versions) => {
                let key = resources::cache_key(&policy, global, &versions);
                if let Some(catalogue) = cache.get(&key) {
                    Ok(catalogue)
                } else {
                    let policy = policy.clone();
                    let global = global.clone();
                    let maxmind = maxmind.clone();
                    match resources::compile(policy, global, maxmind).await {
                        Ok(catalogue) => {
                            cache.insert(key, catalogue.clone());
                            Ok(catalogue)
                        }
                        Err(error) => Err(error),
                    }
                }
            }
        };
        match catalogue {
            Ok(catalogue) => {
                if let Err(error) = refill(
                    pool,
                    global,
                    &scanner,
                    row.get("policy_id"),
                    row.get("policy_revision"),
                    row.get("task_revision"),
                    &policy,
                    &catalogue,
                )
                .await
                {
                    tracing::warn!(event="ScannerTaskGenerationRefillError",scanner_id=%scanner,%error);
                    record_error(
                        pool,
                        &scanner,
                        "generation_failed",
                        "任务生成失败，将稍后重试",
                    )
                    .await?;
                }
            }
            Err(error) => record_error(pool, &scanner, "data_unavailable", &error).await?,
        }
    }
    Ok(())
}

async fn record_error(pool: &Pool, scanner: &str, status: &str, detail: &str) -> Result<()> {
    let mut c = pool.get().await?;
    let tx = c.transaction().await?;
    tx.execute("UPDATE scanner_generation_binding SET next_run_at=NOW()+INTERVAL '30 seconds' WHERE scanner_id=$1", &[&scanner]).await?;
    for family in ["ipv4", "ipv6"] {
        tx.execute("INSERT INTO task_generation_state(scanner_id,address_family,status,detail) VALUES($1,$2,$3,$4) ON CONFLICT(scanner_id,address_family) DO UPDATE SET status=$3,detail=$4,updated_at=NOW()", &[&scanner,&family,&status,&detail]).await?;
    }
    tx.commit().await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn refill(
    pool: &Pool,
    global: &AutomaticTargetConfig,
    scanner: &str,
    policy_id: Uuid,
    revision: i64,
    task_revision: i64,
    policy: &Policy,
    catalogue: &Catalogue,
) -> Result<()> {
    let mut c = pool.get().await?;
    let tx = c.transaction().await?;
    tx.batch_execute("SET LOCAL lock_timeout='1500ms'; SET LOCAL statement_timeout='5000ms'")
        .await?;
    tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&GENERATION_LOCK])
        .await?;
    let Some(cfg)=tx.query_opt("SELECT document FROM runtime_configuration WHERE namespace='automatic_target' FOR SHARE", &[]).await? else{return Ok(());};
    let current: AutomaticTargetConfig = serde_json::from_value(cfg.get(0))?;
    if hash(&current) != hash(global) {
        return Ok(());
    }
    let Some(p)=tx.query_opt("SELECT p.owner_id FROM task_generation_policy p JOIN users u ON u.id=p.owner_id WHERE p.id=$1 AND NOT p.archived AND u.role=1 AND NOT u.limit_login AND u.disabled_at IS NULL AND u.deleted_at IS NULL FOR SHARE OF p", &[&policy_id]).await? else{return Ok(());};
    let owner: i32 = p.get(0);
    let Some(b)=tx.query_opt("SELECT policy_id,policy_revision,task_revision FROM scanner_generation_binding WHERE scanner_id=$1 AND mode='custom' AND NOT paused AND next_run_at<=NOW() FOR UPDATE", &[&scanner]).await? else{return Ok(());};
    if b.get::<_, Option<Uuid>>(0) != Some(policy_id)
        || b.get::<_, Option<i64>>(1) != Some(revision)
        || b.get::<_, i64>(2) != task_revision
    {
        return Ok(());
    }
    tx.execute("UPDATE scanner_generation_binding SET next_run_at=NOW()+$2::BIGINT*INTERVAL '1 second' WHERE scanner_id=$1", &[&scanner,&policy.interval_seconds]).await?;
    if tx
        .query_opt(
            "SELECT 1 FROM task_generation_catalogue WHERE id=$1",
            &[&catalogue.snapshot],
        )
        .await?
        .is_none()
    {
        // Avoid serializing/sending thousands of CIDRs again on every refill.
        tx.execute(
            "INSERT INTO task_generation_catalogue(id,document) VALUES($1,$2) ON CONFLICT DO NOTHING",
            &[&catalogue.snapshot, &serde_json::to_value(catalogue)?],
        ).await?;
    }
    let superseded=tx.query("UPDATE scan_task_execution e SET execution_status='cancelled',task_end_time=(EXTRACT(EPOCH FROM clock_timestamp())*1000)::BIGINT,failure_reason='generation catalogue superseded' FROM scan_task t WHERE e.task_id=t.id AND e.execution_status='pending' AND t.generation_binding_id=$1 AND t.generation_snapshot IS DISTINCT FROM $2 RETURNING e.task_id", &[&scanner,&catalogue.snapshot]).await?;
    for row in superseded {
        crate::scan_control::dispatch::refresh_task_aggregate(&tx, row.get(0)).await?;
    }

    let plan = policy.plan()?;
    let normalized_ports: String = tx
        .query_one("SELECT scan_port_set($1)::TEXT", &[&policy.ports])
        .await?
        .get(0);
    let plan_key = hash(&(&plan, &normalized_ports));
    let [
        mut tasks_today,
        mut addresses_today,
        mut platform_tasks,
        mut platform_addresses,
    ] = if policy.daily_task_limit == 0
        && policy.daily_address_limit == 0
        && global.scanner_daily_task_limit == 0
        && global.scanner_daily_address_limit == 0
    {
        [0; 4]
    } else {
        daily_usage(
            &tx,
            scanner,
            None,
            global.scanner_daily_task_limit > 0 || global.scanner_daily_address_limit > 0,
        )
        .await?
    };
    let now = crate::clock::get_unix_epoch_ms();
    for family in ["ipv4", "ipv6"] {
        let family_catalogue = catalogue.family(family == "ipv4");
        tx.execute("INSERT INTO task_generation_state(scanner_id,address_family) VALUES($1,$2) ON CONFLICT DO NOTHING", &[&scanner,&family]).await?;
        let state=tx.query_one("SELECT snapshot,cursor::TEXT,coverage_round,status FROM task_generation_state WHERE scanner_id=$1 AND address_family=$2 FOR UPDATE", &[&scanner,&family]).await?;
        let same = state.get::<_, Option<String>>(0).as_deref() == Some(&catalogue.snapshot);
        let mut cursor = if same {
            state.get::<_, String>(1).parse::<u128>()?
        } else {
            0
        };
        let mut round: i64 = state.get(2);
        if !same && state.get::<_, Option<String>>(0).is_some() {
            round += 1;
        }
        let pending:i64=tx.query_one("SELECT COUNT(*) FROM scan_task t JOIN scan_task_execution e ON e.task_id=t.id WHERE t.generation_binding_id=$1 AND t.address_family=$2 AND e.execution_status='pending'", &[&scanner,&family]).await?.get(0);
        let ready=tx.query_opt(&format!("SELECT 1 FROM scanner_info s WHERE scanner_id=$1 AND s.is_enable AND s.deleted_at IS NULL AND s.accepting_tasks AND s.runtime_state<>'stopping' AND s.last_seen_at>=NOW()-({})*INTERVAL '1 second' AND (s.dispatch_scope='shared' OR (s.dispatch_scope='dedicated' AND s.dispatch_owner_id=$4)) AND (($2='ipv4' AND s.supports_ipv4 AND s.ipv4_ready) OR ($2='ipv6' AND s.supports_ipv6 AND s.ipv6_ready)) AND s.scan_capabilities->'profiles' ? $5 AND COALESCE(s.scan_capabilities->'service_protocols','[]'::jsonb) @> COALESCE($3::jsonb->'required_services','[]'::jsonb) AND COALESCE((s.scan_capabilities->>'max_service_probes')::INT,0) >= jsonb_array_length(COALESCE($3::jsonb->'required_services','[]'::jsonb)) {}",crate::scanner_health::seconds_sql(),crate::scanner_config::required_stage_engine_gate("s","$3::jsonb")), &[&scanner,&family,&plan,&owner,&policy.scan_profile]).await?.is_some();
        let mut status = if family_catalogue.task_count == 0 {
            "no_matching_targets"
        } else if !ready {
            "scanner_unavailable"
        } else if pending >= policy.pending_low_watermark && pending > 0 {
            "queue_full"
        } else {
            "cooldown"
        };
        let run_id = Uuid::now_v7();
        let mut generated = 0_i32;
        let mut addresses = 0_i64;
        let mut skipped = 0_i32;
        if ready
            && family_catalogue.task_count > 0
            && (pending < policy.pending_low_watermark || pending == 0)
        {
            let ranges = family_catalogue
                .blocks
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            let mut due = if policy.strategy == "smart_refresh" {
                tx.query("SELECT h.target::TEXT FROM task_generation_history h WHERE h.owner_id=$1 AND h.plan_key=$2 AND h.next_attempt_at<=$3 AND (h.last_success_at IS NULL OR LEAST(h.next_refresh_at,h.last_success_at+$4)<=$3) AND EXISTS(SELECT 1 FROM unnest($5::TEXT[]) a(net) WHERE h.target <<= a.net::INET) ORDER BY h.next_refresh_at,h.next_attempt_at,h.target LIMIT 256", &[&owner,&plan_key,&now,&(policy.repeat_after_seconds*1000),&ranges]).await?.into_iter().filter_map(|r| r.get::<_,String>(0).parse::<ipnet::IpNet>().ok()).filter(|net| {
                    let prefix=if net.addr().is_ipv4(){policy.ipv4_task_prefix}else{policy.ipv6_task_prefix};
                    net.prefix_len()>=prefix && family_catalogue.contains(*net)
                }).collect::<std::collections::VecDeque<_>>()
            } else {
                std::collections::VecDeque::new()
            };
            let attempts = family_catalogue.task_count.min(256) + due.len() as u128;
            for _ in 0..attempts {
                if pending + i64::from(generated) >= policy.pending_high_watermark {
                    status = "queue_full";
                    break;
                }
                if budget_exceeded(tasks_today, 1, policy.daily_task_limit)
                    || budget_exceeded(
                        platform_tasks,
                        1,
                        i64::from(global.scanner_daily_task_limit),
                    )
                {
                    status = "budget_exhausted";
                    break;
                }
                if cursor >= family_catalogue.task_count {
                    cursor = 0;
                    round += 1;
                }
                let target = if let Some(target) = due.pop_front() {
                    target
                } else {
                    let target = family_catalogue.target(policy, cursor)?;
                    cursor += 1;
                    target
                };
                let count = i64::try_from(selector::size(target)?)?;
                if budget_exceeded(addresses_today, count, policy.daily_address_limit)
                    || budget_exceeded(
                        platform_addresses,
                        count,
                        i64::from(global.scanner_daily_address_limit),
                    )
                {
                    status = "budget_exhausted";
                    continue;
                }
                let target = target.to_string();
                if crate::scan_control::creation::validate_udp_targets(
                    &policy.scan_profile,
                    std::slice::from_ref(&target),
                    &policy.ports,
                )
                .is_err()
                {
                    skipped += 1;
                    continue;
                }
                let active:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM scan_task t WHERE t.task_source='automatic' AND t.task_status IN ('pending','running') AND t.scan_profile=$2 AND scan_port_set(t.task_port)=scan_port_set($3) AND EXISTS(SELECT 1 FROM unnest(t.task_target) a(net) WHERE a.net && $1::TEXT::INET))", &[&target,&policy.scan_profile,&policy.ports]).await?.get(0);
                if active {
                    skipped += 1;
                    continue;
                }
                let recent=tx.query_opt("SELECT last_success_at,next_refresh_at,next_attempt_at FROM task_generation_history WHERE owner_id=$1 AND target=$2::TEXT::INET AND plan_key=$3", &[&owner,&target,&plan_key]).await?;
                if recent.is_some_and(|r| {
                    r.get::<_, i64>(2) > now
                        || r.get::<_, Option<i64>>(0).is_some_and(|last| {
                            now < if policy.strategy == "smart_refresh" {
                                r.get::<_, i64>(1)
                                    .min(last + policy.repeat_after_seconds * 1000)
                            } else {
                                last + policy.repeat_after_seconds * 1000
                            }
                        })
                }) {
                    skipped += 1;
                    continue;
                }
                let platform_pending:i64=tx.query_one("SELECT COUNT(*) FROM scan_task t JOIN scan_task_execution e ON e.task_id=t.id WHERE t.generation_binding_id IS NOT NULL AND e.execution_status='pending'", &[]).await?.get(0);
                if platform_pending >= i64::from(global.scanner_max_pending_tasks) {
                    status = "platform_queue_full";
                    break;
                }
                let cdn_settings = crate::cdn::settings::read_from(&tx)
                    .await
                    .unwrap_or_default();
                let cdn_matcher = crate::cdn::active_matcher();
                let mut effective_ports = policy.ports.clone();
                let mut cdn_downgraded = 0usize;
                if let Ok(net) = target.parse::<ipnet::IpNet>()
                    && let Some(provider) =
                        crate::cdn::policy::matching_dedicated_cdn_provider(net, &cdn_matcher)
                {
                    match cdn_settings.scan_policy.automatic {
                        crate::cdn::settings::ScanPolicyMode::WebPorts => {
                            effective_ports = if provider == "cloudflare" {
                                crate::cdn::policy::CLOUDFLARE_WEB_PORTS.to_owned()
                            } else {
                                crate::cdn::policy::CDN_WEB_PORTS.to_owned()
                            };
                            cdn_downgraded = 1;
                        }
                        crate::cdn::settings::ScanPolicyMode::Skip => {
                            skipped += 1;
                            continue;
                        }
                        crate::cdn::settings::ScanPolicyMode::Full => {}
                    }
                }
                let task_id = Uuid::now_v7().to_string();
                let metadata = json!({"task_generation":{"policy_id":policy_id,"policy_revision":revision,"scanner_id":scanner,"snapshot":catalogue.snapshot,"run_id":run_id,"strategy":policy.strategy,"refresh_policy":{"repeat_after_seconds":policy.repeat_after_seconds,"failure_backoff_seconds":policy.failure_backoff_seconds,"change_refresh_seconds":policy.change_refresh_seconds}},"data_versions":catalogue.data_versions,"cdn_policy_applied":{"downgraded":cdn_downgraded,"skipped":0}});
                let key = format!("inventory:{owner}:{plan_key}:{target}");
                let dispatch_mode = if policy.shared_pool {
                    "automatic"
                } else {
                    "selected"
                };
                let requested_scanner: Option<&str> = (!policy.shared_pool).then_some(scanner);
                let task:i32=tx.query_one("INSERT INTO scan_task(user_id,task_id,task_initiator,task_target,task_port,task_level,remarks,dispatch_mode,task_source,generation_strategy,generation_key,generation_metadata,address_family,scan_profile,scan_plan,generation_policy_id,generation_policy_revision,generation_binding_id,generation_binding_revision,generation_snapshot,generation_run_id,generation_plan_key) VALUES($1,$2,'system',ARRAY[$3::TEXT::INET],$4,$5,'扫描器策略自动生成',$18,'automatic','scanner_policy',$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id", &[&owner,&task_id,&target,&effective_ports,&policy.priority,&key,&metadata,&family,&policy.scan_profile,&plan,&policy_id,&revision,&scanner,&task_revision,&catalogue.snapshot,&run_id,&plan_key,&dispatch_mode]).await?.get(0);
                tx.execute("INSERT INTO scan_task_execution(execution_id,task_id,requested_scanner_id) VALUES($1,$2,$3)", &[&Uuid::now_v7().to_string(),&task,&requested_scanner]).await?;
                generated += 1;
                addresses += count;
                tasks_today += 1;
                addresses_today += count;
                platform_tasks += 1;
                platform_addresses += count;
                status = "generated";
            }
        }
        tx.execute("UPDATE task_generation_state SET snapshot=$3,cursor=$4::TEXT::NUMERIC,coverage_round=$5,status=$6,detail=NULL,pending=$7,updated_at=NOW() WHERE scanner_id=$1 AND address_family=$2", &[&scanner,&family,&catalogue.snapshot,&cursor.to_string(),&round,&status,&(pending+i64::from(generated))]).await?;
        if generated > 0 || !same || state.get::<_, String>(3) != status {
            tx.execute("INSERT INTO task_generation_run(id,scanner_id,policy_id,policy_revision,address_family,snapshot,generated,addresses,skipped_recent,status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)", &[&run_id,&scanner,&policy_id,&revision,&family,&catalogue.snapshot,&generated,&addresses,&skipped,&status]).await?;
        }
        if generated > 0 {
            let mut event = crate::audit::AuditEvent::system(
                "automatic_target",
                "generation.scanner.refill",
                "success",
            )
            .resource("scanner", scanner.to_owned());
            event.metadata = json!({"policy_id":policy_id,"revision":revision,"generated":generated,"addresses":addresses,"run_id":run_id});
            crate::audit::write(
                &tx,
                &crate::audit::AuditContext {
                    request_id: Uuid::now_v7(),
                    source_ip: None,
                    user_agent: None,
                    http_method: "SYSTEM".into(),
                    request_path: "system://scanner-task-generation".into(),
                },
                &event,
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn record_result(
    tx: &tokio_postgres::Transaction<'_>,
    task: i32,
) -> std::result::Result<(), tokio_postgres::Error> {
    let Some(row)=tx.query_opt("SELECT t.user_id,t.task_target[1]::TEXT AS target,t.generation_plan_key,t.generation_metadata,t.task_status,t.task_end_time,(SELECT asset_signature::TEXT FROM scan_task_execution WHERE task_id=t.id AND execution_status='succeeded' ORDER BY id LIMIT 1) AS signature FROM scan_task t WHERE t.id=$1 AND t.generation_binding_id IS NOT NULL AND t.task_status IN ('succeeded','failed')", &[&task]).await? else{return Ok(());};
    if tx
        .execute(
            "INSERT INTO task_generation_outcome(task_id) VALUES($1) ON CONFLICT DO NOTHING",
            &[&task],
        )
        .await?
        == 0
    {
        return Ok(());
    }
    let owner: i32 = row.get("user_id");
    let target: String = row.get("target");
    let key: String = row.get("generation_plan_key");
    let metadata: Value = row.get("generation_metadata");
    let read = |name: &str, default: i64| {
        metadata
            .pointer(&format!("/task_generation/refresh_policy/{name}"))
            .and_then(Value::as_i64)
            .unwrap_or(default)
    };
    let now = row
        .get::<_, Option<i64>>("task_end_time")
        .unwrap_or_else(crate::clock::get_unix_epoch_ms);
    tx.execute("INSERT INTO task_generation_history(owner_id,target,plan_key) VALUES($1,$2::TEXT::INET,$3) ON CONFLICT DO NOTHING", &[&owner,&target,&key]).await?;
    let previous=tx.query_one("SELECT signature,failure_count FROM task_generation_history WHERE owner_id=$1 AND target=$2::TEXT::INET AND plan_key=$3 FOR UPDATE", &[&owner,&target,&key]).await?;
    if row.get::<_, String>("task_status") == "succeeded" {
        let signature: Option<String> = row.get("signature");
        let changed = previous
            .get::<_, Option<String>>(0)
            .zip(signature.clone())
            .is_some_and(|(a, b)| a != b);
        let repeat = read("repeat_after_seconds", 604800);
        let delay = if changed {
            read("change_refresh_seconds", 3600).min(repeat)
        } else {
            repeat
        };
        tx.execute("UPDATE task_generation_history SET last_success_at=$4,next_refresh_at=$5,next_attempt_at=0,failure_count=0,signature=$6 WHERE owner_id=$1 AND target=$2::TEXT::INET AND plan_key=$3", &[&owner,&target,&key,&now,&(now+delay*1000),&signature]).await?;
    } else {
        let failures = previous.get::<_, i32>(1).saturating_add(1).min(1000);
        let delay = crate::target_generated::history::backoff_ms(
            failures,
            read("failure_backoff_seconds", 300) as u64,
        );
        tx.execute("UPDATE task_generation_history SET failure_count=$4,next_attempt_at=$5 WHERE owner_id=$1 AND target=$2::TEXT::INET AND plan_key=$3", &[&owner,&target,&key,&failures,&(now+delay)]).await?;
    }
    Ok(())
}

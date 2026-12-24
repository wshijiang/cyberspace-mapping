use super::*;
use crate::network_proxy::GlobalProxyState;
use crate::outbound_proxy::settings;
use crate::outbound_proxy::settings::{DOMAIN_DISCOVERY_SCOPE, SettingsError};
use crate::system_maintenance::SystemMaintenanceState;
use std::time::Duration;

pub(crate) async fn run(
    pool: Pool,
    es: ElasticsearchService,
    maintenance: actix_web::web::Data<SystemMaintenanceState>,
    encryption_key: String,
    network_proxy: GlobalProxyState,
    federation_enabled: bool,
) {
    loop {
        if let Err(error) = notify_completed(&pool).await {
            tracing::warn!(event = "DiscoveryNotificationFailed", ?error);
        }
        if !maintenance.snapshot().await.enabled
            && es.enabled()
            && !es.is_restore_mode()
            && process_one(
                &pool,
                &es,
                &encryption_key,
                &network_proxy,
                federation_enabled,
            )
            .await
            .is_err()
        {
            tracing::warn!(
                event = "DomainDiscoveryWorkerFailed",
                "域名发现作业稍后重试"
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
pub(super) async fn process_one(
    pool: &Pool,
    es: &ElasticsearchService,
    encryption_key: &str,
    network_proxy: &GlobalProxyState,
    federation_enabled: bool,
) -> Result<bool> {
    let mut c = pool.get().await?;
    let tx = c.transaction().await?;
    let scopes_enabled = crate::domain_scope::runtime::read_from(&tx).await?.enabled;
    tx.execute("UPDATE domain_discovery_job SET status='failed',last_error='attempts_exhausted',updated_at=NOW() WHERE attempts>=3 AND (status='pending' OR (status='running' AND lease_until<NOW()))", &[]).await?;
    tx.execute("UPDATE domain_discovery_job j SET status='cancelled',last_error='owner_unavailable',claim_token=NULL,lease_until=NULL,updated_at=NOW() FROM users u WHERE j.owner_id=u.id AND (u.disabled_at IS NOT NULL OR u.deleted_at IS NOT NULL) AND j.status IN ('pending','running')", &[]).await?;
    let row=tx.query_opt("SELECT j.* FROM domain_discovery_job j JOIN users u ON u.id=j.owner_id WHERE u.disabled_at IS NULL AND u.deleted_at IS NULL AND ((j.status='pending' AND j.available_at<=NOW()) OR (j.status='running' AND j.lease_until<NOW())) AND j.attempts<3 AND j.automatic_rule IS NULL AND (j.scope_id IS NULL OR ($1 AND domain_scope_job_active(j.scope_id, j.scope_revision))) ORDER BY j.created_at FOR UPDATE OF j SKIP LOCKED LIMIT 1", &[&scopes_enabled]).await?;
    let Some(row) = row else {
        tx.commit().await?;
        return Ok(false);
    };
    let id: Uuid = row.get("id");
    let owner: i32 = row.get("owner_id");
    let seed: String = row.get("seed");
    let related: bool = row.get("include_related");
    let scope_id: Option<Uuid> = row.get("scope_id");
    let module: Option<String> = row.get("module");
    let attempt: i64 = i64::from(row.get::<_, i32>("attempts")) + 1;
    let token = Uuid::new_v4();
    let limits_document: Option<Value> = row.get("limits_snapshot");
    let limits = match limits_document {
        Some(document) => crate::limits::parse(document),
        None => crate::limits::read(&tx)
            .await
            .map(|settings| settings.value),
    }
    .map_err(|_| Error::unavailable())?;
    let limits_document = json!(limits);
    tx.execute("UPDATE domain_discovery_job SET status='running',attempts=attempts+1,claim_token=$2,lease_until=NOW()+INTERVAL '3 minutes',updated_at=NOW(),limits_snapshot=$3 WHERE id=$1", &[&id,&token,&limits_document]).await?;
    tx.commit().await?;
    drop(c);
    let scope = match scope_id {
        Some(scope_id) => match crate::domain_scope::modules::load_scope(pool, scope_id).await {
            Ok(Some((config, scope_owner))) => Some((scope_id, config, scope_owner)),
            Ok(None) => {
                fail(pool, id, token, "scope_deleted").await?;
                return Ok(true);
            }
            Err(error) => {
                tracing::warn!(event = "DomainScopeLoadFailed", %error, "域名发现范围读取失败，稍后重试");
                retry(pool, id, token, "scope_unavailable").await?;
                return Ok(true);
            }
        },
        None => None,
    };
    if let Some((scope_id, config, scope_owner)) = &scope
        && module.as_deref() == Some(crate::domain_scope::MODULE_FEDERATION)
    {
        use crate::domain_scope::{MODULE_FEDERATION, modules};
        use crate::federation::domain::{Options, Seed, collect_domains};

        if !modules::applicable(config, MODULE_FEDERATION, &seed) {
            fail(pool, id, token, "scope_changed").await?;
            return Ok(true);
        }
        if !federation_enabled {
            finish_module(pool, id, token, &json!({"skipped": "federation_disabled"})).await?;
            return Ok(true);
        }
        if !module_claim_active(pool, id, token).await? {
            return Ok(true);
        }
        let target = seed.parse().map_or(Seed::Domain(&seed), Seed::Network);
        let result = collect_domains(
            pool,
            encryption_key,
            network_proxy,
            &target,
            &Options {
                reserve: i64::from(config.federation.quota_reserve),
                max_pages: config.federation.max_pages_per_source,
                max_names: limits.discovery_names,
                excluded_networks: &config.excluded_cidrs,
            },
        )
        .await;
        let collection = match result {
            Ok(collection) => collection,
            Err(_) => {
                retry(pool, id, token, "federation_unavailable").await?;
                return Ok(true);
            }
        };
        if !module_claim_active(pool, id, token).await? {
            return Ok(true);
        }
        let sources = collection.sources;
        let scope_is_network = matches!(target, Seed::Network(_));
        match modules::store_names(
            pool,
            es,
            *scope_id,
            *scope_owner,
            config,
            collection.names.into_iter().collect(),
            MODULE_FEDERATION,
            scope_is_network,
        )
        .await
        {
            Ok((stored, created)) => {
                let partial = sources
                    .iter()
                    .any(|source| matches!(source["status"].as_str(), Some("error" | "partial")));
                let summary = json!({
                    "domains": stored, "new_domains": created, "fetched": collection.fetched,
                    "sources": sources, "quota_reserve": config.federation.quota_reserve,
                    "partial": partial, "truncated": collection.truncated,
                    "skipped": sources.is_empty().then_some("no_federation_source"),
                });
                finish_module(pool, id, token, &summary).await?;
            }
            Err(error) => {
                tracing::warn!(event = "DomainFederationStoreFailed", %error, "联测域名资产写入失败");
                fail(pool, id, token, "federation_store_failed").await?;
            }
        }
        return Ok(true);
    }
    if let Some((scope_id, config, scope_owner)) = &scope
        && let Some(module) = module
            .as_deref()
            .filter(|module| crate::domain_scope::FEEDBACK_MODULES.contains(module))
    {
        let shared = crate::domain_scope::related::global_shared_extra(pool).await;
        match crate::domain_scope::feedback::run(
            pool,
            es,
            module,
            *scope_id,
            *scope_owner,
            config,
            limits.discovery_names,
            &shared,
        )
        .await
        {
            Ok(summary) => finish_module(pool, id, token, &summary).await?,
            Err(error) => {
                tracing::warn!(event = "DomainFeedbackFailed", %error, module, "域名回流模块稍后重试");
                retry(pool, id, token, "feedback_failed").await?;
            }
        }
        return Ok(true);
    }
    if let Some((scope_id, _, _)) = &scope
        && let Some(module) = module
            .as_deref()
            .filter(|module| crate::domain_scope::ACTIVE_MODULES.contains(module))
    {
        use crate::domain_scope::enumeration::RunError;
        match crate::domain_scope::enumeration::run(pool, es, module, &seed, *scope_id).await {
            Ok(summary) => {
                let state = if summary["truncated"] == true {
                    "partial"
                } else {
                    "succeeded"
                };
                pool.get().await?.execute(
                    "UPDATE domain_discovery_job SET status=$3,summary=$4,last_error=NULL,claim_token=NULL,lease_until=NULL,updated_at=NOW() WHERE id=$1 AND claim_token=$2 AND status='running' AND lease_until>NOW() AND domain_scope_job_active(scope_id, scope_revision)",
                    &[&id, &token, &state, &summary],
                ).await?;
            }
            Err(RunError::Paused) => {
                pool.get().await?.execute(
                    "UPDATE domain_discovery_job SET status='pending',attempts=GREATEST(0,attempts-1),claim_token=NULL,lease_until=NULL,updated_at=NOW() WHERE id=$1 AND claim_token=$2 AND status='running' AND lease_until>NOW()",
                    &[&id, &token],
                ).await?;
            }
            Err(RunError::Retry(reason)) => retry(pool, id, token, reason).await?,
            Err(RunError::Fail(reason)) => fail(pool, id, token, reason).await?,
            Err(RunError::Storage(error)) => {
                tracing::warn!(event = "DomainEnumerationFailed", %error, module, "主动枚举任务生成稍后重试");
                retry(pool, id, token, "enumeration_storage").await?;
            }
        }
        return Ok(true);
    }
    let scope_inventory = scope
        .as_ref()
        .filter(|_| module.as_deref() == Some(crate::domain_scope::MODULE_LOCAL_INVENTORY));
    let result = if let Some((_, config, _)) = scope_inventory {
        match crate::domain_scope::modules::local_inventory(es, config, limits.discovery_names)
            .await
        {
            Ok(names) => {
                let mut evidence = Evidence::empty(&seed);
                if names.truncated {
                    evidence.truncate("discovery_names");
                }
                evidence.candidates = names
                    .suffix
                    .into_iter()
                    .map(|name| (name, "inventory"))
                    .chain(names.network.into_iter().map(|name| (name, "network")))
                    .map(|(name, relation)| Candidate {
                        name,
                        relation: relation.into(),
                        certificate_ids: vec![],
                    })
                    .collect();
                Ok(evidence)
            }
            Err(error) => {
                tracing::warn!(event = "DomainInventoryReadFailed", %error, "范围本地资产库读取失败，稍后重试");
                retry(pool, id, token, "inventory_search_failed").await?;
                return Ok(true);
            }
        }
    } else {
        let stored = match settings::load(pool, DOMAIN_DISCOVERY_SCOPE).await {
            Ok(stored) => stored,
            Err(SettingsError::Database) => return Err(Error::from(SettingsError::Database)),
            Err(error) => {
                fail(pool, id, token, error.code()).await?;
                return Ok(true);
            }
        };
        let local = match stored.proxy_config(encryption_key) {
            Ok(proxy) => proxy,
            Err(error) => {
                fail(pool, id, token, error.code).await?;
                return Ok(true);
            }
        };
        let proxy = match network_proxy.resolve(&local).await {
            Ok(proxy) => proxy,
            Err(error) => {
                fail(pool, id, token, error.code).await?;
                return Ok(true);
            }
        };
        let client = match client::http_client(&proxy) {
            Ok(client) => client,
            Err(error) => {
                fail(pool, id, token, error.code).await?;
                return Ok(true);
            }
        };
        client::collect(&client, &seed, related, proxy.mode, limits).await
    };
    match result {
        Ok(evidence) => {
            if es
                .discovery_write(id, owner, attempt, &evidence)
                .await
                .is_err()
            {
                retry(pool, id, token, "evidence_storage").await?;
                return Ok(true);
            }
            let mut stored_assets = None;
            if let Some((scope_id, config, scope_owner)) = &scope {
                let stored = if scope_inventory.is_some() {
                    let (network, suffix): (Vec<_>, Vec<_>) = evidence
                        .candidates
                        .iter()
                        .partition(|candidate| candidate.relation == "network");
                    let names = |items: Vec<&Candidate>| {
                        items.into_iter().map(|c| c.name.clone()).collect()
                    };
                    let first = crate::domain_scope::modules::store_names(
                        pool,
                        es,
                        *scope_id,
                        *scope_owner,
                        config,
                        names(suffix),
                        crate::domain_scope::MODULE_LOCAL_INVENTORY,
                        false,
                    )
                    .await;
                    match first {
                        Ok((stored, created)) => crate::domain_scope::modules::store_names(
                            pool,
                            es,
                            *scope_id,
                            *scope_owner,
                            config,
                            names(network),
                            crate::domain_scope::MODULE_LOCAL_INVENTORY,
                            true,
                        )
                        .await
                        .map(|(more, more_created)| (stored + more, created + more_created)),
                        Err(error) => Err(error),
                    }
                } else {
                    crate::domain_scope::modules::store_names(
                        pool,
                        es,
                        *scope_id,
                        *scope_owner,
                        config,
                        crate::domain_scope::modules::certificate_names(
                            &evidence.candidates,
                            &seed,
                        ),
                        module
                            .as_deref()
                            .unwrap_or(crate::domain_scope::MODULE_CT_CRTSH),
                        false,
                    )
                    .await
                };
                match stored {
                    Ok(counts) => stored_assets = Some(counts),
                    Err(error) => {
                        tracing::warn!(event = "DomainAssetStoreFailed", %error, "域名资产写入失败，稍后重试");
                        retry(pool, id, token, "asset_storage").await?;
                        return Ok(true);
                    }
                }
            }
            let state = if evidence.truncated
                || evidence.incomplete_certificates > 0
                || !evidence.source_errors.is_empty()
            {
                "partial"
            } else {
                "succeeded"
            };
            pool.get().await?.execute("UPDATE domain_discovery_job SET status=$3,summary=$4,last_error=NULL,claim_token=NULL,lease_until=NULL,updated_at=NOW() WHERE id=$1 AND claim_token=$2 AND status='running' AND lease_until>NOW() AND automatic_rule IS NULL", &[&id,&token,&state,&json!({"domains":evidence.candidates.len(),"certificates":evidence.certificates.len(),"truncated":evidence.truncated,"incomplete_certificates":evidence.incomplete_certificates,"source_errors":evidence.source_errors,"stored":stored_assets.map(|counts| counts.0),"new_domains":stored_assets.map(|counts| counts.1)})]).await?;
        }
        Err(error) if error.retryable => retry(pool, id, token, error.code).await?,
        Err(error) => fail(pool, id, token, error.code).await?,
    }
    Ok(true)
}
async fn module_claim_active(pool: &Pool, id: Uuid, token: Uuid) -> Result<bool> {
    Ok(pool.get().await?.query_one(
        "SELECT EXISTS(SELECT 1 FROM domain_discovery_job WHERE id=$1 AND claim_token=$2 AND status='running' AND lease_until>NOW() AND domain_scope_job_active(scope_id, scope_revision))",
        &[&id, &token],
    ).await?.get(0))
}

async fn finish_module(pool: &Pool, id: Uuid, token: Uuid, summary: &Value) -> Result<()> {
    let state = if summary["truncated"] == true || summary["partial"] == true {
        "partial"
    } else {
        "succeeded"
    };
    pool.get().await?.execute(
        "UPDATE domain_discovery_job SET status=$3,summary=$4,last_error=NULL,claim_token=NULL,lease_until=NULL,updated_at=NOW() WHERE id=$1 AND claim_token=$2 AND status='running' AND lease_until>NOW() AND domain_scope_job_active(scope_id, scope_revision)",
        &[&id, &token, &state, summary],
    ).await?;
    Ok(())
}

async fn fail(pool: &Pool, id: Uuid, token: Uuid, reason: &'static str) -> Result<()> {
    pool.get().await?.execute("UPDATE domain_discovery_job SET status='failed',last_error=$3,claim_token=NULL,lease_until=NULL,updated_at=NOW() WHERE id=$1 AND claim_token=$2 AND status='running' AND lease_until>NOW()", &[&id,&token,&reason]).await?;
    Ok(())
}
async fn retry(pool: &Pool, id: Uuid, token: Uuid, reason: &'static str) -> Result<()> {
    pool.get().await?.execute("UPDATE domain_discovery_job SET status=CASE WHEN attempts>=3 THEN 'failed' ELSE 'pending' END,last_error=$3,available_at=NOW()+INTERVAL '30 seconds'*attempts,claim_token=NULL,lease_until=NULL,updated_at=NOW() WHERE id=$1 AND claim_token=$2 AND status='running' AND lease_until>NOW()", &[&id,&token,&reason]).await?;
    Ok(())
}

async fn notify_completed(pool: &Pool) -> Result<()> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let rows = tx.query("SELECT id,owner_id,seed,status,summary FROM domain_discovery_job WHERE notify_on_completion AND notified_at IS NULL AND status IN ('succeeded','partial','failed','cancelled') ORDER BY updated_at LIMIT 20 FOR UPDATE SKIP LOCKED", &[]).await?;
    for row in rows {
        let id: Uuid = row.get("id");
        let status: String = row.get("status");
        let seed: String = row.get("seed");
        crate::notification::enqueue_inbox_only(&tx,"task.completed","info",&format!("discovery:{id}:terminal"),"域名发现任务已结束",&format!("{seed} · {status}"),None,json!({"user_id":row.get::<_,i32>("owner_id"),"discovery_job_id":id,"summary":row.get::<_,Value>("summary")})).await?;
        tx.execute(
            "UPDATE domain_discovery_job SET notified_at=NOW() WHERE id=$1",
            &[&id],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

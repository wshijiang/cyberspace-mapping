//! Application composition: infrastructure, domain services, background ownership and HTTP.
pub mod background;
use actix_web::{App, HttpMessage, HttpServer, dev::Service, http::header, web};
use core::panic;
use std::io::{self, IsTerminal};
use tokio::time::{Duration, Instant, MissedTickBehavior, interval_at};
use tracing::{Instrument, error, info};

use crate::admin::{check_default_admin_user, check_system_user, reset_admin_password};
use crate::api_response::ApiErrorMiddleware;
use crate::audit::RequestId;
use crate::backup::BackupManager;
use crate::cli_progress::CliProgressReporter;
use crate::cli_user;
use crate::client_ip::request_ip;
use crate::config::{Clis, SelfChecking};
use crate::elasticsearch::{ElasticsearchService, run_worker as run_elasticsearch_worker};
use crate::elasticsearch_backup::restore_mode::{
    ElasticsearchRestoreModeMiddleware, ElasticsearchRestoreModeState,
    load_runtime_record as load_es_restore_mode_record, parse_env_restore_mode,
    resolve_startup_restore_source, run_reconciler as run_es_restore_mode_reconciler,
};
use crate::frontend::{self, FrontendAssets};
use crate::logs::write::error_diagnostics;
use crate::logs::{self, LogRollingMode};
use crate::maxmind::MaxMindState;
use crate::middlewares::{
    client_ip::ClientIpMiddleware, csrfmiddleware::CsrfMiddleware, hmiddleware::SHeaderM,
    ratelimit::RateLimitMiddleware, smiddleware::AuthMiddleware,
};
use crate::monitor::{self, HealthEvent};
use crate::open_source::OpenSourceCatalog;
use crate::request_log;
use crate::runtime_config::{RuntimeSettings, RuntimeSettingsBootstrap};
use crate::scanner_latency::{self, ScannerLatencyHistory};
use crate::scanner_outage;
use crate::system_maintenance::{
    SystemMaintenanceState, run_reconciler as run_system_maintenance_reconciler,
};
use crate::system_resource_cache::SystemResourceCache;
use crate::target_generated::run_generator;
use crate::tls::build_acceptor;
use crate::trusted_proxy::TrustedProxyState;
use crate::{
    config, db, system_resources::Systems, system_resources::insert_system_status,
    web_support::TemplatesInit,
};

pub async fn run(args: Clis) -> io::Result<()> {
    let mut background = background::BackgroundServices::default();

    if args.command.is_some()
        && (args.reset_admin_password.is_some()
            || args.refresh_ip_intel
            || args.migrate_scan_data_to_elasticsearch
            || args.rebuild_analytics_snapshots
            || args.rebuild_transport_endpoints)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "管理子命令不能与旧维护参数同时使用",
        ));
    }

    if let Some(config::ServerCommand::ProductRules { command }) = args.command.as_ref() {
        return crate::service_products::execute_rules_command(command);
    }

    let (mut config, mut config_check) = match args.config_source {
        config::ConfigSource::File => config::Config::from_file_with_check(&args.config)?,
        config::ConfigSource::Env => config::Config::from_env_with_check()?,
    };
    let env_es_restore_mode = parse_env_restore_mode()?;
    let startup_es_restore_source = resolve_startup_restore_source(
        args.elasticsearch_restore_mode,
        config.elasticsearch.restore_mode,
        env_es_restore_mode,
    );
    if startup_es_restore_source.is_some() {
        config.elasticsearch.restore_mode = true;
    }
    let docker = config::is_docker_deployment();
    let config_source = match args.config_source {
        config::ConfigSource::File => "file",
        config::ConfigSource::Env => "env",
    };
    let deployment = crate::config_check::DeploymentInfo {
        kind: if docker { "docker" } else { "native" }.into(),
        config_source: config_source.into(),
        transport: config.tls.transport().into(),
        listener: Some(config.server.format_listeners()),
    };
    eprintln!(
        "部署方式={} 配置来源={} 连接模式={} 监听={}",
        deployment.kind,
        deployment.config_source,
        deployment.transport,
        deployment.listener.as_deref().unwrap_or_default()
    );
    config_check.deployment = Some(deployment);
    if docker {
        if config.backup.enabled {
            eprintln!(
                "Docker 部署已禁用应用内备份管理，backup.enabled 不生效。请在应用容器外运行备份。"
            );
        }
        config.backup.enabled = false;
        config_check
            .items
            .retain(|item| !item.field.starts_with("backup."));
        config_check
            .public_fields
            .retain(|field| !field.starts_with("backup."));
    }

    let log_file_rolling = match config.log.file_rolling {
        0 => LogRollingMode::Daily,
        1 => LogRollingMode::Hourly,
        2 => LogRollingMode::Minutely,
        _ => LogRollingMode::Never,
    };
    let log_debug_mode = args.debug_model;
    let _guard = if matches!(args.command, Some(config::ServerCommand::Sso { .. })) {
        logs::init::init_with_console(
            &config.log.directory,
            &config.log.file_name,
            &log_file_rolling,
            &log_debug_mode,
            args.terminal_verbose,
            io::stderr,
            io::stderr().is_terminal(),
        )
    } else {
        logs::init::init(
            &config.log.directory,
            &config.log.file_name,
            &log_file_rolling,
            &log_debug_mode,
            args.terminal_verbose,
        )
    };
    info!(target: "server::startup", config_source = ?args.config_source, "启动配置已加载");
    info!(
        target: "server::startup",
        terminal_mode = if args.terminal_verbose { "详细" } else { "精简" },
        "日志系统已启动"
    );
    config_check.emit_startup();
    config.check();
    let request_log_config = config.requests.clone();
    let monitor_config = config.monitor.clone();
    let elasticsearch_config = config.elasticsearch.clone();
    let analytics_snapshot_config = config.analytics_snapshot.clone();
    let automatic_target_config = config.automatic_target.clone();
    let dns_follow_up_config = config.dns_follow_up.clone();
    let frontend_directory = config.frontend.directory.clone();
    let scanner_diagnostics_config = config.scanner_diagnostics.clone();
    let data_import_config = config.data_import.clone();
    let maxmind_directory = config.maxmind.directory.clone();
    let ser_con = config.server.clone();
    let server = config.server;
    let server_listeners = config.tls.validate_server_listeners(&server)?;
    let server_listeners_display = server.format_listeners();
    let server_max_body = server.max_body_size;

    //日志系统配置
    let log = config.log;
    let log_file_directory = log.directory;
    let log_file_name = log.file_name;

    //模板系统配置
    let template = config.templates;
    let template_info = TemplatesInit {
        templates_directory: template.templates_directory,
        templates_name: template.templates_name,
    };

    let db_config = config.database;
    info!(target: "server::startup", init_database_file = %db_config.init_database_file,
        sql_file_path = %db_config.sql_file_path, "数据库 SQL 路径已解析");
    let database_c = db_config.clone();
    let database_c2 = db_config.clone();

    let db_pool = db::create_postgresql_pool(&db_config)
        .await
        .unwrap_or_else(|error_value| {
            let diagnostics = error_diagnostics(error_value.as_ref());
            error!(
                target: "server::startup",
                event = "DatabaseStartupFailed",
                operation = "create_database_pool",
                error_kind = "database",
                error_code = "database_pool_initialization_failed",
                error_message = %diagnostics.error_message,
                error_chain = %diagnostics.error_chain,
                root_cause = %diagnostics.root_cause,
                error_truncated = diagnostics.error_truncated,
                retryable = false,
                outcome = "process_stopping",
                startup_stage = "connection_pool",
                "数据库初始化失败，服务即将终止"
            );
            panic!("数据库初始化失败：{}", diagnostics.error_chain);
        });
    let pool = db_pool.clone();
    let request_log_pool = db_pool.clone();
    let scanner_latency_pool = db_pool.clone();
    if let Some(username) = args.reset_admin_password.as_deref() {
        match reset_admin_password(username, &db_pool, config.pwd_hash.clone()).await {
            Ok(password) => {
                println!(
                    "\n┌─ 管理员密码已重置 ───────────────────────\n│ 用户名：{username}\n│ 新密码：{password}\n│ 请妥善保存；该密码不会写入日志。\n└──────────────────────────────────────────\n"
                );
                return Ok(());
            }
            Err(error) => {
                eprintln!("重置管理员密码失败：{}", error);
                return Err(io::Error::other("重置管理员密码失败"));
            }
        }
    }

    let _storage_lease = crate::scan_migration::acquire_storage_lease(
        &db_config,
        args.migrate_scan_data_to_elasticsearch || args.rebuild_transport_endpoints,
    )
    .await
    .map_err(io::Error::other)?;

    // Running the full startup DDL on each management command can block live workers.
    let sso_storage_ready = matches!(args.command, Some(config::ServerCommand::Sso { .. }))
        && crate::sso::cli::storage_initialized(&db_pool).await?;
    if !sso_storage_ready {
        match db::init_database_table(&db_pool, &db_config.init_database_file).await {
            Ok(_) => info!(target: "server::startup", "数据库结构初始化完成"),
            Err(error_value) => {
                let diagnostics = error_diagnostics(error_value.as_ref());
                error!(
                    target: "server::startup",
                    event = "DatabaseStartupFailed",
                    operation = "initialize_database_schema",
                    error_kind = "database",
                    error_code = "database_schema_initialization_failed",
                    error_message = %diagnostics.error_message,
                    error_chain = %diagnostics.error_chain,
                    root_cause = %diagnostics.root_cause,
                    error_truncated = diagnostics.error_truncated,
                    retryable = false,
                    outcome = "process_stopping",
                    startup_stage = "schema_initialization",
                    "数据库结构初始化失败，服务即将终止"
                );
                panic!("初始化数据库错误：{}", diagnostics.error_chain);
            }
        }
    }
    if args.command.is_none() {
        crate::service_products::management::initialize(
            &db_pool,
            config.product_rules.file.as_deref(),
        )
        .await?;
        if let Err(error) = crate::cdn::store::initialize(&db_pool).await {
            tracing::warn!(event = "CdnStoreInitFailed", %error, "CDN 规则库回退到内置快照");
        }
    }
    if let Some(command) = args.command.as_ref() {
        cli_user::execute(
            command,
            &db_pool,
            config.pwd_hash.clone(),
            &ser_con.encrypt_key,
            &data_import_config,
            &config.data_export,
            (&config.frontend.deployment, config_source),
            &config.sso_trust,
            startup_es_restore_source,
        )
        .await
        .map_err(|error| io::Error::other(format!("管理命令失败：{error}")))?;
        return Ok(());
    }
    let frontend_deployment = web::Data::new(
        crate::frontend_deployment::Deployment::load(
            &db_pool,
            &config.frontend.deployment,
            config_source,
        )
        .await
        .map_err(io::Error::other)?,
    );
    let oidc_provider = web::Data::new(crate::sso::provider::Provider::new(
        config.sso_trust.clone(),
    ));
    let (rebuild_concurrency, rebuild_page_size) = args.transport_rebuild_tuning();
    let elasticsearch_config = if args.rebuild_transport_endpoints {
        ElasticsearchService::transport_rebuild_config(
            elasticsearch_config,
            rebuild_concurrency,
            rebuild_page_size,
        )
    } else {
        elasticsearch_config
    };
    let elasticsearch_service = ElasticsearchService::new(elasticsearch_config)
        .map_err(|error| io::Error::other(format!("创建 Elasticsearch 客户端失败：{error}")))?;
    if args.rebuild_transport_endpoints
        || args.migrate_scan_data_to_elasticsearch
        || args.rebuild_analytics_snapshots
    {
        let db_restore_active = load_es_restore_mode_record(&db_pool)
            .await
            .map(|record| record.enabled)
            .unwrap_or(false);
        if startup_es_restore_source.is_some() || db_restore_active {
            return Err(io::Error::other(
                crate::elasticsearch_backup::ES_RESTORE_MODE_MESSAGE,
            ));
        }
    }
    if args.rebuild_transport_endpoints {
        let mode = args.rebuild_transport_mode.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "必须指定 --rebuild-transport-mode new-index 或 in-place",
            )
        })?;
        eprintln!(
            "[端点投影重建] 参数：模式 {}，并发 {}，分页 {}",
            match mode {
                crate::config::TransportRebuildMode::NewIndex => "new-index",
                crate::config::TransportRebuildMode::InPlace => "in-place",
            },
            rebuild_concurrency,
            rebuild_page_size
        );
        let progress = CliProgressReporter::new("端点投影重建");
        let stop = std::sync::atomic::AtomicBool::new(false);
        let work = elasticsearch_service
            .rebuild_transport_endpoints_controlled(&db_pool, mode, &progress, &stop);
        tokio::pin!(work);
        let interrupt = maintenance_interrupt();
        tokio::pin!(interrupt);
        let mut interrupted = false;
        let mut deadline = None;
        let mut heartbeat = tokio::time::interval(std::time::Duration::from_millis(250));
        let result = loop {
            tokio::select! {
                result = &mut work => break result,
                result = &mut interrupt, if !interrupted => {
                    if let Err(error) = result { break Err(format!("无法监听中断信号：{error}")); }
                    stop.store(true, std::sync::atomic::Ordering::Release);
                    interrupted = true;
                    deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(60));
                    eprintln!("收到停止信号，等待当前页确认；再次运行同一命令将自动恢复");
                }
                _ = heartbeat.tick() => {
                    if _storage_lease.is_closed() { break Err("存储运行锁连接丢失，已停止重建；恢复连接后重新运行".into()); }
                    if deadline.is_some_and(|d|std::time::Instant::now() >= d) { break Err("等待当前页超时；已确认断点保留，重新运行自动恢复".into()); }
                }
            }
        };
        match result {
            Ok(count) => progress.finish(format!(
                "{count} 个执行；{}",
                match mode {
                    crate::config::TransportRebuildMode::NewIndex => "已迁移到新索引，旧索引保留",
                    crate::config::TransportRebuildMode::InPlace =>
                        "已在配置的索引名称上完成原地重建",
                }
            )),
            Err(error) => {
                progress.fail(&error);
                return Err(io::Error::other(error));
            }
        }
        return Ok(());
    }
    if args.migrate_scan_data_to_elasticsearch {
        if args.refresh_ip_intel {
            crate::scan_migration::prepare(&db_pool, &crate::cli_progress::NoopProgressReporter)
                .await
                .map_err(io::Error::other)?;
            let maxmind = MaxMindState::from_directory(&maxmind_directory);
            let progress = CliProgressReporter::new("迁移前刷新 PG IP 情报");
            maxmind
                .refresh_ip_intel_with_progress(&db_pool, &progress)
                .await
                .map_err(|error| io::Error::other(error.to_string()))?;
        }
        let progress = CliProgressReporter::new("扫描数据迁移");
        let report = match elasticsearch_service
            .migrate_scan_data_with_progress(&db_pool, &progress)
            .await
        {
            Ok(report) => report,
            Err(error) => {
                progress.fail(&error);
                return Err(io::Error::other(format!(
                    "迁移扫描数据到 Elasticsearch 失败：{error}"
                )));
            }
        };
        progress.finish(format!(
            "{} 个批次，{} 条观察",
            report.batches, report.observations
        ));
        println!(
            "扫描数据迁移完成：批次 {} 个，观察 {} 条",
            report.batches, report.observations
        );
        return Ok(());
    }
    let es_restore_mode_state = web::Data::new(
        ElasticsearchRestoreModeState::from_database(
            &db_pool,
            startup_es_restore_source,
            elasticsearch_service.clone(),
        )
        .await
        .map_err(|error| {
            io::Error::other(format!("加载 Elasticsearch 备份恢复模式失败：{error}"))
        })?,
    );
    if es_restore_mode_state.is_active() {
        tracing::warn!(
            target: "server::startup",
            event = "ElasticsearchRestoreModeStartupActive",
            startup_source = ?startup_es_restore_source,
            "服务以 Elasticsearch 备份恢复模式启动，已跳过 ES 索引校验；所有与 Elasticsearch 相关的操作将被禁止，待退出该模式后恢复"
        );
    } else {
        elasticsearch_service
            .validate_scan_cutover(&db_pool)
            .await
            .map_err(|error| io::Error::other(format!("扫描存储切换检查失败：{error}")))?;
    }
    if args.rebuild_analytics_snapshots {
        let processed = crate::analytics_snapshot::rebuild_all(
            &db_pool,
            &elasticsearch_service,
            &analytics_snapshot_config,
        )
        .await
        .map_err(|error| io::Error::other(format!("重建分析快照失败：{error}")))?;
        println!("分析快照重建完成：已处理 {processed} 个扫描执行");
        return Ok(());
    }
    let network_proxy =
        crate::network_proxy::GlobalProxyState::initialize(&db_pool, &ser_con.encrypt_key).await;
    let network_proxy_refresh = network_proxy.clone();
    let network_proxy_pool = db_pool.clone();
    let network_proxy_key = ser_con.encrypt_key.clone();
    background.spawn("network-proxy-refresh", async move {
        loop {
            if let Err(error) = network_proxy_refresh
                .refresh(&network_proxy_pool, &network_proxy_key)
                .await
            {
                tracing::warn!(event = "NetworkProxyRefreshFailed", %error);
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
    let human_verification = web::Data::new(
        crate::human_verification::settings::ManagedVerification::initialize(
            db_pool.clone(),
            &ser_con.encrypt_key,
            config.human_verification.clone(),
            network_proxy.clone(),
        )
        .await
        .map_err(|_| io::Error::other("无法加载登录保护配置"))?,
    );
    let web_analytics = web::Data::new(
        crate::web_analytics::settings::ManagedWebAnalytics::initialize(db_pool.clone())
            .await
            .map_err(|_| io::Error::other("无法加载网站分析配置"))?,
    );
    let runtime_settings = RuntimeSettings::load(
        &db_pool,
        RuntimeSettingsBootstrap {
            requests: request_log_config,
            monitor: monitor_config,
            automatic_target: automatic_target_config,
            dns_follow_up: dns_follow_up_config,
            dns_resolvers: Default::default(),
            analytics_snapshot: analytics_snapshot_config,
            report_mail: config.report_mail.clone(),
        },
    )
    .await
    .map_err(|error| io::Error::other(format!("加载运行时配置失败：{error}")))?;
    // Syslog 转发：主管任务（热重载）+ 告警评估 + 状态落库 + 指标清理。
    let syslog_registry = crate::syslog::StatusRegistry::default();
    background.spawn_draining(
        "syslog-forwarder",
        crate::syslog::forwarder::run_supervisor(
            db_pool.clone(),
            runtime_settings.syslog.clone(),
            syslog_registry.clone(),
            network_proxy.clone(),
            background.subscribe(),
        ),
    );
    background.spawn_draining(
        "syslog-alerts",
        crate::syslog::alerts::run_evaluator(
            db_pool.clone(),
            runtime_settings.syslog.clone(),
            background.subscribe(),
        ),
    );
    background.spawn_draining(
        "syslog-backfill",
        crate::syslog::backfill::run_worker(
            db_pool.clone(),
            runtime_settings.syslog.clone(),
            network_proxy.clone(),
            background.subscribe(),
        ),
    );
    background.spawn(
        "syslog-status-persistence",
        crate::syslog::status::run_persistence(
            db_pool.clone(),
            syslog_registry.clone(),
            runtime_settings.syslog.clone(),
        ),
    );
    background.spawn(
        "syslog-metrics-retention",
        crate::syslog::metrics::run_retention(db_pool.clone(), runtime_settings.syslog.clone()),
    );
    // CLI 直接写库的变更也要热生效：定期拉取 syslog 命名空间的更新 revision。
    let syslog_refresh_pool = db_pool.clone();
    let syslog_refresh_config = runtime_settings.syslog.clone();
    background.spawn("syslog-configuration", async move {
        loop {
            if let Ok(client) = syslog_refresh_pool.get().await
                && let Ok(Some(row)) = client
                    .query_opt(
                        "SELECT document, revision FROM runtime_configuration WHERE namespace = 'syslog'",
                        &[],
                    )
                    .await
            {
                let revision: i64 = row.get("revision");
                if revision > syslog_refresh_config.get().await.revision
                    && let Ok(value) = crate::runtime_config::parse_syslog(row.get("document"))
                {
                    syslog_refresh_config.replace(value, revision).await;
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
    let syslog_registry_data = web::Data::new(syslog_registry);
    let report_renderer = web::Data::new(
        crate::reports::service::ReportRenderService::from_database(
            &db_pool,
            config.report_renderer.clone(),
        )
        .await
        .map_err(io::Error::other)?,
    );
    let renderer_refresh = report_renderer.clone();
    let renderer_pool = db_pool.clone();
    background.spawn("renderer-configuration", async move {
        loop {
            if let Err(error) = renderer_refresh.refresh(&renderer_pool).await {
                tracing::warn!(event="ReportRendererRefreshFailed",%error);
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
    let general_pool = db_pool.clone();
    let general_config = runtime_settings.general.clone();
    background.spawn("general-configuration", async move {
        loop {
            match crate::system_time::refresh(&general_pool).await {
                Ok(value) => general_config.replace(value.document, value.revision).await,
                Err(error) => tracing::warn!(event = "GeneralSettingsRefreshFailed", %error),
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
    let trusted_proxy_state = web::Data::new(
        TrustedProxyState::from_database(&db_pool)
            .await
            .map_err(|error| io::Error::other(format!("加载可信代理配置失败：{error}")))?,
    );
    let system_maintenance_state = web::Data::new(
        SystemMaintenanceState::from_database(&db_pool)
            .await
            .map_err(|error| io::Error::other(format!("加载系统维护状态失败：{error}")))?,
    );
    background.spawn(
        "maintenance",
        run_system_maintenance_reconciler(system_maintenance_state.clone(), db_pool.clone()),
    );
    background.spawn(
        "es-restore-mode",
        run_es_restore_mode_reconciler(es_restore_mode_state.clone(), db_pool.clone()),
    );
    background.spawn(
        "scanner-outage",
        scanner_outage::run_worker(
            db_pool.clone(),
            ser_con.encrypt_key.clone(),
            system_maintenance_state.clone(),
            runtime_settings.scanner_health.clone(),
            network_proxy.clone(),
        ),
    );
    if !docker
        && let Ok(client) = db_pool.get().await
        && let Err(error_value) = client
            .execute(
                "UPDATE backup_job SET status = 'failed', finished_at = NOW(), \
                 stderr = CASE WHEN stderr = '' THEN '服务重启，任务执行状态已中断' ELSE stderr END \
                 WHERE status IN ('queued', 'running')",
                &[],
            )
            .await
    {
        let diagnostics = error_diagnostics(&error_value);
        error!(
            event = "BackupJobRecoveryError",
            operation = "recover_interrupted_backup_jobs",
            error_kind = "database",
            error_code = "backup_job_recovery_failed",
            error_message = %diagnostics.error_message,
            error_chain = %diagnostics.error_chain,
            root_cause = %diagnostics.root_cause,
            error_truncated = diagnostics.error_truncated,
            retryable = false,
            outcome = "interrupted_jobs_state_unknown",
        );
    }

    let maxmind_state = MaxMindState::from_directory(&maxmind_directory);

    background.spawn(
        "product-rules",
        crate::service_products::management::run(db_pool.clone()),
    );
    let elasticsearch_data = web::Data::new(elasticsearch_service.clone());
    let health_state = web::Data::new(crate::readiness::HealthState::default());
    if !config.sso_trust.issuer.is_empty() {
        let prune_pool = db_pool.clone();
        background.spawn("oidc-expiry", async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                if let Err(error) = crate::sso::browser::prune(&prune_pool).await {
                    tracing::warn!(event = "OidcExpiryCleanupFailed", reason = error.code);
                }
            }
        });
    }
    background.spawn(
        "readiness",
        crate::readiness::run(
            health_state.clone(),
            db_pool.clone(),
            elasticsearch_service.clone(),
        ),
    );
    if elasticsearch_service.enabled() {
        background.spawn(
            "product-rule-backfill",
            crate::elasticsearch::product_rules::run(
                elasticsearch_service.clone(),
                db_pool.clone(),
            ),
        );
        background.spawn(
            "asset-projection",
            run_elasticsearch_worker(elasticsearch_service.clone(), db_pool.clone()),
        );
    }
    background.spawn(
        "analytics-snapshot",
        crate::analytics_snapshot::run_worker(
            runtime_settings.analytics_snapshot.clone(),
            db_pool.clone(),
            elasticsearch_service.clone(),
        ),
    );
    background.spawn(
        "analytics-page",
        crate::analytics_page::run_worker(
            runtime_settings.analytics_snapshot.clone(),
            db_pool.clone(),
        ),
    );
    background.spawn(
        "search-freshness",
        crate::target_generated::search::run_freshness_worker(db_pool.clone()),
    );

    background.spawn_draining(
        "notification-worker",
        crate::notification::run(
            db_pool.clone(),
            ser_con.encrypt_key.clone(),
            system_maintenance_state.clone(),
            background.subscribe(),
            network_proxy.clone(),
        ),
    );
    background.spawn_draining(
        "feishu-binding",
        crate::notification::run_feishu_binding(
            db_pool.clone(),
            ser_con.encrypt_key.clone(),
            background.subscribe(),
            network_proxy.clone(),
        ),
    );
    background.spawn_draining(
        "report-worker",
        crate::reports::run_worker(
            db_pool.clone(),
            ser_con.encrypt_key.clone(),
            runtime_settings.analytics_snapshot.clone(),
            system_maintenance_state.clone(),
            report_renderer.get_ref().clone(),
            background.subscribe(),
            network_proxy.clone(),
        ),
    );

    info!(target: "server::startup", "正在检查系统账户");

    check_system_user(&db_pool).await;

    background.spawn(
        "automatic-target",
        run_generator(runtime_settings.automatic_target.clone(), db_pool.clone()),
    );

    // 定义密码加密相关配置文件
    let pwd_h = config.pwd_hash;

    check_default_admin_user(&db_pool, pwd_h.clone()).await;

    let mail_c = config.email_config;

    let monitor_handle = monitor::MonitorHandle::new_managed(
        runtime_settings.monitor.get().await,
        db_pool.clone(),
        ser_con.encrypt_key.clone(),
        &mut background,
    );
    elasticsearch_service.set_monitor(Some(monitor_handle.clone()));
    let health_settings = runtime_settings.clone();
    let health_pool = db_pool.clone();
    let health_monitor = monitor_handle.clone();
    background.spawn("health-configuration", async move {
        loop {
            match health_settings.refresh_health(&health_pool).await {
                Ok(()) => {
                    let current = health_settings.monitor.get().await;
                    health_monitor.replace_config(current.value, current.revision);
                }
                Err(error) => tracing::warn!(event = "HealthPolicyRefreshFailed", %error),
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    let mut first_tls = if config.tls.enabled {
        Some(build_acceptor(&config.tls)?)
    } else {
        None
    };
    let tls_config = web::Data::new(config.tls);
    let bundled_frontend = frontend_deployment.active.bundled();
    let frontend_assets = web::Data::new(if bundled_frontend {
        FrontendAssets::new(&frontend_directory)
    } else {
        FrontendAssets::external(&frontend_directory)
    });

    let sys = Systems::new().map_err(io::Error::other)?;
    let sys_2 = sys.clone();
    let system_resource_cache = SystemResourceCache::new();
    let system_resource_cache_data = web::Data::new(system_resource_cache.clone());
    let maxmind_state = web::Data::new(maxmind_state);
    let generation_data = web::Data::new(crate::task_generation::GenerationData::new(
        &maxmind_directory,
        maxmind_state.clone(),
    ));
    background.spawn_draining(
        "target-monitor",
        crate::target_monitor::run(
            db_pool.clone(),
            elasticsearch_service.clone(),
            system_maintenance_state.clone(),
            background.subscribe(),
        ),
    );
    background.spawn(
        "scanner-task-generation",
        crate::task_generation::run(
            db_pool.clone(),
            generation_data.clone(),
            runtime_settings.automatic_target.clone(),
            system_maintenance_state.clone(),
        ),
    );
    background.spawn(
        "scan-routing",
        crate::scan_control::routing::run_planner(
            db_pool.clone(),
            maxmind_state.clone(),
            system_maintenance_state.clone(),
        ),
    );
    background.spawn(
        "scan-shard-refill",
        crate::scan_control::sharding::run_refill_worker(
            db_pool.clone(),
            system_maintenance_state.clone(),
        ),
    );
    let runtime_settings = web::Data::new(runtime_settings);
    let automatic_target_service = web::Data::new(runtime_settings.automatic_target.clone());
    let dns_follow_up = web::Data::new(runtime_settings.dns_follow_up.clone());
    let security = web::Data::new(config.security);
    let analytics_snapshot = web::Data::new(runtime_settings.analytics_snapshot.clone());
    let statistics_service = web::Data::new(crate::statistics::StatisticsService::new());
    let statistics_settings = runtime_settings.statistics_cache.get().await;
    statistics_service.apply(statistics_settings.value, statistics_settings.revision);
    let statistics_refresh = statistics_service.clone();
    let statistics_pool = db_pool.clone();
    background.spawn("statistics-configuration", async move {
        loop {
            if let Err(error) = statistics_refresh.refresh(&statistics_pool).await {
                tracing::warn!(event="StatisticsConfigRefreshFailed", %error);
            }
            if let Err(error) = statistics_refresh.publish_status(&statistics_pool).await {
                tracing::warn!(event="StatisticsStatusPublishFailed", %error);
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
    background.spawn(
        "domain-discovery",
        crate::domain_discovery::run(
            db_pool.clone(),
            elasticsearch_service.clone(),
            system_maintenance_state.clone(),
            ser_con.encrypt_key.clone(),
            network_proxy.clone(),
            config.federation.enabled,
        ),
    );
    background.spawn(
        "domain-scope-scheduler",
        crate::domain_scope::scheduler::run(
            db_pool.clone(),
            elasticsearch_service.clone(),
            system_maintenance_state.clone(),
        ),
    );
    background.spawn(
        "cdn-feed-refresh",
        crate::cdn::feeds::run_scheduler(db_pool.clone(), network_proxy.clone()),
    );
    background.spawn(
        "cdn-rebuild",
        crate::cdn::rebuild::run_worker(db_pool.clone(), elasticsearch_service.clone()),
    );
    background.spawn(
        "cdn-multi-view-dns",
        crate::cdn::multi_view::run_scheduler(
            db_pool.clone(),
            elasticsearch_service.clone(),
            maxmind_state.clone(),
        ),
    );
    let rate_limiter = RateLimitMiddleware::default();
    background.spawn(
        "open-api",
        crate::open_api::run_worker(
            db_pool.clone(),
            elasticsearch_service.clone(),
            ser_con.encrypt_key.as_bytes().to_vec(),
        ),
    );
    let open_source_catalog = web::Data::new(
        OpenSourceCatalog::from_embedded()
            .map_err(|error| io::Error::other(format!("开源项目清单格式错误: {error}")))?,
    );
    let backup_manager = web::Data::new(BackupManager::new(config.backup, !docker));

    info!(target: "server::startup",
        address = %server_listeners_display,
        log_directory = %log_file_directory,
        log_file = %log_file_name,
        log_rolling_mode = log.file_rolling,
        debug = log_debug_mode,
        template_directory = %template_info.templates_directory,
        template_name = %template_info.templates_name,
        frontend_directory = %frontend_directory.display(),
        bundled_frontend,
        maxmind_directory = %maxmind_directory.display(),
        automatic_target_enabled = automatic_target_service.get().await.value.enabled,
        status_interval_seconds = log.status_duration,
        "服务配置就绪"
    );

    // 暂时取消等待
    // 计算下一个 2 分钟整点
    // let now = Utc::now();
    // let next_minute = ((now.minute() / 2) + 1) * 2; // 下一个偶数分钟
    // let start_time = Utc::now()
    //     .with_minute(next_minute % 60).unwrap()
    //     .with_second(0).unwrap()
    //     .with_nanosecond(0).unwrap();

    // let delay = (start_time.timestamp_millis() - now.timestamp_millis()) as u64;

    // 从整点开始，每隔一段时间 tick 一次，该时间由配置文件指定
    background.spawn(
        "session-retention",
        crate::login::run_session_expiration(db_pool.clone()),
    );
    background.spawn("system-resource-sampling", async move {
        let mut ticker = interval_at(
            Instant::now() + Duration::from_millis(0),
            Duration::from_secs(log.status_duration),
        );
        // 依赖偶发变慢时跳过已错过的周期，避免恢复后立即突发执行多次采集。
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            ticker.tick().await;
            match insert_system_status(
                &db_pool,
                database_c.db_name.clone(),
                &database_c.sql_file_path,
                sys.clone(),
                &elasticsearch_service,
                &system_resource_cache,
            )
            .await
            {
                Ok(_) => (),
                Err(e) => {
                    let diagnostics = error_diagnostics(e.as_ref());
                    error!(
                        event = "SystemStatusInsertError",
                        operation = "insert_system_status",
                        error_kind = "database",
                        error_code = "system_status_insert_failed",
                        error_message = %diagnostics.error_message,
                        error_chain = %diagnostics.error_chain,
                        root_cause = %diagnostics.root_cause,
                        error_truncated = diagnostics.error_truncated,
                        retryable = true,
                        outcome = "sample_dropped",
                        retry_after_ms = log.status_duration.saturating_mul(1_000),
                    )
                }
            };
            // TODO: 监控逻辑
        }
    });

    // 请求日志采集：有界 channel + 后台 writer（永不退出）+ 定期清理。
    let (request_log_tx, request_log_rx) =
        tokio::sync::mpsc::channel(request_log::CHANNEL_CAPACITY);
    background.spawn(
        "request-log-writer",
        request_log::run_writer(request_log_pool.clone(), request_log_rx),
    );
    background.spawn(
        "request-log-retention",
        request_log::run_retention(request_log_pool.clone(), runtime_settings.requests.clone()),
    );

    let (scanner_latency_history, scanner_latency_rx) = ScannerLatencyHistory::channel();
    background.spawn(
        "scanner-latency-writer",
        scanner_latency::run_writer(scanner_latency_pool.clone(), scanner_latency_rx),
    );
    background.spawn(
        "scanner-latency-retention",
        scanner_latency::run_retention(scanner_latency_pool, scanner_latency::RETENTION_DAYS),
    );

    let scanner_diagnostics =
        crate::scanner_diagnostics::Diagnostics::new(scanner_diagnostics_config).await?;
    background.spawn(
        "scanner-diagnostics",
        crate::scanner_diagnostics::run_worker(
            pool.clone(),
            scanner_diagnostics.clone(),
            system_maintenance_state.clone(),
        ),
    );
    let scanner_diagnostics_data = web::Data::new(scanner_diagnostics);
    background.spawn(
        "data-import",
        crate::data_import::worker::run_worker(
            pool.clone(),
            data_import_config.clone(),
            maxmind_state.clone(),
            elasticsearch_data.clone(),
            dns_follow_up.clone(),
            system_maintenance_state.clone(),
            ser_con.encrypt_key.clone(),
            security.scanner_token_pepper.clone(),
        ),
    );
    crate::data_export::settings::init(&pool, &config.data_export)
        .await
        .map_err(|error| io::Error::other(format!("加载导出配置失败：{error}")))?;
    let export_storage = web::Data::new(crate::data_export::storage::Storage::new(
        network_proxy.clone(),
        &ser_con.encrypt_key,
    ));
    background.spawn(
        "data-export-cleanup",
        crate::data_export::worker::run_cleanup(
            pool.clone(),
            config.data_export.retention_days,
            export_storage.clone(),
        ),
    );
    background.spawn(
        "data-export",
        crate::data_export::worker::run_worker(
            pool.clone(),
            config.data_export.clone(),
            elasticsearch_data.clone(),
            system_maintenance_state.clone(),
            runtime_settings.general.clone(),
            export_storage.clone(),
        ),
    );
    let federation_config = config.federation.clone();
    let federation_policy = web::Data::new(runtime_settings.federation.clone());
    background.spawn(
        "federation",
        crate::federation::worker::run_worker(
            pool.clone(),
            federation_config.clone(),
            maxmind_state.clone(),
            elasticsearch_data.clone(),
            dns_follow_up.clone(),
            federation_policy.clone(),
            system_maintenance_state.clone(),
            network_proxy.clone(),
            ser_con.encrypt_key.clone(),
            security.scanner_token_pepper.clone(),
        ),
    );
    let federation_service = web::Data::new(crate::federation::search::FederationService {
        pool: pool.clone(),
        config: federation_config,
        policy: runtime_settings.federation.clone(),
        maxmind: maxmind_state.clone(),
        elasticsearch: elasticsearch_data.clone(),
        dns_follow_up: runtime_settings.dns_follow_up.clone(),
        maintenance: system_maintenance_state.clone(),
        network_proxy: network_proxy.clone(),
        encrypt_key: ser_con.encrypt_key.clone(),
        pepper: security.scanner_token_pepper.clone(),
        run_gate: std::sync::Arc::new(tokio::sync::Semaphore::new(16)),
    });
    background.spawn(
        "threat-intelligence",
        crate::threat_intel::run(
            pool.clone(),
            system_maintenance_state.clone(),
            ser_con.encrypt_key.clone(),
            network_proxy.clone(),
        ),
    );

    let sse_pool = pool.clone();
    let sse_config = runtime_settings.sse.clone();
    background.spawn("sse-configuration", async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            if let Err(error) = crate::sse_settings::refresh(&sse_pool, &sse_config).await {
                tracing::warn!(event = "SseSettingsRefreshFailed", %error);
            }
        }
    });
    let resource_events = web::Data::new(crate::realtime::ResourceEvents::new(
        runtime_settings.sse.clone(),
    ));
    background.spawn(
        "resource-events",
        crate::realtime::listen(database_c2.clone(), resource_events.get_ref().clone()),
    );
    background.spawn(
        "resource-presence",
        crate::realtime::sample_presence(pool.clone(), resource_events.get_ref().clone()),
    );
    background.spawn(
        "resource-backup",
        crate::realtime::sample_backup(backup_manager.clone(), resource_events.get_ref().clone()),
    );
    let tls_bind_config = tls_config.clone();
    let renderer_shutdown = report_renderer.clone();
    let http_server = HttpServer::new(move || {
        let request_log_tx = request_log_tx.clone();
        let runtime_settings = runtime_settings.clone();
        let monitor_handle = monitor_handle.clone();

        App::new()
            .app_data(resource_events.clone())
            .app_data(human_verification.clone())
            .app_data(web_analytics.clone())
            .app_data(health_state.clone())
            .app_data(tls_config.clone())
            .app_data(web::Data::new(config_check.clone()))
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(template_info.clone()))
            .app_data(web::Data::new(sys_2.clone()))
            .app_data(system_resource_cache_data.clone())
            .app_data(web::Data::new(database_c2.clone()))
            .app_data(web::Data::new(pwd_h.clone()))
            .app_data(web::Data::new(mail_c.clone()))
            .app_data(web::Data::new(ser_con.clone()))
            .app_data(web::Data::new(monitor_handle.clone()))
            .app_data(maxmind_state.clone())
            .app_data(automatic_target_service.clone())
            .app_data(generation_data.clone())
            .app_data(dns_follow_up.clone())
            .app_data(open_source_catalog.clone())
            .app_data(backup_manager.clone())
            .app_data(elasticsearch_data.clone())
            .app_data(es_restore_mode_state.clone())
            .app_data(web::Data::new(network_proxy.clone()))
            .app_data(trusted_proxy_state.clone())
            .app_data(system_maintenance_state.clone())
            .app_data(security.clone())
            .app_data(analytics_snapshot.clone())
            .app_data(statistics_service.clone())
            .app_data(runtime_settings.clone())
            .app_data(syslog_registry_data.clone())
            .app_data(report_renderer.clone())
            .app_data(web::Data::new(scanner_latency_history.clone()))
            .app_data(frontend_assets.clone())
            .app_data(frontend_deployment.clone())
            .app_data(oidc_provider.clone())
            .app_data(scanner_diagnostics_data.clone())
            .app_data(web::Data::new(data_import_config.clone()))
            .app_data(web::Data::new(config.data_export.clone()))
            .app_data(export_storage.clone())
            .app_data(federation_service.clone())
            .app_data(web::JsonConfig::default().limit(server_max_body))
            .wrap(ElasticsearchRestoreModeMiddleware)
            .wrap(CsrfMiddleware)
            .wrap(SHeaderM)
            .wrap(AuthMiddleware)
            .wrap(rate_limiter.clone())
            .wrap(crate::error_page::PageErrorMiddleware)
            .wrap(ApiErrorMiddleware)
            .wrap(actix_web::middleware::from_fn(
                crate::frontend_deployment::cors,
            ))
            .wrap_fn(move |req, service| {
                let request_id = req
                    .headers()
                    .get("X-Request-ID")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| uuid::Uuid::parse_str(value).ok())
                    .unwrap_or_else(uuid::Uuid::new_v4);
                req.extensions_mut().insert(RequestId(request_id));
                let response_request_id = header::HeaderValue::from_str(&request_id.to_string())
                    .expect("UUID is a valid header value");

                // 请求日志采集：service.call 前抓取元数据，响应后抓取状态码与耗时。
                let path = crate::reports::redact_mail_image_path(req.path()).to_owned();
                let is_scanner_heartbeat = path == "/api/scanner/heartbeat";
                let latency_probe = (is_scanner_heartbeat
                    && req
                        .headers()
                        .get("NM-Latency-Version")
                        .and_then(|value| value.to_str().ok())
                        == Some("1"))
                .then(|| {
                    req.headers()
                        .get("NM-Latency-Probe")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| uuid::Uuid::parse_str(value).ok())
                })
                .flatten();
                let is_health_probe = path == "/healthz";
                let actor = std::sync::Arc::new(std::sync::Mutex::new(None));
                req.extensions_mut()
                    .insert(request_log::RequestActor(actor.clone()));
                let reason = std::sync::Arc::new(std::sync::Mutex::new(None));
                req.extensions_mut()
                    .insert(request_log::RequestReason(reason.clone()));
                let heartbeat_timings = is_scanner_heartbeat.then(|| {
                    let slot = std::sync::Arc::new(std::sync::Mutex::new(None));
                    req.extensions_mut()
                        .insert(crate::handlers::task::HeartbeatPhaseTimingsSlot(
                            slot.clone(),
                        ));
                    slot
                });
                let method = req.method().to_string();
                let client_ip = request_ip(req.request());
                let user_agent = req
                    .headers()
                    .get(header::USER_AGENT)
                    .and_then(|value| value.to_str().ok())
                    .map(|value| value.chars().take(512).collect::<String>());
                let started = std::time::Instant::now();

                // 用 request_id 建立 tracing span，使请求处理链路上的所有日志自动携带该 id，
                // 无需在每个日志宏里手动重复写 request_id。
                let span = tracing::info_span!("http_request", request_id = %request_id);
                let future = service.call(req).instrument(span);
                let request_log_tx = request_log_tx.clone();
                let runtime_settings = runtime_settings.clone();
                let monitor_handle = monitor_handle.clone();
                async move {
                    let mut response = future.await?;
                    response.headers_mut().insert(
                        header::HeaderName::from_static("x-request-id"),
                        response_request_id,
                    );
                    let heartbeat_phase = heartbeat_timings.as_ref().and_then(|slot| {
                        *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
                    });
                    let total_elapsed = started.elapsed();
                    let server_elapsed = heartbeat_phase
                        .map(|phase| phase.handler_started.elapsed())
                        .unwrap_or(total_elapsed);
                    let body_wait_ms = heartbeat_phase.map(|phase| {
                        phase
                            .handler_started
                            .saturating_duration_since(started)
                            .as_millis() as u64
                    });
                    if response.status().is_success()
                        && let Some(probe_id) = latency_probe
                    {
                        let processing_us = server_elapsed.as_micros();
                        let sent_at_ms = crate::clock::get_unix_epoch_ms();
                        response.headers_mut().insert(
                            header::HeaderName::from_static("nm-latency-version"),
                            header::HeaderValue::from_static("1"),
                        );
                        response.headers_mut().insert(
                            header::HeaderName::from_static("nm-latency-probe"),
                            header::HeaderValue::from_str(&probe_id.to_string())
                                .expect("UUID is a valid header value"),
                        );
                        response.headers_mut().insert(
                            header::HeaderName::from_static("nm-server-processing-us"),
                            header::HeaderValue::from_str(&processing_us.to_string())
                                .expect("integer is a valid header value"),
                        );
                        response.headers_mut().insert(
                            header::HeaderName::from_static("nm-server-sent-at-ms"),
                            header::HeaderValue::from_str(&sent_at_ms.to_string())
                                .expect("integer is a valid header value"),
                        );
                    }
                    // 健康告警与请求日志独立：关闭访问日志不得关闭 5xx/慢请求监控。
                    {
                        let status = response.status().as_u16();
                        let (error_level, error_type) = request_log::classify_status(status);
                        let reason_code = reason
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .clone();
                        let elapsed = server_elapsed;
                        let duration_ms = i32::try_from(elapsed.as_millis()).ok();
                        let duration_us = i64::try_from(elapsed.as_micros()).ok();
                        let route_pattern = response.request().match_pattern();
                        let actor = actor
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .take();
                        let (actor_id, actor_name) = match actor {
                            Some((id, name)) => (Some(id), Some(name)),
                            None => (None, None),
                        };

                        if let Some(wait_ms) = body_wait_ms.filter(|&ms| ms >= 2_000) {
                            tracing::warn!(
                                event = "ScannerHeartbeatSlowBodyRead",
                                request_id = %request_id,
                                client_ip = ?client_ip,
                                status,
                                body_wait_ms = wait_ms,
                                server_processing_ms = server_elapsed.as_millis() as u64,
                                total_ms = total_elapsed.as_millis() as u64,
                                "scanner heartbeat request body arrived slowly over the network"
                            );
                        }

                        if status >= 500
                            || (status >= 400
                                && (path.starts_with("/api/totp/")
                                    || path == "/api/login"
                                    || path == "/api/scanner/register"))
                        {
                            tracing::warn!(
                                event = "request_completed",
                                request_id = %request_id,
                                method,
                                path,
                                status,
                                duration_us = ?duration_us,
                                reason_code = ?reason_code,
                                actor_user_id = ?actor_id,
                            );
                        }

                        // 健康探针不重复生成请求告警；依赖变化由 readiness 后台任务记录。
                        if !is_health_probe {
                            let monitor = &monitor_handle;
                            let monitor_route = route_pattern.as_deref().unwrap_or("(unmatched)");
                            let slow_rule = duration_ms.and_then(|value| {
                                monitor.classify_request(&method, monitor_route, i64::from(value))
                            });
                            let is_expected_maintenance =
                                response.headers().contains_key("nm-maintenance-version")
                                    || response.headers().contains_key(
                                        crate::elasticsearch_backup::ES_RESTORE_MODE_HEADER,
                                    );
                            let is_server_error = monitor.server_error_enabled()
                                && status >= 500
                                && !is_expected_maintenance;
                            if slow_rule.is_some() || is_server_error {
                                let client_ip_str = client_ip.map(|ip| ip.to_string());
                                let actor_name_str = actor_name.clone();
                                if let Some(applied) = slow_rule {
                                    let measured_ms =
                                        duration_ms.map(i64::from).unwrap_or_default();
                                    let severity = applied
                                        .rule
                                        .severity(measured_ms as f64)
                                        .unwrap_or("warning");
                                    let mut event = HealthEvent::slow_request(
                                        &method,
                                        monitor_route,
                                        status,
                                        measured_ms,
                                        request_id,
                                        client_ip_str.clone(),
                                        actor_name_str.clone(),
                                    )
                                    .with_rule(applied);
                                    if let Some(phase) = heartbeat_phase {
                                        let wait_ms = body_wait_ms.unwrap_or(0);
                                        event.details.extend([
                                            ("请求体读取等待".into(), format!("{wait_ms} ms")),
                                            (
                                                "连接池等待".into(),
                                                format!("{} ms", phase.pool_wait_ms),
                                            ),
                                            (
                                                "状态事务耗时".into(),
                                                format!("{} ms", phase.state_tx_ms),
                                            ),
                                            (
                                                "租约续期耗时".into(),
                                                format!("{} ms", phase.lease_tx_ms),
                                            ),
                                            (
                                                "诊断任务查询耗时".into(),
                                                format!("{} ms", phase.diagnostics_ms),
                                            ),
                                            (
                                                "服务端处理耗时".into(),
                                                format!("{} ms", phase.handler_ms),
                                            ),
                                        ]);
                                        tracing::warn!(
                                            event = "SlowScannerHeartbeat",
                                            request_id = %request_id,
                                            client_ip = ?client_ip,
                                            status,
                                            measured_ms,
                                            body_wait_ms = wait_ms,
                                            pool_wait_ms = phase.pool_wait_ms,
                                            state_tx_ms = phase.state_tx_ms,
                                            lease_tx_ms = phase.lease_tx_ms,
                                            diagnostics_ms = phase.diagnostics_ms,
                                            handler_ms = phase.handler_ms,
                                            "scanner heartbeat exceeded slow request threshold"
                                        );
                                    }
                                    event.severity = severity;
                                    monitor.emit(event);
                                }
                                if is_server_error {
                                    monitor.emit(HealthEvent::server_error(
                                        &method,
                                        monitor_route,
                                        status,
                                        duration_ms.map(i64::from),
                                        request_id,
                                        client_ip_str,
                                        actor_name_str,
                                    ));
                                }
                            }
                        }

                        if request_log::should_capture(&path, response.status())
                            && runtime_settings.requests.get().await.value.enabled
                        {
                            let entry = request_log::RequestLogEntry {
                                request_id,
                                occurred_at: chrono::Utc::now(),
                                http_method: method,
                                request_path: path,
                                route_pattern,
                                status_code: status as i16,
                                duration_ms,
                                duration_us,
                                client_ip,
                                user_agent,
                                actor_id,
                                actor_name,
                                error_level: error_level.to_owned(),
                                error_type: error_type.map(str::to_owned),
                                reason_code,
                            };
                            if request_log_tx.try_send(entry).is_err() {
                                let dropped = request_log::record_enqueue_drop();
                                if dropped.is_power_of_two() {
                                    tracing::warn!(
                                        event = "RequestLogEnqueueDropped",
                                        operation = "enqueue_request_log",
                                        reason_code = "request_log_queue_unavailable",
                                        dropped_total = dropped,
                                        request_id = %request_id,
                                    );
                                }
                            }
                        }
                    }
                    Ok(response)
                }
            })
            // 最外层先按可信代理规则解析一次来源 IP，供请求日志、限流、认证与审计复用。
            .wrap(ClientIpMiddleware::new(trusted_proxy_state.clone()))
            .configure(crate::http::configure)
            .configure(|cfg| {
                if bundled_frontend {
                    frontend::configure(cfg);
                    frontend::configure_assets(cfg, &frontend_directory);
                    cfg.route(
                        "/runtime-config.json",
                        web::get().to(crate::frontend_deployment::manifest),
                    );
                }
            })
            .default_service(web::to(crate::handlers::utils::not_found))
    });
    let scheme = if tls_bind_config.enabled {
        "https"
    } else {
        "http"
    };
    let bound_listeners = bind_tcp_listeners(&server_listeners, tls_bind_config.enabled)?;
    let mut http_server = http_server;
    let mut bound_addresses = Vec::with_capacity(bound_listeners.len());
    for (local_addr, tcp_listener) in bound_listeners {
        http_server = if tls_bind_config.enabled {
            let acceptor = match first_tls.take() {
                Some(acceptor) => acceptor,
                None => build_acceptor(tls_bind_config.get_ref())?,
            };
            http_server.listen_openssl(tcp_listener, acceptor)?
        } else {
            http_server.listen(tcp_listener)?
        };
        bound_addresses.push(local_addr.to_string());
    }
    info!(
        target: "server::startup",
        listeners = ?bound_addresses,
        scheme,
        "HTTP 监听已绑定"
    );
    let server_result = http_server.run().await;
    background
        .shutdown(std::time::Duration::from_secs(150))
        .await;
    if let Err(error) = renderer_shutdown
        .registry()
        .shutdown(std::time::Duration::from_secs(30))
        .await
    {
        tracing::warn!(event="ReportRendererShutdownFailed",%error);
    }
    server_result
}

async fn maintenance_interrupt() -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result=tokio::signal::ctrl_c()=>result,
            _=terminate.recv()=>Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

fn bind_tcp_listeners(
    listeners: &[config::ListenAddress],
    allow_hostname_resolution: bool,
) -> io::Result<Vec<(std::net::SocketAddr, std::net::TcpListener)>> {
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

    if listeners.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "监听地址为空"));
    }
    let mut targets = Vec::with_capacity(listeners.len());
    let mut seen = std::collections::HashSet::with_capacity(listeners.len());
    for listener in listeners {
        if let Ok(ip) = listener.host.parse::<IpAddr>() {
            let addr = SocketAddr::new(ip, listener.port);
            if seen.insert(addr) {
                targets.push(addr);
            }
        } else if allow_hostname_resolution {
            let resolved: Vec<SocketAddr> = (listener.host.as_str(), listener.port)
                .to_socket_addrs()
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("解析监听地址 {listener} 失败: {error}"),
                    )
                })?
                .collect();
            if resolved.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("监听地址 {listener} 未解析到任何套接字地址"),
                ));
            }
            for addr in resolved {
                if seen.insert(addr) {
                    targets.push(addr);
                }
            }
        } else {
            // Bind the same parsed IP that passed validation; never resolve a hostname here.
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("非 TLS 模式不允许使用主机名监听: {listener}"),
            ));
        }
    }

    let mut bound = Vec::with_capacity(targets.len());
    for &addr in &targets {
        // When both IPv4 and IPv6 addresses are configured on the same port
        // (e.g. 0.0.0.0:9999 and [::]:9999), set IPV6_V6ONLY=true on IPv6 sockets
        // so dual-stack Linux kernels do not reject the second bind with EADDRINUSE.
        let only_v6 = addr.is_ipv6()
            && targets
                .iter()
                .any(|other| other.is_ipv4() && other.port() == addr.port());
        let listener = create_tcp_listener(addr, only_v6).map_err(|error| {
            io::Error::new(error.kind(), format!("绑定监听地址 {addr} 失败: {error}"))
        })?;
        let local_addr = listener.local_addr().unwrap_or(addr);
        bound.push((local_addr, listener));
    }
    Ok(bound)
}

fn create_tcp_listener(
    addr: std::net::SocketAddr,
    only_v6: bool,
) -> io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};

    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        if only_v6 {
            socket.set_only_v6(true)?;
        } else {
            #[cfg(windows)]
            let _ = socket.set_only_v6(false);
        }
    }
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(socket.into())
}

#[cfg(test)]
mod bind_tests {
    use super::bind_tcp_listeners;
    use crate::config::ListenAddress;
    use actix_web::{App, HttpResponse, HttpServer, web};

    #[actix_web::test]
    async fn http_server_binds_and_serves_multiple_addresses() {
        let listeners = vec![
            ListenAddress {
                host: "127.0.0.1".into(),
                port: 0,
            },
            ListenAddress {
                host: "127.0.0.2".into(),
                port: 0,
            },
        ];
        let bound = bind_tcp_listeners(&listeners, false).unwrap();
        assert_eq!(bound.len(), 2);

        let mut server = HttpServer::new(|| {
            App::new().route(
                "/ping",
                web::get().to(|| async { HttpResponse::Ok().body("pong") }),
            )
        })
        .workers(1);
        let mut urls = Vec::with_capacity(bound.len());
        for (addr, tcp_listener) in bound {
            urls.push(format!("http://{addr}/ping"));
            server = server.listen(tcp_listener).unwrap();
        }
        let running = server.run();
        let handle = running.handle();
        let server_task = tokio::spawn(running);

        let client = reqwest::Client::new();
        for url in urls {
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(response.status(), reqwest::StatusCode::OK);
            assert_eq!(response.text().await.unwrap(), "pong");
        }

        handle.stop(false).await;
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn plaintext_binding_never_resolves_hostnames() {
        let listeners = vec![ListenAddress {
            host: "localhost".into(),
            port: 0,
        }];
        assert!(bind_tcp_listeners(&listeners, false).is_err());
    }

    #[test]
    fn ipv4_and_ipv6_wildcards_can_share_the_same_port() {
        // Reserve an ephemeral IPv4 port first, then release it to test dual-bind.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        // Skip if IPv6 is disabled on the host.
        if std::net::TcpListener::bind(("::1", 0)).is_err() {
            return;
        }
        let listeners = vec![
            ListenAddress {
                host: "0.0.0.0".into(),
                port,
            },
            ListenAddress {
                host: "::".into(),
                port,
            },
        ];
        let bound = bind_tcp_listeners(&listeners, true).unwrap();
        assert_eq!(bound.len(), 2);
        assert!(
            bound
                .iter()
                .any(|(addr, _)| addr.is_ipv4() && addr.port() == port)
        );
        assert!(
            bound
                .iter()
                .any(|(addr, _)| addr.is_ipv6() && addr.port() == port)
        );
    }
}

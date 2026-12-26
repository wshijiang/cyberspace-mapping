//! HTTP route composition by business domain.
use crate::handlers;
use actix_web::web;

pub fn configure(cfg: &mut web::ServiceConfig) {
    crate::error_page::configure(cfg);
    crate::config_groups::configure(cfg);
    crate::realtime::configure(cfg);
    crate::readiness::configure(cfg);
    crate::service_products::management::configure(cfg);
    crate::frontend_deployment::configure(cfg);
    crate::open_api::configure(cfg);
    crate::notification::configure(cfg);
    crate::target_monitor::configure(cfg);
    crate::task_generation::configure(cfg);
    crate::domain_discovery::configure(cfg);
    crate::domain_scope::configure(cfg);
    crate::cdn::routes::configure(cfg);
    crate::threat_intel::configure(cfg);
    reports(cfg);
    identity(cfg);
    analytics(cfg);
    operations(cfg);
    configuration(cfg);
    assets(cfg);
    scanning(cfg);
    data_import(cfg);
    data_export(cfg);
    federation(cfg);
    cfg.service(handlers::modules::status)
        .service(handlers::modules::publish);
    #[cfg(feature = "rir")]
    cfg.service(handlers::utils::update_rir);
}

fn reports(cfg: &mut web::ServiceConfig) {
    cfg.service(handlers::report_mail_assets::sample);
    cfg.service(handlers::report_mail_assets::trend);
    cfg.service(handlers::report_mail_assets::revoke);
    cfg.service(handlers::reports::generate);
    cfg.service(handlers::reports::list);
    cfg.service(handlers::reports::detail);
    cfg.service(handlers::reports::revise);
    cfg.service(handlers::reports::retry);
    cfg.service(handlers::reports::deliveries);
    cfg.service(handlers::reports::send);
    cfg.service(handlers::reports::schedules);
    cfg.service(handlers::reports::save_schedule);
    cfg.service(handlers::reports::subscriptions);
    cfg.service(handlers::reports::save_subscriptions);
    cfg.service(handlers::mail_template::list_mail_templates);
    cfg.service(handlers::mail_template::get_mail_template);
    cfg.service(handlers::mail_template::validate_mail_template);
    cfg.service(handlers::mail_template::preview_mail_template);
    cfg.service(handlers::mail_template::save_mail_template_draft);
    cfg.service(handlers::mail_template::publish_mail_template);
    cfg.service(handlers::mail_template::get_mail_template_versions);
    cfg.service(handlers::mail_template::restore_mail_template_version);
    cfg.service(handlers::mail_template::test_mail_template);
}

fn identity(cfg: &mut web::ServiceConfig) {
    cfg.configure(crate::human_verification::configure);
    cfg.configure(crate::web_analytics::configure);
    cfg.configure(crate::sso::http::configure);
    cfg.configure(crate::sso::browser::configure);
    cfg.service(
        web::resource("/api/login")
            .app_data(web::JsonConfig::default().limit(crate::human_verification::LOGIN_BODY_LIMIT))
            .route(web::post().to(handlers::user::user_login_h)),
    );
    cfg.service(handlers::access::current)
        .service(handlers::access::verify)
        .service(handlers::access::get_user_access)
        .service(handlers::access::put_user_access);
    cfg.service(handlers::admin_user::list_users);
    cfg.service(handlers::admin_user::get_user_detail);
    cfg.service(handlers::admin_user::create_user);
    cfg.service(handlers::admin_user::set_user_enabled);
    cfg.service(handlers::admin_user::kick_user);
    cfg.service(handlers::admin_user::delete_user);
    cfg.service(handlers::login_record::self_login_records);
    cfg.service(handlers::login_record::admin_login_records);
    cfg.service(handlers::search_history::self_search_history);
    cfg.service(handlers::search_history::admin_search_history);
    cfg.service(handlers::login_allowlist::get_login_ip_allowlist);
    cfg.service(handlers::login_allowlist::update_login_ip_allowlist);
    cfg.service(handlers::login_allowlist::get_managed_login_ip_allowlist);
    cfg.service(handlers::login_allowlist::update_managed_login_ip_allowlist);
    cfg.service(handlers::user::user_logout);
    cfg.service(handlers::user::verify_totp_h);
    cfg.service(handlers::user::bind_twofa_h);
    cfg.service(handlers::user::verify_account_action);
    cfg.service(handlers::user::verification_methods);
    cfg.service(handlers::user::send_verification_email);
    cfg.service(handlers::user::get_user_info_h);
    cfg.service(handlers::user::update_user_info_h);
    cfg.service(handlers::user::change_password_h);
    cfg.service(handlers::user::totp_config_h);
    cfg.service(handlers::user::unbind_2fa_h);
}

fn analytics(cfg: &mut web::ServiceConfig) {
    cfg.service(handlers::recalculate_analytics::recalculate);
    cfg.service(handlers::recalculate_analytics::status);
    cfg.service(handlers::recalculate_analytics::cancel);
    cfg.service(handlers::recalculate_analytics::restart);
    cfg.service(handlers::data_saa::get_system_data_handler);
    cfg.service(handlers::data_saa::get_analysis_distribution);
    cfg.service(handlers::data_saa::get_analysis_discovery_heatmap);
    cfg.service(handlers::statistics::cache_status);
    cfg.service(handlers::statistics::clear_cache);
    cfg.service(handlers::statistics::catalog);
    cfg.service(handlers::statistics::query);
    cfg.service(handlers::statistics_details::details);
}

fn operations(cfg: &mut web::ServiceConfig) {
    cfg.configure(handlers::scanner_diagnostics::configure);
    cfg.service(handlers::system_resources::get_system_resource_history);
    cfg.service(handlers::system_resources::get_database_size_history);
    cfg.service(handlers::scanner_latency::get_scanner_latency_history);
    cfg.service(handlers::system_maintenance::get_maintenance_status);
    cfg.service(handlers::system_maintenance::get_maintenance_history);
    cfg.service(handlers::system_maintenance::enter_maintenance);
    cfg.service(handlers::system_maintenance::update_maintenance);
    cfg.service(handlers::system_maintenance::exit_maintenance);
    cfg.service(handlers::system_maintenance::scanner_system_maintenance_probe);
    cfg.service(handlers::open_source::get_open_source_projects);
    cfg.service(handlers::audit::list_audit_events);
    cfg.service(handlers::audit::export_audit_events);
    cfg.service(handlers::audit::get_audit_event);
    cfg.service(handlers::requests::list_requests);
    cfg.service(handlers::requests::request_summary);
    cfg.service(handlers::requests::request_performance);
    cfg.service(handlers::health::list_health_alerts);
    // More specific scope must be registered before /api/admin/backups so Actix does not
    // swallow /api/admin/backups/elasticsearch/* inside the PG backup scope.
    crate::elasticsearch_backup::handlers::configure(cfg);
    handlers::backup::configure(cfg);
    cfg.service(handlers::health::monitor_operations);
}

fn configuration(cfg: &mut web::ServiceConfig) {
    cfg.service(handlers::utils::benchmark_route);
    cfg.service(handlers::utils::get_config_h);
    cfg.service(handlers::utils::get_config_check);
    cfg.service(handlers::utils::get_server_config_h);
    cfg.service(handlers::utils::get_system_preferences);
    cfg.service(handlers::utils::get_system_timezones);
    cfg.service(handlers::utils::runtime_config_history);
    cfg.service(handlers::utils::get_runtime_config_h);
    cfg.service(handlers::utils::save_runtime_config_h);
    cfg.service(handlers::utils::get_mail_settings_h);
    cfg.service(handlers::utils::save_mail_settings_h);
    cfg.service(handlers::utils::get_login_lockout_settings_h);
    cfg.service(handlers::utils::save_login_lockout_settings_h);
    cfg.service(handlers::utils::get_session_settings_h);
    cfg.service(handlers::utils::save_session_settings_h);
    cfg.service(handlers::utils::get_trusted_proxy_settings_h);
    cfg.service(handlers::utils::save_trusted_proxy_settings_h);
    cfg.service(handlers::network::get_network_proxy);
    cfg.service(handlers::network::save_network_proxy);
    cfg.service(handlers::network::clear_network_proxy);
    cfg.service(handlers::network::test_network_proxy);
    cfg.service(handlers::utils::get_scan_settings_h);
    cfg.service(handlers::utils::save_scan_settings_h);
    cfg.service(handlers::utils::test_mail_server_h);
    cfg.service(handlers::utils::get_server_version);
    cfg.service(handlers::syslog::syslog_status);
    cfg.service(handlers::syslog::syslog_test);
    cfg.service(handlers::syslog::syslog_statistics);
    cfg.service(handlers::syslog::syslog_backfill_create);
    cfg.service(handlers::syslog::syslog_backfill_list);
    cfg.service(handlers::syslog::syslog_backfill_cancel);
}

fn data_import(cfg: &mut web::ServiceConfig) {
    cfg.service(handlers::data_import::get_schema)
        .service(handlers::data_import::list_tasks)
        .service(handlers::data_import::create_task)
        .service(handlers::data_import::get_task)
        .service(handlers::data_import::get_errors)
        .service(handlers::data_import::get_errors_csv)
        .service(handlers::data_import::pause_task)
        .service(handlers::data_import::resume_task)
        .service(handlers::data_import::cancel_task)
        .service(handlers::data_import::delete_task);
}

fn data_export(cfg: &mut web::ServiceConfig) {
    cfg.service(handlers::data_export::get_schema)
        .service(handlers::data_export::get_settings)
        .service(handlers::data_export::put_settings)
        .service(handlers::data_export::get_s3_settings)
        .service(handlers::data_export::put_s3_settings)
        .service(handlers::data_export::test_storage)
        .service(handlers::data_export::preview)
        .service(handlers::data_export::create_task)
        .service(handlers::data_export::list_tasks)
        .service(handlers::data_export::get_task)
        .service(handlers::data_export::download_link)
        .service(handlers::data_export::download)
        .service(handlers::data_export::cancel_task)
        .service(handlers::data_export::delete_task);
}

fn federation(cfg: &mut web::ServiceConfig) {
    cfg.service(handlers::federation::get_schema)
        .service(handlers::federation::list_sources)
        .service(handlers::federation::create_source)
        .service(handlers::federation::update_source)
        .service(handlers::federation::delete_source)
        .service(handlers::federation::test_source)
        .service(handlers::federation::create_run)
        .service(handlers::federation::list_runs)
        .service(handlers::federation::get_run)
        .service(handlers::federation::cancel_run)
        .service(handlers::federation::delete_run);
}

fn assets(cfg: &mut web::ServiceConfig) {
    cfg.service(handlers::search::search_ip);
    cfg.service(handlers::search::search_network);
    cfg.service(handlers::search::search_port);
    cfg.service(handlers::search::search_service);
    cfg.service(handlers::search::search_banner);
    cfg.service(handlers::search::elasticsearch_status);
    cfg.service(handlers::search::search_v2);
    cfg.service(handlers::search::search_statistics);
    cfg.service(handlers::search::search_values);
    cfg.service(handlers::assets::get_asset_summary);
    cfg.service(handlers::assets::get_asset_ports);
    cfg.service(handlers::assets::get_asset_port_history);
    cfg.service(handlers::assets::get_asset_favicon);
    cfg.service(handlers::assets::get_domain_favicon);
    cfg.service(handlers::tags::list_tag_categories);
    cfg.service(handlers::tags::create_tag_category);
    cfg.service(handlers::tags::update_tag_category);
    cfg.service(handlers::tags::delete_tag_category);
    cfg.service(handlers::tags::list_tags);
    cfg.service(handlers::tags::create_tag);
    cfg.service(handlers::tags::update_tag);
    cfg.service(handlers::tags::delete_tag);
    cfg.service(handlers::tags::get_asset_tags);
    cfg.service(handlers::tags::assign_tag);
    cfg.service(handlers::tags::remove_tag);
    cfg.service(crate::auto_tag::handlers::list_tag_rules);
    cfg.service(crate::auto_tag::handlers::create_tag_rule);
    cfg.service(crate::auto_tag::handlers::update_tag_rule);
    cfg.service(crate::auto_tag::handlers::delete_tag_rule);
    cfg.service(crate::auto_tag::handlers::preview_tag_rules);
}

fn scanning(cfg: &mut web::ServiceConfig) {
    cfg.service(handlers::scan_routing::placement_preview);
    cfg.service(handlers::scan_routing::report_performance);
    cfg.service(crate::target_generated::automatic_target_status);
    cfg.service(crate::target_generated::automatic_target_set_cursor);
    cfg.service(handlers::task::create_task);
    cfg.service(handlers::task::create_dns_task);
    cfg.service(handlers::task::get_dns_resolver_presets);
    cfg.service(handlers::task::current_task_handler);
    cfg.service(handlers::task::apply_task_handler);
    cfg.service(handlers::task::scanner_public_ip_handler);
    cfg.service(handlers::task::scanner_heartbeat_handler);
    cfg.service(handlers::task::scanner_task_failure_handler);
    cfg.service(handlers::task::scanner_task_cancelled_handler);
    cfg.service(handlers::task::upload_scanner_result_handler);
    cfg.service(handlers::task::get_all_task_handler);
    cfg.service(handlers::task::get_task);
    cfg.service(handlers::task::get_dns_comparison);
    cfg.service(handlers::operations::cancel_task);
    cfg.service(handlers::operations::retry_task);
    cfg.service(handlers::operations::export_task);
    cfg.service(handlers::operations::dashboard_overview);
    cfg.service(handlers::user::web_add_scanner_h);
    cfg.service(handlers::user::get_scanners_h);
    cfg.service(crate::scanner_config::get_runtime_scanner_configuration);
    cfg.service(handlers::user::get_scanner_h);
    cfg.service(crate::scanner_config::get_scanner_configuration);
    cfg.service(crate::scanner_config::update_scanner_configuration);
    cfg.service(handlers::operations::update_scanner);
    cfg.service(handlers::operations::set_scanner_enabled);
    cfg.service(handlers::operations::reissue_scanner_token);
    cfg.service(handlers::operations::delete_scanner);
    cfg.service(handlers::user::scanner_register_h);
}

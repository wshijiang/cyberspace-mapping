#![recursion_limit = "256"]

mod access;
mod account_security;
pub mod admin;
mod analytics_page;
pub mod analytics_snapshot;
pub mod api_response;
pub mod audit;
pub mod backup;
pub mod cdn;
pub mod cli_progress;
pub mod cli_user;
pub mod client_device;
pub mod client_ip;
pub mod config;
pub mod config_check;
mod config_env;
pub mod config_groups;
pub mod data_export;
pub mod data_import;
pub mod db;
pub mod dns;
pub mod dns_follow_up;
pub mod dns_resolvers;
pub mod domain_discovery;
pub mod domain_probe;
pub mod domain_scope;
pub mod elasticsearch;
pub mod elasticsearch_backup;
pub mod federation;
pub mod frontend;
mod frontend_deployment;
pub mod handlers;
pub mod login;
pub mod login_allowlist;
pub mod logs;
pub mod mail_template;
pub mod maxmind;
mod sso;
pub use nm_module_runtime as module_runtime;
pub mod monitor;
pub mod network_proxy;
pub mod notification;
pub mod outbound_proxy;
pub mod target_generated;
pub mod task_generation;
pub mod tls;
pub mod trusted_proxy;

#[cfg(feature = "rir")]
pub mod rir; // 该模块用于从五大 RIR 获取 ASN 和组织等信息

// 自己的中间件
pub mod auto_tag;
pub mod limits;
pub mod middlewares;
pub mod open_api;
pub mod open_source;
mod os_detection;
mod platform_capacity;
mod realtime;
pub mod reports;
pub mod request_log;
pub mod runtime_config;
pub mod scan_migration;
pub mod scanner_config;
pub mod scanner_config_cli;
pub mod scanner_diagnostics;
pub mod scanner_health;
pub mod scanner_latency;
pub mod scanner_outage;
mod search_content;
pub mod search_projection;
mod service_fingerprint;
mod service_products;
pub mod sse_settings;
pub mod statistics;
pub mod syslog;
pub mod system_maintenance;
pub mod system_resource_cache;
pub mod system_time;
pub mod target_monitor;
pub mod threat_intel;

#[cfg(test)]
pub mod test; // 测试模块

// Domain modules own the implementation; root exports preserve the public API.
pub mod clock;
pub mod identity;
pub mod result_ingest;
pub mod scan_control;
pub(crate) mod secret;
pub mod system_resources;
pub mod web_support;

pub use clock::get_unix_epoch_ms;
pub use identity::{
    Permission, UserLoginInfo, decrypt_data, encrypt_data, generate_hash_password,
    generate_scanner_token, get_password_and_id_from_database, hash_scanner_token, log_out,
    verify_password,
};
pub use result_ingest::*;
pub use scan_control::*;
pub use system_resources::{
    DbResource, DbTableSizeInfo, SystemCPU, SystemDetails, SystemDisk, SystemNetInfo,
    SystemNetwork, SystemRAM, SystemResource, SystemStatusJson, Systems, benchmark,
    get_system_status_info, insert_system_status,
};
pub use web_support::{
    _ProxySetting, APPLICATION_JAVASCRIPT_UTF_8, APPLICATION_JSON, APPLICATION_OCTET_STREAM,
    IMAGE_PNG, ReadFile, TEXT_CSS_UTF_8, TEXT_HTML_UTF_8, TemplatesInit, get_conn_ip,
    get_user_agent, path_secure_join,
};
pub(crate) use web_support::{FrontEndErrorInfo, front_end_error_page};

pub mod http;
pub mod human_verification;
pub(crate) mod readiness;
pub mod web_analytics;

pub mod application;

mod web_assets;
mod web_detection;

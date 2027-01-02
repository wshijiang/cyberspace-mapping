use crate::admin::{
    UserBaseI, get_custom_scan_profiles_from_database, get_scan_settings_from_database,
};
use crate::audit::{self, AuditContext};
use crate::client_ip::{normalize_ip, request_ip};
use crate::config::SecurityConfig;
use crate::dns_follow_up::DnsFollowUpConfig;
use crate::elasticsearch::{ElasticsearchService, ScanQueryIndex};
use crate::identity::Permission;
use crate::logs::write::{error_diagnostics, error_logs, error_logs_error, info_logs};
use crate::maxmind::MaxMindState;
use crate::runtime_config::RuntimeConfig;
use crate::scanner_latency::{ScannerLatencyHistory, ScannerLatencyHistoryEntry};
use crate::system_maintenance::{
    MaintenanceSnapshot, SystemMaintenanceState, maintenance_response,
};
use crate::{
    result_ingest::model::SaveScannerResultsError, result_ingest::model::ScannerResultUpload,
};
use crate::{
    scan_control::creation::CreateTask, scan_control::creation::STask,
    scan_control::creation::build_scan_plan, scan_control::dispatch::ApplyTaskError,
    scan_control::dispatch::ApplyTaskQuery, scan_control::dispatch::CurrentTaskQuery,
    scan_control::dispatch::validate_scanner_credentials,
    scan_control::query::ReceiveTaskItemQueryInfo, scan_control::query::TaskItemJson,
    scan_control::query::TaskListFilters, scan_control::query::get_filtered_task_page,
    scan_control::target::TargetIP,
};
use actix_web::{HttpMessage, HttpRequest, HttpResponse, Responder, get, http::header, post, web};
use chrono::{DateTime, Utc};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use tracing::error;
use uuid::Uuid;

fn log_scanner_result_error(
    req: &HttpRequest,
    upload: &ScannerResultUpload,
    error_value: &SaveScannerResultsError,
) {
    crate::request_log::set_reason_if_absent(req, error_value.code());
    let diagnostics = error_diagnostics(error_value);
    let mut port_count = 0usize;
    let mut service_count = 0usize;
    let mut dns_count = 0usize;
    let mut vulnerability_count = 0usize;
    for observation in &upload.observations {
        match observation {
            crate::result_ingest::model::ScannerObservation::Port { .. } => port_count += 1,
            crate::result_ingest::model::ScannerObservation::Service { .. } => service_count += 1,
            crate::result_ingest::model::ScannerObservation::Dns { .. } => dns_count += 1,
            crate::result_ingest::model::ScannerObservation::Vulnerability { .. } => {
                vulnerability_count += 1
            }
            crate::result_ingest::model::ScannerObservation::DomainEndpoint { .. } => {
                service_count += 1
            }
        }
    }
    let outcome = match error_value {
        SaveScannerResultsError::Storage(_) | SaveScannerResultsError::BatchBusy { .. } => {
            "batch_retained_for_retry"
        }
        SaveScannerResultsError::Database(_) if error_value.retryable() => {
            "batch_retained_for_retry"
        }
        SaveScannerResultsError::Database(_) => "server_error",
        _ => "request_rejected",
    };
    let (conflicting_upload_id, conflicting_upload_count) = error_value
        .conflicting_upload()
        .map_or((None, None), |(id, count)| (Some(id), Some(count)));
    let (expected_checksum, received_checksum) = error_value
        .batch_conflict_checksums()
        .map_or((None, None), |(expected, received)| {
            (expected, Some(received))
        });
    error!(
        event = "SaveScannerResultError",
        operation = error_value.operation(),
        error_kind = error_value.kind(),
        error_code = error_value.code(),
        error_message = %diagnostics.error_message,
        error_chain = %diagnostics.error_chain,
        root_cause = %diagnostics.root_cause,
        error_truncated = diagnostics.error_truncated,
        retryable = error_value.retryable(),
        outcome,
        http_status = error_value.http_status(),
        client_ip = crate::web_support::get_conn_ip(req),
        method = %req.method(),
        user_agent = crate::web_support::get_user_agent(req),
        path = req.path(),
        scanner_id = %upload.scanner_id,
        task_id = %upload.task_id,
        execution_id = error_value.execution_id(),
        upload_id = ?upload.upload_id,
        conflicting_upload_id,
        conflicting_upload_count,
        expected_checksum,
        received_checksum,
        batch_index = upload.batch_index,
        is_final = upload.is_final,
        protocol_version = upload.protocol_version,
        observation_count = upload.observations.len(),
        legacy_result_count = upload.results.len(),
        port_observation_count = port_count,
        service_observation_count = service_count,
        dns_observation_count = dns_count,
        vulnerability_observation_count = vulnerability_count,
        "scanner result upload failed"
    );
}

#[derive(Serialize)]
struct ScannerHeartbeatLease {
    task_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_id: Option<Uuid>,
    status: &'static str,
    expires_at_ms: Option<i64>,
    ttl_ms: i64,
    maintenance_hold: bool,
}

#[derive(Deserialize)]
struct CreateDnsTask {
    domains: Vec<String>,
    #[serde(default)]
    dns_resolvers: Vec<CreateDnsResolver>,
    level: i8,
    remark: Option<String>,
    #[serde(default = "default_dns_scan_profile")]
    scan_profile: String,
    #[serde(default = "crate::scan_control::creation::default_dispatch_mode")]
    dispatch_mode: String,
    #[serde(default)]
    scanner_ids: Vec<Uuid>,
    port: Option<String>,
    #[serde(default)]
    follow_up_port_scan: bool,
    #[serde(default = "default_follow_up_scan_profile")]
    follow_up_scan_profile: String,
    /// Per-task web content enrichment override, applied to the address
    /// follow-up tasks (the DNS parent itself never fetches web content).
    #[serde(default)]
    web_content_enabled: Option<bool>,
    /// Enable direct SNI+Host `domain_probe` child task generation after DNS resolution.
    #[serde(default)]
    domain_probe_enabled: bool,
    /// Optional explicit port expression for `domain_probe` child tasks (e.g. "80,443,8443").
    #[serde(default)]
    domain_probe_ports: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct CreateDnsResolver {
    id: String,
    label: String,
    ip: String,
    port: u16,
    transport: String,
}

impl CreateDnsResolver {
    pub(crate) fn normalize(mut self) -> Result<Self, &'static str> {
        self.id = self.id.trim().to_ascii_lowercase();
        self.label = self.label.trim().to_owned();
        self.ip = self
            .ip
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| "DNS server IP is invalid")?
            .to_string();
        self.transport = self.transport.trim().to_ascii_lowercase();
        if self.id.is_empty()
            || self.id.len() > 64
            || !self
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err("DNS server ID must contain 1 to 64 letters, numbers, - or _");
        }
        if self.label.is_empty() || self.label.len() > 128 {
            return Err("DNS server name must contain 1 to 128 characters");
        }
        if self.port == 0 {
            return Err("DNS server port must be between 1 and 65535");
        }
        if !matches!(self.transport.as_str(), "udp" | "tcp") {
            return Err("DNS server transport must be udp or tcp");
        }
        Ok(self)
    }
}

fn default_dns_scan_profile() -> String {
    "dns_records".into()
}

fn default_follow_up_scan_profile() -> String {
    "port_only".into()
}

#[get("/api/dns/resolvers")]
async fn get_dns_resolver_presets(
    settings: web::Data<crate::runtime_config::RuntimeSettings>,
    _user: UserBaseI,
) -> impl Responder {
    let presets = settings
        .dns_resolvers
        .get()
        .await
        .value
        .resolvers
        .into_iter()
        .filter(|resolver| resolver.enabled)
        .collect::<Vec<_>>();
    HttpResponse::Ok().json(json!({"success": true, "data": presets}))
}

fn resolve_dns_task_port(
    scan_profile: &str,
    follow_up_port_scan: bool,
    port: Option<&str>,
) -> Result<String, &'static str> {
    if scan_profile == "dns_records" && !follow_up_port_scan {
        if port.is_some_and(|value| !value.trim().is_empty()) {
            return Err("port must be omitted for DNS-only tasks");
        }
        return Ok("53".to_owned());
    }

    let port = port
        .map(str::trim)
        .filter(|port| !port.is_empty())
        .unwrap_or(crate::scan_control::creation::DEFAULT_SCAN_PORTS);
    if !crate::scan_control::target::check_port(port) {
        return Err("invalid port range");
    }
    Ok(port.to_owned())
}

// DNS tasks retain the IPv4 dispatch contract; IPv6 resolvers additionally
// require IPv6 readiness, rather than replacing the task's address family.
pub(crate) const DNS_TASK_ADDRESS_FAMILY: &str = "ipv4";

#[derive(Debug, PartialEq, Eq)]
struct ResolvedDnsScanRequest {
    task_profile: String,
    follow_up_profile: Option<String>,
    domain_probe: bool,
}

fn resolve_dns_scan_request(
    scan_profile: &str,
    legacy_follow_up_enabled: bool,
    legacy_follow_up_profile: &str,
) -> Result<ResolvedDnsScanRequest, &'static str> {
    use crate::scan_control::profiles;
    match scan_profile {
        "domain_probe" => {
            if legacy_follow_up_enabled {
                return Err("follow_up_port_scan must not be combined with domain_probe");
            }
            Ok(ResolvedDnsScanRequest {
                task_profile: profiles::DNS_PARENT_PROFILE.into(),
                follow_up_profile: None,
                domain_probe: true,
            })
        }
        "dns_records" if legacy_follow_up_enabled => {
            let follow_up = profiles::ip_profile_alias(legacy_follow_up_profile)
                .unwrap_or(legacy_follow_up_profile);
            if !profiles::is_ip_scan_profile(follow_up) || follow_up == "legacy" {
                return Err("invalid DNS follow-up scan profile");
            }
            Ok(ResolvedDnsScanRequest {
                task_profile: profiles::DNS_PARENT_PROFILE.into(),
                follow_up_profile: Some(follow_up.into()),
                domain_probe: false,
            })
        }
        "dns_records" => Ok(ResolvedDnsScanRequest {
            task_profile: profiles::DNS_PARENT_PROFILE.into(),
            follow_up_profile: None,
            domain_probe: false,
        }),
        // Unified domain modes always run DNS first. The server then creates
        // address-family-specific child tasks from authorized A/AAAA answers.
        // A requested `legacy` follow-up is normalized to `port_only`.
        "legacy" | "port_only" | "service_inventory" | "vulnerability_scan" | "full_scan" => {
            if legacy_follow_up_enabled {
                return Err("follow_up_port_scan must not be combined with a unified scan profile");
            }
            let follow_up = profiles::ip_profile_alias(scan_profile).unwrap_or(scan_profile);
            Ok(ResolvedDnsScanRequest {
                task_profile: profiles::DNS_PARENT_PROFILE.into(),
                follow_up_profile: Some(follow_up.into()),
                domain_probe: false,
            })
        }
        // Retired in-scanner DNS profiles converge onto the unified flow: the
        // parent archives DNS records and a `port_only` child scans the
        // authorized A/AAAA answers. Requires dns_follow_up to be enabled.
        "dns_ports" | "dns_full" => {
            if legacy_follow_up_enabled {
                return Err("follow_up_port_scan is not valid for legacy DNS scan profiles");
            }
            let (task_profile, follow_up) = profiles::dns_profile_alias(scan_profile)
                .expect("dns_ports and dns_full have canonical aliases");
            Ok(ResolvedDnsScanRequest {
                task_profile: task_profile.into(),
                follow_up_profile: Some(follow_up.into()),
                domain_probe: false,
            })
        }
        _ => Err("invalid DNS scan profile"),
    }
}

#[derive(Serialize)]
struct ScannerHeartbeatCommand {
    #[serde(rename = "type")]
    command_type: &'static str,
    task_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Serialize)]
struct ScannerHeartbeatResponse {
    diagnostics_enabled: bool,
    diagnostic_requests: Vec<crate::scanner_diagnostics::protocol::Job>,
    success: bool,
    lease: Option<ScannerHeartbeatLease>,
    command: Option<ScannerHeartbeatCommand>,
    maintenance: Option<MaintenanceSnapshot>,
    configuration: Option<crate::scanner_config::ScannerConfigurationNotice>,
}

#[derive(Default, Deserialize)]
struct ScannerConfigurationState {
    #[serde(default)]
    supported_schema_versions: Vec<i32>,
    applied_revision: Option<i64>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
pub struct ScannerSystemInfo {
    os_name: String,
    os_version: String,
    cpu_model: String,
    cpu_cores: u32,
    ram_total_mb: u64,
    uptime_seconds: u64,
    #[serde(default)]
    cpu_usage_pct: Option<f32>,
    #[serde(default)]
    mem_usage_pct: Option<f32>,
}

#[derive(Deserialize)]
pub struct ScannerLiveProgress {
    #[serde(default)]
    stage: String,
    #[serde(default)]
    measured_pps: f64,
    #[allow(dead_code)]
    #[serde(default)]
    peak_pps: f64,
    #[serde(default)]
    done_pct: f32,
    #[serde(default)]
    resume_index: u64,
    #[allow(dead_code)]
    #[serde(default)]
    estimated_packets: u64,
}

#[derive(Deserialize)]
pub struct ScannerHeartbeat {
    #[serde(default)]
    local_config_check: Option<crate::config_check::ConfigCheck>,
    #[serde(default)]
    diagnostics: crate::scanner_diagnostics::protocol::Capabilities,
    #[serde(default)]
    diagnostic_health: Option<crate::scanner_diagnostics::Health>,
    scanner_id: Uuid,
    state: String,
    active_task_id: Option<Uuid>,
    #[serde(default)]
    active_execution_id: Option<Uuid>,
    #[serde(default)]
    configured_rate: Option<i32>,
    #[serde(default)]
    scan_progress: Option<ScannerLiveProgress>,
    scanner_version: String,
    system: ScannerSystemInfo,
    #[serde(default)]
    network_capabilities: ScannerNetworkCapabilities,
    #[serde(default)]
    scan_capabilities: ScannerScanCapabilities,
    #[serde(default)]
    latency_report: Option<ScannerLatencyReport>,
    #[serde(default)]
    config_state: ScannerConfigurationState,
}

const LATENCY_PROTOCOL_VERSION: u16 = 1;
const MAX_LATENCY_US: i64 = 120_000_000;

#[derive(Deserialize)]
pub struct ScannerLatencyReport {
    version: u16,
    probe_id: Uuid,
    rtt_us: i64,
    server_processing_us: i64,
    network_rtt_us: i64,
    server_sent_at_ms: i64,
}

#[derive(Clone, Debug)]
struct ValidatedScannerLatency {
    probe_id: Uuid,
    measured_at: DateTime<Utc>,
    rtt_us: i64,
    server_processing_us: i64,
    network_rtt_us: i64,
}

fn validate_latency_report(
    report: &ScannerLatencyReport,
) -> Result<ValidatedScannerLatency, &'static str> {
    if report.version != LATENCY_PROTOCOL_VERSION {
        return Err("unsupported latency protocol version");
    }
    if !(0..=MAX_LATENCY_US).contains(&report.rtt_us)
        || !(0..=MAX_LATENCY_US).contains(&report.server_processing_us)
        || !(0..=MAX_LATENCY_US).contains(&report.network_rtt_us)
    {
        return Err("latency value is out of range");
    }
    if report.server_processing_us > report.rtt_us {
        return Err("server processing time exceeds total RTT");
    }
    let network_rtt_us = report.rtt_us.saturating_sub(report.server_processing_us);
    let now = Utc::now();
    let measured_at = DateTime::from_timestamp_millis(report.server_sent_at_ms)
        .filter(|value| (*value - now).num_seconds().abs() <= 24 * 60 * 60)
        .unwrap_or(now);

    Ok(ValidatedScannerLatency {
        probe_id: report.probe_id,
        measured_at,
        rtt_us: report.rtt_us,
        server_processing_us: report.server_processing_us,
        network_rtt_us,
    })
}

#[derive(Deserialize, Serialize)]
pub struct ScannerScanCapabilities {
    plan_versions: Vec<u16>,
    profiles: Vec<String>,
    stages: Vec<String>,
    #[serde(default)]
    explicit_dns_resolvers: bool,
    #[serde(default)]
    supports_sharding: bool,
    #[serde(default)]
    supports_masscan_resume: bool,
    #[serde(default)]
    service_protocols: Vec<String>,
    #[serde(default)]
    c2_active_probes: Vec<String>,
    #[serde(default)]
    max_service_probes: u16,
    #[serde(default)]
    max_supported_service_probes: u16,
}

impl Default for ScannerScanCapabilities {
    fn default() -> Self {
        Self {
            plan_versions: Vec::new(),
            profiles: vec!["legacy".into()],
            stages: vec!["port_discovery".into()],
            explicit_dns_resolvers: false,
            supports_sharding: false,
            supports_masscan_resume: false,
            service_protocols: vec![],
            c2_active_probes: vec![],
            max_service_probes: 0,
            max_supported_service_probes: 0,
        }
    }
}

impl ScannerScanCapabilities {
    fn validate(&self) -> Result<(), &'static str> {
        use crate::scan_control::creation::{TCP_INVENTORY_ONLY_SERVICES, UDP_INVENTORY_SERVICES};

        let mut seen_c2 = std::collections::HashSet::with_capacity(self.c2_active_probes.len());
        if usize::from(self.max_service_probes) > crate::scanner_config::MAX_SERVICE_PROBES
            || self.c2_active_probes.len() > 16
            || self
                .c2_active_probes
                .iter()
                .any(|p| !crate::scanner_config::SUPPORTED_C2_PROBES.contains(&p.as_str()))
            || self
                .c2_active_probes
                .iter()
                .any(|p| !seen_c2.insert(p.as_str()))
            || self.service_protocols.len()
                > 12 + UDP_INVENTORY_SERVICES.len() + TCP_INVENTORY_ONLY_SERVICES.len()
            || self.service_protocols.iter().any(|s| {
                !UDP_INVENTORY_SERVICES.contains(&s.as_str())
                    && !TCP_INVENTORY_ONLY_SERVICES.contains(&s.as_str())
                    && !matches!(
                        s.as_str(),
                        "dns"
                        | "vnc"
                        | "dot"
                        | "doh"
                        | "modbus"
                        | "enip"
                        | "s7"
                        | "opcua"
                        | "mqtt"
                        | "mqtts"
                        // Retired passive-UDP values stay tolerated so old
                        // scanners keep heartbeating during rolling upgrades;
                        // the server never creates tasks using them anymore.
                        | "opcua_pubsub"
                        | "enip_io"
                    )
            })
        {
            return Err("unsupported service protocols");
        }
        if self.plan_versions.len() > 8 || self.profiles.len() > 16 || self.stages.len() > 16 {
            return Err("too many scan capabilities");
        }
        if self.profiles.iter().any(|value| {
            !matches!(
                value.as_str(),
                "legacy"
                    | "port_only"
                    | "service_inventory"
                    | "vulnerability_scan"
                    | "full_scan"
                    | "dns_records"
                    | "dns_enum"
                    | "dns_cdn_probe"
                    | "dns_ports"
                    | "dns_full"
                    | "domain_probe"
                    | "udp_inventory"
                    | "udp_passive" // retired; tolerated in heartbeats only
            )
        }) || self.stages.iter().any(|value| {
            !matches!(
                value.as_str(),
                "port_discovery"
                    | "service_detection"
                    | "dns_lookup"
                    | "vulnerability_detection"
                    | "domain_probe"
            )
        }) {
            return Err("unsupported scan capability");
        }
        Ok(())
    }
}

#[derive(Deserialize)]
pub struct ScannerNetworkCapabilities {
    ipv4: ScannerNetworkFamily,
    ipv6: ScannerNetworkFamily,
}

impl Default for ScannerNetworkCapabilities {
    fn default() -> Self {
        Self {
            ipv4: ScannerNetworkFamily {
                supported: true,
                ready: true,
                public_ip: None,
                reason: Some("legacy_scanner".to_owned()),
            },
            ipv6: ScannerNetworkFamily::default(),
        }
    }
}

#[derive(Default, Deserialize)]
pub struct ScannerNetworkFamily {
    supported: bool,
    ready: bool,
    public_ip: Option<String>,
    reason: Option<String>,
}

#[derive(Deserialize)]
pub struct ScannerTaskFailure {
    scanner_id: Uuid,
    task_id: Uuid,
    #[serde(default)]
    execution_id: Option<Uuid>,
    error: String,
    #[serde(default = "default_retryable")]
    retryable: bool,
    #[serde(default)]
    failure_class: Option<String>,
}

#[derive(Deserialize)]
pub struct ScannerTaskCancelled {
    scanner_id: Uuid,
    task_id: Uuid,
    #[serde(default)]
    execution_id: Option<Uuid>,
    #[serde(default)]
    reason: Option<String>,
}

fn default_retryable() -> bool {
    true
}

fn validate_public_ip(value: Option<&str>, expect_ipv6: bool) -> Result<Option<String>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    let address = normalize_ip(
        value
            .parse::<IpAddr>()
            .map_err(|_| "network capability contains an invalid public IP".to_owned())?,
    );
    if address.is_ipv6() != expect_ipv6 {
        return Err("network capability public IP has the wrong address family".to_owned());
    }
    Ok(Some(address.to_string()))
}

fn bearer_token(req: &HttpRequest) -> Option<&str> {
    req.headers()
        .get("Authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

async fn maintenance_gate_for_runtime_scanner(
    pool: &Pool,
    security: &SecurityConfig,
    scanner_id: Uuid,
    token: &str,
    snapshot: MaintenanceSnapshot,
    should_block: bool,
) -> Option<HttpResponse> {
    if !should_block {
        return None;
    }
    match validate_scanner_credentials(pool, scanner_id, token, &security.scanner_token_pepper)
        .await
    {
        Ok(()) => Some(maintenance_response(&snapshot)),
        Err(ApplyTaskError::ScannerUnauthorized) => {
            Some(HttpResponse::Unauthorized().body("unauthorized"))
        }
        Err(error) => {
            tracing::error!(event = "ScannerMaintenanceCredentialError", operation = "validate_scanner_credentials", error = ?error, scanner_id = %scanner_id);
            Some(HttpResponse::InternalServerError().finish())
        }
    }
}

#[derive(Deserialize)]
pub struct ScannerPublicIpQuery {
    scannerid: Uuid,
}

#[derive(Serialize)]
struct ScannerPublicIpResponse {
    ip: String,
}

/// Returns the source address observed by the server to an authenticated scanner.
#[get("/api/scanner/network/public-ip")]
pub(crate) async fn scanner_public_ip_handler(
    req: HttpRequest,
    query: web::Query<ScannerPublicIpQuery>,
    pool: web::Data<Pool>,
    security: web::Data<SecurityConfig>,
    maintenance: web::Data<SystemMaintenanceState>,
) -> impl Responder {
    let Some(token) = bearer_token(&req) else {
        return HttpResponse::Unauthorized().body("missing scanner token");
    };
    if let Err(error) = validate_scanner_credentials(
        pool.get_ref(),
        query.scannerid,
        token,
        &security.scanner_token_pepper,
    )
    .await
    {
        return match error {
            ApplyTaskError::ScannerUnauthorized => {
                HttpResponse::Unauthorized().body("unauthorized")
            }
            error => {
                error_logs_error(
                    &req,
                    "ScannerPublicIpCredentialCheckError",
                    "validate_scanner_credentials",
                    &error,
                );
                HttpResponse::InternalServerError().finish()
            }
        };
    }

    let snapshot = maintenance.snapshot().await;
    if snapshot.blocks_all_scanner_requests() {
        return maintenance_response(&snapshot);
    }

    let Some(address) = request_ip(&req) else {
        error!(
            event = "ScannerPublicIpUnavailable",
            operation = "resolve_scanner_public_ip",
            error_kind = "request_context",
            error_code = "scanner_peer_address_unavailable",
            error_message = "authenticated scanner request has no resolved peer address",
            retryable = true,
            outcome = "request_failed",
            http_status = 503_u16,
            scanner_id = %query.scannerid,
            "authenticated scanner request had no peer address"
        );
        return HttpResponse::ServiceUnavailable().body("client address unavailable");
    };
    HttpResponse::Ok()
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .json(ScannerPublicIpResponse {
            ip: address.to_string(),
        })
}

#[derive(Deserialize)]
pub struct TaskDetailQuery {
    page: Option<i64>,
    page_size: Option<i64>,
    execution_id: Option<Uuid>,
    after: Option<String>,
    vulnerability_after: Option<String>,
}

#[derive(Serialize)]
struct TaskResultPort {
    os: Option<crate::os_detection::OsInference>,
    web: Option<crate::web_detection::WebInference>,
    icon_md5: Option<String>,
    favicon: Option<crate::web_assets::FaviconView>,
    port: i32,
    protocol: Option<String>,
    service: Option<String>,
    banner: Option<String>,
    other: Option<Value>,
    scan_time: Option<i64>,
}

#[derive(Serialize)]
struct TaskResultIp {
    ip: String,
    asn: Option<String>,
    isp: Option<String>,
    as_org: Option<String>,
    country_code: Option<String>,
    country_name: Option<String>,
    region_name: Option<String>,
    city_name: Option<String>,
    ports: Vec<TaskResultPort>,
}

fn task_result_pagination(page: Option<i64>, page_size: Option<i64>) -> (i64, i64, i64) {
    let page = page.unwrap_or(1).max(1);
    let page_size = page_size.unwrap_or(20).clamp(1, 100);
    (page, page_size, (page - 1).saturating_mul(page_size))
}

fn should_load_endpoint_results(task_kind: &str, result_count: i64) -> bool {
    task_kind == "ip" && result_count > 0
}

fn should_load_vulnerabilities(task_kind: &str, scan_profile: &str, result_count: i64) -> bool {
    task_kind == "ip"
        && matches!(scan_profile, "vulnerability_scan" | "full_scan")
        && result_count > 0
}

#[allow(clippy::too_many_arguments)]
async fn load_execution_results_from_elasticsearch(
    elasticsearch: &ElasticsearchService,
    filter_field: &str,
    filter_value: &str,
    excluded_execution_ids: &[String],
    include_execution_tiebreaker: bool,
    after: Option<Value>,
    page_size: i64,
    allow_web: bool,
    allow_service: bool,
) -> Result<(Vec<TaskResultIp>, Option<Value>), String> {
    let mut results: Vec<TaskResultIp> = Vec::new();
    let query = if excluded_execution_ids.is_empty() {
        json!({"term": {filter_field: filter_value}})
    } else {
        json!({
            "bool": {
                "filter": [{"term": {filter_field: filter_value}}],
                "must_not": [{"terms": {"execution_id": excluded_execution_ids}}]
            }
        })
    };
    let sort = if include_execution_tiebreaker {
        json!([{"ip":"asc"},{"port":"asc"},{"protocol":"asc"},{"execution_id":"asc"}])
    } else {
        json!([{"ip":"asc"},{"port":"asc"},{"protocol":"asc"}])
    };
    let mut body = json!({"size": page_size, "query": query, "sort": sort});
    if let Some(after) = after {
        body["search_after"] = after;
    }
    let response = elasticsearch
        .scan_query(ScanQueryIndex::ExecutionEndpoints, &body)
        .await?;
    let hits = response
        .pointer("/hits/hits")
        .and_then(Value::as_array)
        .ok_or("missing hits")?;
    for hit in hits {
        let source = hit
            .get("_source")
            .ok_or_else(|| "Elasticsearch execution hit is missing _source".to_owned())?;
        let ip = source
            .get("ip")
            .and_then(Value::as_str)
            .ok_or_else(|| "Elasticsearch execution hit is missing ip".to_owned())?;
        if results.last().is_none_or(|row| row.ip != ip) {
            let text = |field: &str| source.get(field).and_then(Value::as_str).map(str::to_owned);
            results.push(TaskResultIp {
                ip: ip.to_owned(),
                asn: text("asn"),
                isp: text("isp"),
                as_org: text("as_org"),
                country_code: text("country_code"),
                country_name: text("country_name"),
                region_name: text("region_name"),
                city_name: text("city_name"),
                ports: Vec::new(),
            });
        }
        if let Some(asset) = results.last_mut().filter(|asset| asset.ip == ip) {
            let kind = source.get("kind").and_then(Value::as_str).unwrap_or("port");
            let other = if kind == "service" && allow_service {
                json!({
                    "observation_kind": kind,
                    "source": source.get("source"),
                    "data": source.get("data")
                })
            } else {
                json!({
                    "observation_kind": if allow_service { kind } else { "port" },
                    "state": source.pointer("/data/state").and_then(Value::as_str).unwrap_or("open"),
                    "source": source.get("source")
                })
            };
            asset.ports.push(TaskResultPort {
                web: if allow_web {
                    crate::web_detection::endpoint_view(
                        source
                            .get("web")
                            .cloned()
                            .and_then(|v| serde_json::from_value(v).ok()),
                        source
                            .get("observed_at_ms")
                            .and_then(Value::as_i64)
                            .unwrap_or_default(),
                        chrono::Utc::now().timestamp_millis(),
                    )
                } else {
                    None
                },
                os: crate::os_detection::endpoint_view(
                    source
                        .get("os")
                        .cloned()
                        .and_then(|value| serde_json::from_value(value).ok()),
                    source
                        .get("observed_at_ms")
                        .and_then(Value::as_i64)
                        .unwrap_or_default(),
                    chrono::Utc::now().timestamp_millis(),
                ),
                icon_md5: source
                    .get("icon_md5")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                favicon: source
                    .get("favicon")
                    .cloned()
                    .and_then(|value| serde_json::from_value(value).ok()),
                port: source.get("port").and_then(Value::as_i64).unwrap_or(0) as i32,
                protocol: source
                    .get("protocol")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                service: if allow_service {
                    source
                        .get("service")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                } else {
                    None
                },
                banner: if allow_service {
                    source
                        .get("banner")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                } else {
                    None
                },
                other: Some(other),
                scan_time: source.get("observed_at_ms").and_then(Value::as_i64),
            });
        }
    }
    let next = (hits.len() == page_size as usize)
        .then(|| hits.last().and_then(|h| h.get("sort")).cloned())
        .flatten();
    Ok((results, next))
}

async fn load_vulnerabilities_from_elasticsearch(
    elasticsearch: &ElasticsearchService,
    filter_field: &str,
    filter_value: &str,
    excluded_execution_ids: &[String],
    include_execution_tiebreaker: bool,
    after: Option<Value>,
) -> Result<(Vec<Value>, i64, Option<Value>), String> {
    let mut body = vulnerability_search_body_for(
        filter_field,
        filter_value,
        excluded_execution_ids,
        include_execution_tiebreaker,
    );
    body["size"] = json!(20);
    if let Some(after) = after {
        body["search_after"] = after;
    }
    let response = elasticsearch
        .scan_query(ScanQueryIndex::Observations, &body)
        .await?;
    let total = response
        .pointer("/hits/total/value")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let findings = response
        .pointer("/hits/hits")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|hit| hit.get("_source"))
        .map(vulnerability_response)
        .collect();
    let next = response["hits"]["hits"]
        .as_array()
        .filter(|h| h.len() == 20)
        .and_then(|h| h.last())
        .and_then(|h| h.get("sort"))
        .cloned();
    Ok((findings, total, next))
}

#[cfg(test)]
fn vulnerability_search_body(execution_id: &str) -> Value {
    vulnerability_search_body_for("execution_id", execution_id, &[], false)
}

fn vulnerability_search_body_for(
    filter_field: &str,
    filter_value: &str,
    excluded_execution_ids: &[String],
    include_execution_tiebreaker: bool,
) -> Value {
    let mut bool_query = json!({
        "filter": [
            {"term": {filter_field: filter_value}},
            {"term": {"kind": "vulnerability"}}
        ]
    });
    if !excluded_execution_ids.is_empty() {
        bool_query["must_not"] = json!([{"terms": {"execution_id": excluded_execution_ids}}]);
    }
    let sort = if include_execution_tiebreaker {
        json!([
            {"observed_at": {"order": "desc", "format": "epoch_millis"}},
            {"observation_key": "asc"},
            {"execution_id": "asc"}
        ])
    } else {
        json!([
            {"observed_at": {"order": "desc", "format": "epoch_millis"}},
            {"observation_key": "asc"}
        ])
    };
    json!({
        "size": 500,
        "track_total_hits": true,
        "query": {"bool": bool_query},
        "sort": sort
    })
}

fn vulnerability_response(source: &Value) -> Value {
    let data = source.get("data").cloned().unwrap_or_else(|| json!({}));
    let mut finding = data.as_object().cloned().unwrap_or_default();
    finding.insert(
        "ip".into(),
        source.get("ip_address").cloned().unwrap_or(Value::Null),
    );
    finding.insert(
        "port".into(),
        source.get("port").cloned().unwrap_or(Value::Null),
    );
    finding.insert(
        "protocol".into(),
        source.get("protocol").cloned().unwrap_or(Value::Null),
    );
    finding.insert(
        "observed_at".into(),
        source.get("observed_at").cloned().unwrap_or(Value::Null),
    );
    Value::Object(finding)
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct HeartbeatPhaseTimings {
    pub(crate) handler_started: std::time::Instant,
    pub(crate) pool_wait_ms: u64,
    pub(crate) state_tx_ms: u64,
    pub(crate) lease_tx_ms: u64,
    pub(crate) diagnostics_ms: u64,
    pub(crate) handler_ms: u64,
}

#[derive(Clone)]
pub(crate) struct HeartbeatPhaseTimingsSlot(
    pub(crate) std::sync::Arc<std::sync::Mutex<Option<HeartbeatPhaseTimings>>>,
);

fn record_heartbeat_timings(req: &HttpRequest, timings: HeartbeatPhaseTimings) {
    if let Some(slot) = req.extensions().get::<HeartbeatPhaseTimingsSlot>() {
        *slot
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(timings);
    }
}

fn scanner_heartbeat_database_failure(error: &(dyn std::error::Error + 'static)) -> HttpResponse {
    if crate::db::retryable_error(error) {
        HttpResponse::ServiceUnavailable()
            .insert_header(("Retry-After", "1"))
            .finish()
    } else {
        HttpResponse::InternalServerError().finish()
    }
}

#[post("/api/scanner/heartbeat")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn scanner_heartbeat_handler(
    req: HttpRequest,
    pool: web::Data<Pool>,
    security: web::Data<SecurityConfig>,
    latency_history: web::Data<ScannerLatencyHistory>,
    maintenance: web::Data<SystemMaintenanceState>,
    runtime_settings: Option<web::Data<crate::runtime_config::RuntimeSettings>>,
    heartbeat: web::Json<ScannerHeartbeat>,
    diagnostics: Option<web::Data<std::sync::Arc<crate::scanner_diagnostics::Diagnostics>>>,
) -> impl Responder {
    let handler_started = std::time::Instant::now();
    let mut timings = HeartbeatPhaseTimings {
        handler_started,
        pool_wait_ms: 0,
        state_tx_ms: 0,
        lease_tx_ms: 0,
        diagnostics_ms: 0,
        handler_ms: 0,
    };
    record_heartbeat_timings(&req, timings);
    let Some(token) = bearer_token(&req) else {
        return HttpResponse::Unauthorized().body("missing scanner token");
    };
    let maintenance_snapshot = maintenance.snapshot().await;
    let should_block = maintenance_snapshot.blocks_new_work() && heartbeat.active_task_id.is_none();
    if let Some(response) = maintenance_gate_for_runtime_scanner(
        pool.get_ref(),
        security.get_ref(),
        heartbeat.scanner_id,
        token,
        maintenance_snapshot.clone(),
        should_block,
    )
    .await
    {
        return response;
    }
    if !matches!(heartbeat.state.as_str(), "idle" | "scanning" | "stopping") {
        return HttpResponse::BadRequest().body("invalid scanner state");
    }
    if heartbeat
        .local_config_check
        .as_ref()
        .is_some_and(|report| !report.valid_scanner_report())
    {
        return HttpResponse::BadRequest().body("invalid local configuration check");
    }
    if let Err(message) = heartbeat.scan_capabilities.validate() {
        return HttpResponse::BadRequest().body(message);
    }
    if heartbeat.config_state.supported_schema_versions.len() > 8
        || heartbeat
            .config_state
            .supported_schema_versions
            .iter()
            .any(|value| *value <= 0)
        || heartbeat
            .config_state
            .applied_revision
            .is_some_and(|value| value <= 0)
        || heartbeat
            .config_state
            .error
            .as_ref()
            .is_some_and(|value| value.len() > 500)
        || heartbeat
            .config_state
            .status
            .as_deref()
            .is_some_and(|value| !matches!(value, "local" | "staged" | "applied" | "rejected"))
    {
        return HttpResponse::BadRequest().body("invalid scanner configuration state");
    }
    if heartbeat.diagnostics.supported_versions.len() > 8
        || heartbeat
            .diagnostic_health
            .as_ref()
            .is_some_and(|h| !matches!(h.status.as_str(), "healthy" | "error" | "degraded"))
    {
        return HttpResponse::BadRequest().body("invalid diagnostics capabilities");
    }
    let token_hash =
        match crate::identity::hash_scanner_token(token, &security.scanner_token_pepper) {
            Ok(value) => value,
            Err(error) => {
                error_logs_error(
                    &req,
                    "ScannerHeartbeatCredentialHashError",
                    "hash_scanner_token",
                    &error,
                );
                return scanner_heartbeat_database_failure(&error);
            }
        };

    let ip_address = request_ip(&req).map(|address| address.to_string());
    let pool_started = std::time::Instant::now();
    let mut connection = match pool.get().await {
        Ok(connection) => connection,
        Err(error) => {
            timings.pool_wait_ms = pool_started.elapsed().as_millis() as u64;
            timings.handler_ms = handler_started.elapsed().as_millis() as u64;
            record_heartbeat_timings(&req, timings);
            error_logs_error(
                &req,
                "ScannerHeartbeatPoolError",
                "acquire_connection",
                &error,
            );
            return scanner_heartbeat_database_failure(&error);
        }
    };
    timings.pool_wait_ms = pool_started.elapsed().as_millis() as u64;
    let state_tx_started = std::time::Instant::now();
    let scanner_transaction = match connection.transaction().await {
        Ok(transaction) => transaction,
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerHeartbeatTransactionError",
                "begin_transaction",
                &error,
            );
            return scanner_heartbeat_database_failure(&error);
        }
    };
    if let Err(error) = scanner_transaction
        .batch_execute(
            "SET LOCAL lock_timeout = '1500ms'; SET LOCAL statement_timeout = '5s'; \
             SET LOCAL nm.scanner_heartbeat = 'on';",
        )
        .await
    {
        error_logs_error(
            &req,
            "ScannerHeartbeatTimeoutSetupError",
            "set_local_timeouts",
            &error,
        );
        return HttpResponse::ServiceUnavailable().finish();
    }
    let scanner_id = heartbeat.scanner_id.to_string();
    let system_version = format!(
        "{} {}",
        heartbeat.system.os_name, heartbeat.system.os_version
    );
    let cpu_cores = i32::try_from(heartbeat.system.cpu_cores).unwrap_or(i32::MAX);
    let ram_mb = i32::try_from(heartbeat.system.ram_total_mb).unwrap_or(i32::MAX);
    let uptime = i32::try_from(heartbeat.system.uptime_seconds).unwrap_or(i32::MAX);
    let public_ipv4 = match validate_public_ip(
        heartbeat.network_capabilities.ipv4.public_ip.as_deref(),
        false,
    ) {
        Ok(value) => value,
        Err(message) => return HttpResponse::BadRequest().body(message),
    };
    let public_ipv6 = match validate_public_ip(
        heartbeat.network_capabilities.ipv6.public_ip.as_deref(),
        true,
    ) {
        Ok(value) => value,
        Err(message) => return HttpResponse::BadRequest().body(message),
    };
    let network_status_reason = serde_json::json!({
        "ipv4": heartbeat.network_capabilities.ipv4.reason,
        "ipv6": heartbeat.network_capabilities.ipv6.reason,
    });
    let scan_capabilities = match serde_json::to_value(&heartbeat.scan_capabilities) {
        Ok(value) => value,
        Err(_) => return HttpResponse::BadRequest().body("invalid scan capabilities"),
    };
    let latency =
        heartbeat.latency_report.as_ref().and_then(|report| {
            match validate_latency_report(report) {
                Ok(latency) => Some(latency),
                Err(reason) => {
                    tracing::warn!(
                        scanner_id = %heartbeat.scanner_id,
                        reason,
                        "ignored invalid scanner latency report"
                    );
                    None
                }
            }
        });
    let latency_rtt_us = latency.as_ref().map(|value| value.rtt_us);
    let latency_network_rtt_us = latency.as_ref().map(|value| value.network_rtt_us);
    let latency_server_processing_us = latency.as_ref().map(|value| value.server_processing_us);
    let latency_measured_at = latency.as_ref().map(|value| value.measured_at);
    let latency_probe_id = latency.as_ref().map(|value| value.probe_id);
    let diagnostic_health = heartbeat.diagnostic_health.as_ref();
    let diagnostic_status = diagnostic_health.map_or("unknown", |health| health.status.as_str());
    let accepting_tasks = diagnostic_health.is_none_or(|health| health.accepting_tasks);
    let dropped_events =
        diagnostic_health.map_or(0, |health| health.dropped_events.min(i64::MAX as u64)) as i64;
    let diagnostics_capabilities = json!(heartbeat.diagnostics);
    let local_config_check = heartbeat
        .local_config_check
        .as_ref()
        .map(|report| json!(report));
    let reports_configuration = !heartbeat.config_state.supported_schema_versions.is_empty();
    let cpu_usage_pct = heartbeat
        .system
        .cpu_usage_pct
        .filter(|v| v.is_finite() && (0.0..=100.0).contains(v));
    let mem_usage_pct = heartbeat
        .system
        .mem_usage_pct
        .filter(|v| v.is_finite() && (0.0..=100.0).contains(v));
    let sharding_cfg = match runtime_settings.as_ref() {
        Some(rs) => rs.scan_sharding.get().await.value,
        None => crate::scan_control::sharding::ShardingConfig::default(),
    };
    let configured_rate = heartbeat.configured_rate.filter(|&v| v > 0);
    let active_pps = heartbeat
        .scan_progress
        .as_ref()
        .map(|p| p.measured_pps)
        .filter(|v| v.is_finite() && *v >= 0.0);
    let update = scanner_transaction
        .query_opt(
            "UPDATE scanner_info SET system_version = $1, scanner_version = $2, cpu_model = $3, \
             cpus = $4, ram = $5, uptime = $6, runtime_state = $7, last_seen_at = NOW(), \
             update_time = NOW(), outage_monitored_at = NOW(), is_run = ($7 <> 'stopping'), \
             ip_address = COALESCE($8::text::inet, ip_address), supports_ipv4 = $9, \
             supports_ipv6 = $10, ipv4_ready = $11, ipv6_ready = $12, \
             public_ipv4 = $13::text::inet, public_ipv6 = $14::text::inet, \
             network_status_reason = $15, network_capabilities_updated_at = NOW(), \
             scan_capabilities = $16, scan_capabilities_updated_at = NOW(), \
             latency_rtt_us = CASE WHEN $20::TIMESTAMPTZ IS NOT NULL \
                 AND (latency_measured_at IS NULL OR $20 >= latency_measured_at) \
                 THEN $17::BIGINT ELSE latency_rtt_us END, \
             latency_network_rtt_us = CASE WHEN $20::TIMESTAMPTZ IS NOT NULL \
                 AND (latency_measured_at IS NULL OR $20 >= latency_measured_at) \
                 THEN $18::BIGINT ELSE latency_network_rtt_us END, \
             latency_server_processing_us = CASE WHEN $20::TIMESTAMPTZ IS NOT NULL \
                 AND (latency_measured_at IS NULL OR $20 >= latency_measured_at) \
                 THEN $19::BIGINT ELSE latency_server_processing_us END, \
             latency_probe_id = CASE WHEN $20::TIMESTAMPTZ IS NOT NULL \
                 AND (latency_measured_at IS NULL OR $20 >= latency_measured_at) \
                 THEN $21::UUID ELSE latency_probe_id END, \
             latency_measured_at = CASE WHEN $20::TIMESTAMPTZ IS NOT NULL \
                 AND (latency_measured_at IS NULL OR $20 >= latency_measured_at) \
                 THEN $20::TIMESTAMPTZ ELSE latency_measured_at END, \
             diagnostics_capabilities = $24, accepting_tasks = $25, diagnostic_health = $26, \
             diagnostic_dropped_events = $27, \
             local_config_check = COALESCE($28, local_config_check), \
             applied_config_revision = CASE WHEN $29 THEN $30 ELSE applied_config_revision END, \
             config_status = CASE WHEN $29 THEN $31 ELSE config_status END, \
             config_error = CASE WHEN $29 THEN $32 ELSE config_error END, \
             config_reported_at = CASE WHEN $29 THEN NOW() ELSE config_reported_at END, \
             cpu_usage_pct = COALESCE($33, cpu_usage_pct), \
             mem_usage_pct = COALESCE($34, mem_usage_pct), \
             configured_rate = COALESCE($35, configured_rate), \
             active_pps = CASE WHEN $7 = 'scanning' THEN COALESCE($36, active_pps) ELSE NULL END, \
             capacity_tier = CASE WHEN capacity_tier = 'throttled' AND (throttle_until IS NULL OR throttle_until <= NOW()) \
                 THEN CASE WHEN measured_pps_ewma >= $37 THEN 'high' WHEN measured_pps_ewma IS NULL OR measured_pps_ewma >= $38 THEN 'standard' ELSE 'low' END \
                 ELSE capacity_tier END \
             WHERE scanner_id = $22 AND runtime_token_hash = $23 AND is_enable = TRUE \
             RETURNING id, measured_pps_ewma;",
            &[
                &system_version,
                &heartbeat.scanner_version,
                &heartbeat.system.cpu_model,
                &cpu_cores,
                &ram_mb,
                &uptime,
                &heartbeat.state,
                &ip_address,
                &heartbeat.network_capabilities.ipv4.supported,
                &heartbeat.network_capabilities.ipv6.supported,
                &heartbeat.network_capabilities.ipv4.ready,
                &heartbeat.network_capabilities.ipv6.ready,
                &public_ipv4.as_deref(),
                &public_ipv6.as_deref(),
                &network_status_reason,
                &scan_capabilities,
                &latency_rtt_us,
                &latency_network_rtt_us,
                &latency_server_processing_us,
                &latency_measured_at,
                &latency_probe_id,
                &scanner_id,
                &token_hash,
                &diagnostics_capabilities,
                &accepting_tasks,
                &diagnostic_status,
                &dropped_events,
                &local_config_check,
                &reports_configuration,
                &heartbeat.config_state.applied_revision,
                &heartbeat.config_state.status,
                &heartbeat.config_state.error,
                &cpu_usage_pct,
                &mem_usage_pct,
                &configured_rate,
                &active_pps,
                &sharding_cfg.high_tier_min_pps,
                &sharding_cfg.standard_tier_min_pps,
            ],
        )
        .await;
    let scanner_measured_ewma: Option<f64> = match update {
        Ok(Some(row)) => row.get("measured_pps_ewma"),
        Ok(None) => return HttpResponse::Unauthorized().body("unauthorized"),
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerHeartbeatUpdateError",
                "update_scanner_state",
                &error,
            );
            return scanner_heartbeat_database_failure(&error);
        }
    };
    let configuration_notice = match crate::scanner_config::load_configuration_notice(
        &scanner_transaction,
        &scanner_id,
        &heartbeat.config_state.supported_schema_versions,
        heartbeat.config_state.applied_revision,
        heartbeat.scan_capabilities.max_supported_service_probes,
    )
    .await
    {
        Ok(notice) => notice,
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerConfigurationHeartbeatError",
                "load_configuration_notice",
                error.as_ref(),
            );
            return scanner_heartbeat_database_failure(error.as_ref());
        }
    };
    if let Err(error) =
        crate::scanner_outage::record_recovery(&scanner_transaction, &scanner_id).await
    {
        error_logs_error(
            &req,
            "ScannerRecoveryError",
            "record_scanner_recovery",
            &error,
        );
        return scanner_heartbeat_database_failure(&error);
    }
    // 扫描器状态行与任务执行行使用两个短事务。过去这里会在等待任务租约锁时一直
    // 持有 scanner_info 行锁，导致同一扫描器后续心跳形成分钟级锁队列。
    if let Err(error) = scanner_transaction.commit().await {
        error_logs_error(
            &req,
            "ScannerHeartbeatCommitError",
            "commit_scanner_state",
            &error,
        );
        return scanner_heartbeat_database_failure(&error);
    }
    timings.state_tx_ms = state_tx_started.elapsed().as_millis() as u64;
    let lease_started = std::time::Instant::now();
    let mut lease = None;
    let mut cancel_command: Option<ScannerHeartbeatCommand> = None;
    if let Some(task_id) = heartbeat.active_task_id {
        let transaction = match connection.transaction().await {
            Ok(transaction) => transaction,
            Err(error) => {
                error_logs_error(
                    &req,
                    "ScannerLeaseTransactionError",
                    "begin_transaction",
                    &error,
                );
                return HttpResponse::ServiceUnavailable().finish();
            }
        };
        if let Err(error) = transaction
            .batch_execute(
                "SET LOCAL lock_timeout = '1500ms'; SET LOCAL statement_timeout = '5s'; \
                 SET LOCAL nm.scanner_heartbeat = 'on';",
            )
            .await
        {
            error_logs_error(
                &req,
                "ScannerLeaseTimeoutSetupError",
                "set_local_timeouts",
                &error,
            );
            return HttpResponse::ServiceUnavailable().finish();
        }
        let now_ms = crate::clock::get_unix_epoch_ms();
        let lease_expires_at = now_ms + crate::scan_control::dispatch::TASK_LEASE_MS;
        let active_exec_str = heartbeat.active_execution_id.map(|id| id.to_string());
        let reported_pct = heartbeat
            .scan_progress
            .as_ref()
            .map(|p| p.done_pct.clamp(0.0, 100.0));
        let reported_resume = heartbeat
            .scan_progress
            .as_ref()
            .map(|p| i64::try_from(p.resume_index).unwrap_or(i64::MAX));
        let renewed = match transaction
            .query_opt(
                "WITH allowed AS MATERIALIZED ( \
                     SELECT t.id, t.address_family, t.scan_profile, \
                            (api_scan_task_enabled(t) \
                             AND user_scan_scanner_allowed(t, $3) \
                             AND dns_scan_task_enabled(t) \
                             AND monitor_scan_task_enabled(t) \
                             AND generation_scan_task_enabled(t, $3)) AS task_allowed \
                     FROM scan_task t WHERE t.task_id = $2 \
                 ) \
                 UPDATE scan_task_execution e SET lease_expires_at = CASE \
                 WHEN e.maintenance_hold THEN NULL \
                 WHEN NOT e.cancel_requested AND allowed.task_allowed THEN $1::bigint \
                 ELSE e.lease_expires_at END, \
                 cancel_requested = e.cancel_requested OR NOT allowed.task_allowed, \
                 progress_pct = COALESCE($5, e.progress_pct), \
                 reported_resume_index = GREATEST(e.reported_resume_index, COALESCE($6, 0)) \
                 FROM allowed \
                 WHERE e.task_id = allowed.id AND e.assigned_scanner_id = $3 \
                 AND ($4::TEXT IS NULL OR e.execution_id = $4) \
                 AND e.execution_status = 'running' \
                 RETURNING e.id, e.execution_id, e.execution_kind, e.maintenance_hold, \
                 e.lease_expires_at, e.cancel_requested, e.cancel_reason, e.task_start_time, \
                 e.estimated_packets, e.low_pps_strikes, e.rebalance_count, \
                 allowed.address_family, allowed.scan_profile;",
                &[
                    &lease_expires_at,
                    &task_id.to_string(),
                    &scanner_id,
                    &active_exec_str,
                    &reported_pct,
                    &reported_resume,
                ],
            )
            .await
        {
            Err(error) => {
                error_logs_error(&req, "ScannerLeaseRenewError", "renew_task_lease", &error);
                return HttpResponse::ServiceUnavailable().finish();
            }
            Ok(row) => row,
        };
        if let Some(renewed) = renewed {
            let exec_pk: i32 = renewed.get("id");
            let exec_public_id =
                Uuid::parse_str(renewed.get::<_, String>("execution_id").as_str()).ok();
            let mut is_cancel_requested: bool = renewed.get("cancel_requested");
            let mut cancel_reason: Option<String> = renewed.get("cancel_reason");
            let exec_kind: String = renewed.get("execution_kind");
            let maintenance_hold: bool = renewed.get("maintenance_hold");

            // Slow-node shedding / shard rebalance check for running shard executions
            // during active masscan port discovery (never during --wait tail, zgrab2, or nuclei).
            if !is_cancel_requested
                && !maintenance_hold
                && exec_kind == "shard"
                && sharding_cfg.rebalance_enabled
                && let Some(progress) = heartbeat.scan_progress.as_ref()
                && progress.stage == "port_discovery"
                && progress.done_pct < 98.0
                && let Some(pps) = active_pps
            {
                let start_ms = renewed
                    .get::<_, Option<i64>>("task_start_time")
                    .unwrap_or(now_ms);
                let elapsed_secs = (now_ms - start_ms).max(0) / 1000;
                let est_packets = renewed.get::<_, i64>("estimated_packets").max(0) as f64;
                let done_ratio = f64::from(reported_pct.unwrap_or(0.0)) / 100.0;
                let remaining_packets = (est_packets * (1.0 - done_ratio)).max(0.0);
                let baseline_pps = scanner_measured_ewma
                    .or_else(|| configured_rate.map(f64::from))
                    .unwrap_or(sharding_cfg.standard_tier_min_pps);
                let threshold_pps = sharding_cfg
                    .rebalance_min_pps_floor
                    .max(baseline_pps * sharding_cfg.rebalance_low_pps_ratio);
                let est_remaining_secs = if pps > 1.0 {
                    remaining_packets / pps
                } else {
                    f64::INFINITY
                };
                let rebalance_count: i32 = renewed.get("rebalance_count");
                if elapsed_secs >= 45
                    && pps < threshold_pps
                    && est_remaining_secs > sharding_cfg.max_shard_duration_seconds as f64
                    && rebalance_count < 3
                {
                    let addr_family: String = renewed.get("address_family");
                    let scan_profile: String = renewed.get("scan_profile");
                    let has_faster_peer = transaction
                        .query_one(
                            &format!(
                                "SELECT EXISTS(SELECT 1 FROM scanner_info p \
                                 WHERE p.scanner_id <> $1 AND p.is_enable AND p.deleted_at IS NULL \
                                   AND p.accepting_tasks AND p.runtime_state <> 'stopping' \
                                   AND p.last_seen_at >= NOW() - ({}) * INTERVAL '1 second' \
                                   AND (p.throttle_until IS NULL OR p.throttle_until <= NOW()) \
                                   AND COALESCE((p.scan_capabilities->>'supports_sharding')::BOOLEAN, FALSE) \
                                   AND (($2 = 'ipv4' AND p.supports_ipv4 AND p.ipv4_ready) \
                                     OR ($2 = 'ipv6' AND p.supports_ipv6 AND p.ipv6_ready)) \
                                   AND p.scan_capabilities->'profiles' ? $3 \
                                   AND COALESCE(p.measured_pps_ewma, p.configured_rate::DOUBLE PRECISION, 50000.0) > GREATEST($4::DOUBLE PRECISION * 2.0, 10000.0))",
                                crate::scanner_health::seconds_sql()
                            ),
                            &[&scanner_id, &addr_family, &scan_profile, &pps],
                        )
                        .await
                        .map(|r| r.get::<_, bool>(0))
                        .unwrap_or(false);
                    if has_faster_peer {
                        let strikes = renewed.get::<_, i32>("low_pps_strikes").saturating_add(1);
                        if strikes >= sharding_cfg.rebalance_strikes as i32 {
                            let cooldown_secs = sharding_cfg.throttle_cooldown_seconds as i64;
                            let _ = transaction
                                .execute(
                                    "UPDATE scan_task_execution \
                                     SET cancel_requested = true, cancel_reason = 'rebalance', low_pps_strikes = $2 \
                                     WHERE id = $1",
                                    &[&exec_pk, &strikes],
                                )
                                .await;
                            let _ = transaction
                                .execute(
                                    "UPDATE scanner_info \
                                     SET capacity_tier = 'throttled', \
                                         throttle_until = NOW() + ($2::BIGINT * INTERVAL '1 second') \
                                     WHERE scanner_id = $1",
                                    &[&scanner_id, &cooldown_secs],
                                )
                                .await;
                            tracing::warn!(
                                event = "ScannerShardRebalanceTriggered",
                                scanner_id,
                                %task_id,
                                execution_id = ?exec_public_id,
                                active_pps = pps,
                                threshold_pps,
                                strikes,
                                "throttled slow scanner and requested shard rebalance"
                            );
                            is_cancel_requested = true;
                            cancel_reason = Some("rebalance".into());
                        } else {
                            let _ = transaction
                                .execute(
                                    "UPDATE scan_task_execution SET low_pps_strikes = $2 WHERE id = $1",
                                    &[&exec_pk, &strikes],
                                )
                                .await;
                        }
                    }
                } else if pps >= threshold_pps && renewed.get::<_, i32>("low_pps_strikes") > 0 {
                    let _ = transaction
                        .execute(
                            "UPDATE scan_task_execution SET low_pps_strikes = 0 WHERE id = $1",
                            &[&exec_pk],
                        )
                        .await;
                }
            }

            if is_cancel_requested {
                cancel_command = Some(ScannerHeartbeatCommand {
                    command_type: "cancel_task",
                    task_id,
                    execution_id: exec_public_id,
                    reason: cancel_reason,
                });
            } else {
                lease = Some(ScannerHeartbeatLease {
                    task_id,
                    execution_id: exec_public_id,
                    status: "renewed",
                    expires_at_ms: renewed.get("lease_expires_at"),
                    ttl_ms: if maintenance_hold {
                        crate::system_maintenance::RESULT_UPLOAD_GRACE_TTL_MS
                    } else {
                        crate::scan_control::dispatch::TASK_LEASE_MS
                    },
                    maintenance_hold,
                });
            }
        } else {
            // The final upload can commit while this heartbeat waits on the execution row.
            // Read the committed status in a new statement before reporting the lease lost.
            let completed = match transaction
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM scan_task_execution e \
                     JOIN scan_task t ON t.id = e.task_id WHERE t.task_id = $1 \
                     AND e.assigned_scanner_id = $2 \
                     AND ($3::TEXT IS NULL OR e.execution_id = $3) \
                     AND e.execution_status = 'succeeded');",
                    &[&task_id.to_string(), &scanner_id, &active_exec_str],
                )
                .await
            {
                Ok(row) => row.get::<_, bool>(0),
                Err(error) => {
                    error_logs_error(
                        &req,
                        "ScannerLeaseCompletionCheckError",
                        "check_task_completion",
                        &error,
                    );
                    return scanner_heartbeat_database_failure(&error);
                }
            };
            lease = Some(ScannerHeartbeatLease {
                task_id,
                execution_id: heartbeat.active_execution_id,
                status: if completed { "completed" } else { "lost" },
                expires_at_ms: None,
                ttl_ms: if completed {
                    0
                } else {
                    crate::scan_control::dispatch::TASK_LEASE_MS
                },
                maintenance_hold: false,
            });
        }
        if let Err(error) = transaction.commit().await {
            error_logs_error(&req, "ScannerLeaseCommitError", "commit_task_lease", &error);
            return HttpResponse::ServiceUnavailable().finish();
        }
    }
    timings.lease_tx_ms = lease_started.elapsed().as_millis() as u64;
    tracing::debug!(event="ScannerLeaseRenewCompleted", scanner_id, task_id=?heartbeat.active_task_id,
        elapsed_ms=timings.lease_tx_ms, "scanner lease transaction completed");
    if let Some(latency) = latency {
        latency_history.record(ScannerLatencyHistoryEntry {
            scanner_id,
            probe_id: latency.probe_id,
            measured_at: latency.measured_at,
            rtt_us: latency.rtt_us,
            server_processing_us: latency.server_processing_us,
            network_rtt_us: latency.network_rtt_us,
        });
    }
    let diagnostics_started = std::time::Instant::now();
    let diagnostic_requests = if diagnostics.as_ref().is_some_and(|d| d.config.enabled)
        && !maintenance_snapshot.blocks_new_work()
        && heartbeat
            .diagnostics
            .supported_versions
            .contains(&crate::scanner_diagnostics::protocol::VERSION)
    {
        match crate::scanner_diagnostics::pending_jobs_with_client(
            &connection,
            heartbeat.scanner_id,
        )
        .await
        {
            Ok(jobs) => jobs,
            Err(error) => {
                tracing::warn!(event="ScannerDiagnosticDispatchFailed", %error);
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    timings.diagnostics_ms = diagnostics_started.elapsed().as_millis() as u64;
    drop(connection);
    timings.handler_ms = handler_started.elapsed().as_millis() as u64;
    record_heartbeat_timings(&req, timings);
    HttpResponse::Ok().json(ScannerHeartbeatResponse {
        diagnostics_enabled: diagnostics.as_ref().is_some_and(|d| d.config.enabled),
        diagnostic_requests,
        success: true,
        lease,
        command: cancel_command,
        maintenance: maintenance_snapshot.enabled.then_some(maintenance_snapshot),
        configuration: configuration_notice,
    })
}

#[post("/api/scanner/task/fail")]
pub(crate) async fn scanner_task_failure_handler(
    req: HttpRequest,
    pool: web::Data<Pool>,
    security: web::Data<SecurityConfig>,
    maintenance: web::Data<SystemMaintenanceState>,
    failure: web::Json<ScannerTaskFailure>,
) -> impl Responder {
    let Some(token) = bearer_token(&req) else {
        return HttpResponse::Unauthorized().body("missing scanner token");
    };
    let maintenance_snapshot = maintenance.snapshot().await;
    if let Some(response) = maintenance_gate_for_runtime_scanner(
        pool.get_ref(),
        security.get_ref(),
        failure.scanner_id,
        token,
        maintenance_snapshot.clone(),
        maintenance_snapshot.blocks_all_scanner_requests(),
    )
    .await
    {
        return response;
    }
    let token_hash =
        match crate::identity::hash_scanner_token(token, &security.scanner_token_pepper) {
            Ok(value) => value,
            Err(error) => {
                error_logs_error(
                    &req,
                    "ScannerTaskFailureCredentialHashError",
                    "hash_scanner_token",
                    &error,
                );
                return HttpResponse::InternalServerError().finish();
            }
        };
    let mut connection = match pool.get().await {
        Ok(connection) => connection,
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerTaskFailurePoolError",
                "acquire_connection",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let scanner_id = failure.scanner_id.to_string();
    let task_id = failure.task_id.to_string();
    let reason: String = failure.error.chars().take(1000).collect();
    if failure.failure_class.as_deref().is_some_and(|c| {
        !matches!(
            c,
            "scan_error" | "route_unavailable" | "network_unavailable"
        )
    }) {
        return HttpResponse::BadRequest().finish();
    }
    let route_failure = matches!(
        failure.failure_class.as_deref(),
        Some("route_unavailable" | "network_unavailable")
    );
    let force_terminal = !failure.retryable;
    let transaction = match connection.transaction().await {
        Ok(value) => value,
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerTaskFailureTransactionError",
                "begin_transaction",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    match crate::scan_control::dispatch::validate_scanner_credentials_with_client(
        &transaction,
        failure.scanner_id,
        &token_hash,
    )
    .await
    {
        Ok(()) => {}
        Err(ApplyTaskError::ScannerUnauthorized) => {
            return HttpResponse::Unauthorized().body("unauthorized");
        }
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerTaskFailureCredentialCheckError",
                "validate_scanner_credentials",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    }
    let requested_execution_id = failure.execution_id.map(|id| id.to_string());
    let execution = match transaction
        .query_opt(
            "SELECT e.id FROM scan_task_execution e JOIN scan_task t ON t.id=e.task_id \
         WHERE t.task_id=$1 AND e.assigned_scanner_id=$2 \
         AND ($3::TEXT IS NULL OR e.execution_id=$3) \
         AND e.execution_status='running' LIMIT 1 FOR UPDATE OF e",
            &[&task_id, &scanner_id, &requested_execution_id],
        )
        .await
    {
        Ok(value) => value,
        Err(error) => {
            error_logs_error(&req, "TaskFailureLookupError", "load_execution", &error);
            return HttpResponse::InternalServerError().finish();
        }
    };
    if route_failure
        && let Some(execution) = &execution
        && let Err(error) =
            crate::scan_control::routing::record_outcome(&transaction, execution.get("id"), true)
                .await
    {
        error_logs_error(
            &req,
            "TaskFailureFeedbackError",
            "record_route_failure",
            &error,
        );
        return HttpResponse::InternalServerError().finish();
    }
    let changed = transaction
        .query(
            "UPDATE scan_task_execution SET execution_status = CASE WHEN $1::boolean OR attempt_count >= 3 THEN 'failed' ELSE 'pending' END, \
             task_end_time = CASE WHEN $1::boolean OR attempt_count >= 3 THEN $2::bigint ELSE NULL::bigint END, task_start_time = NULL, \
             assigned_scanner_id = CASE WHEN $1::boolean OR attempt_count >= 3 THEN assigned_scanner_id ELSE NULL END, \
             lease_expires_at = NULL, maintenance_hold = FALSE, maintenance_hold_until = NULL, \
             failure_reason = $3, cancel_requested = false, cancel_reason = NULL, low_pps_strikes = 0 \
             WHERE task_id = (SELECT id FROM scan_task WHERE task_id = $4) AND assigned_scanner_id = $5 \
             AND ($6::TEXT IS NULL OR execution_id = $6) \
             AND execution_status = 'running' RETURNING execution_status, task_id;",
            &[
                &force_terminal,
                &crate::clock::get_unix_epoch_ms(),
                &reason,
                &task_id,
                &scanner_id,
                &requested_execution_id,
            ],
        )
        .await;
    match changed {
        Ok(rows) if !rows.is_empty() => {
            let task_db_id: i32 = rows[0].get("task_id");
            let retryable = rows
                .iter()
                .any(|row| row.get::<_, String>("execution_status") == "pending");
            let status = if retryable { "pending" } else { "failed" };
            if rows.len() > 1 {
                error_logs(
                    &req,
                    "ScannerTaskDuplicateExecutions",
                    &format!(
                        "task_id={task_id} scanner_id={scanner_id} updated_executions={}",
                        rows.len()
                    ),
                );
            }
            if let Err(error) =
                crate::scan_control::dispatch::refresh_task_aggregate(&transaction, task_db_id)
                    .await
            {
                error_logs_error(
                    &req,
                    "ScannerTaskFailureAggregateError",
                    "refresh_task_aggregate",
                    &error,
                );
                return HttpResponse::InternalServerError().finish();
            }
            if let Err(error) =
                crate::target_generated::history::record_result(&transaction, task_db_id).await
            {
                error_logs_error(
                    &req,
                    "TaskFailureRefreshError",
                    "record_refresh_failure",
                    &error,
                );
                return HttpResponse::InternalServerError().finish();
            }
            if retryable
                && let Err(error) = transaction
                    .execute(
                        "DELETE FROM scan_task_routing WHERE task_id=$1",
                        &[&task_db_id],
                    )
                    .await
            {
                error_logs_error(
                    &req,
                    "TaskFailurePreferenceError",
                    "clear_preference",
                    &error,
                );
                return HttpResponse::InternalServerError().finish();
            }

            if let Err(error) = transaction.commit().await {
                error_logs_error(
                    &req,
                    "ScannerTaskFailureCommitError",
                    "commit_task_failure",
                    &error,
                );
                return HttpResponse::InternalServerError().finish();
            }
            HttpResponse::Ok().json(serde_json::json!({
                "success": true,
                "retryable": retryable,
                "status": status,
            }))
        }
        Ok(_) => HttpResponse::Conflict().body("task is not owned by scanner"),
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerTaskFailureUpdateError",
                "record_task_failure",
                &error,
            );
            HttpResponse::InternalServerError().finish()
        }
    }
}

#[post("/api/scanner/task/cancelled")]
pub(crate) async fn scanner_task_cancelled_handler(
    req: HttpRequest,
    pool: web::Data<Pool>,
    security: web::Data<SecurityConfig>,
    maintenance: web::Data<SystemMaintenanceState>,
    cancelled: web::Json<ScannerTaskCancelled>,
) -> impl Responder {
    let Some(token) = bearer_token(&req) else {
        return HttpResponse::Unauthorized().body("missing scanner token");
    };
    let maintenance_snapshot = maintenance.snapshot().await;
    if let Some(response) = maintenance_gate_for_runtime_scanner(
        pool.get_ref(),
        security.get_ref(),
        cancelled.scanner_id,
        token,
        maintenance_snapshot.clone(),
        maintenance_snapshot.blocks_all_scanner_requests(),
    )
    .await
    {
        return response;
    }
    let token_hash =
        match crate::identity::hash_scanner_token(token, &security.scanner_token_pepper) {
            Ok(value) => value,
            Err(error) => {
                error_logs_error(
                    &req,
                    "ScannerTaskCancelledCredentialHashError",
                    "hash_scanner_token",
                    &error,
                );
                return HttpResponse::InternalServerError().finish();
            }
        };
    let mut connection = match pool.get().await {
        Ok(connection) => connection,
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerTaskCancelledPoolError",
                "acquire_connection",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let transaction = match connection.transaction().await {
        Ok(value) => value,
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerTaskCancelledTransactionError",
                "begin_transaction",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    match crate::scan_control::dispatch::validate_scanner_credentials_with_client(
        &transaction,
        cancelled.scanner_id,
        &token_hash,
    )
    .await
    {
        Ok(()) => {}
        Err(ApplyTaskError::ScannerUnauthorized) => {
            return HttpResponse::Unauthorized().body("unauthorized");
        }
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerTaskCancelledCredentialCheckError",
                "validate_scanner_credentials",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    }
    let requested_execution_id = cancelled.execution_id.map(|id| id.to_string());
    let is_client_rebalance = cancelled.reason.as_deref() == Some("rebalance");
    let changed = transaction
        .query(
            "UPDATE scan_task_execution e SET \
             execution_status = CASE WHEN e.cancel_reason = 'rebalance' OR ($5::BOOLEAN AND e.execution_kind = 'shard') THEN 'pending' ELSE 'cancelled' END, \
             assigned_scanner_id = CASE WHEN e.cancel_reason = 'rebalance' OR ($5::BOOLEAN AND e.execution_kind = 'shard') THEN NULL ELSE e.assigned_scanner_id END, \
             task_start_time = CASE WHEN e.cancel_reason = 'rebalance' OR ($5::BOOLEAN AND e.execution_kind = 'shard') THEN NULL ELSE e.task_start_time END, \
             task_end_time = CASE WHEN e.cancel_reason = 'rebalance' OR ($5::BOOLEAN AND e.execution_kind = 'shard') THEN NULL ELSE $1 END, \
             lease_expires_at = NULL, maintenance_hold = FALSE, maintenance_hold_until = NULL, \
             cancel_requested = false, cancel_reason = NULL, low_pps_strikes = 0, \
             rebalance_count = e.rebalance_count + CASE WHEN e.cancel_reason = 'rebalance' OR ($5::BOOLEAN AND e.execution_kind = 'shard') THEN 1 ELSE 0 END, \
             failure_reason = NULL FROM scan_task t \
             WHERE e.task_id = t.id AND t.task_id = $2 AND e.assigned_scanner_id = $3 \
             AND ($4::TEXT IS NULL OR e.execution_id = $4) \
             AND e.execution_status = 'running' AND e.cancel_requested = true RETURNING e.task_id;",
            &[
                &crate::clock::get_unix_epoch_ms(),
                &cancelled.task_id.to_string(),
                &cancelled.scanner_id.to_string(),
                &requested_execution_id,
                &is_client_rebalance,
            ],
        )
        .await;
    match changed {
        Ok(rows) if !rows.is_empty() => {
            if let Err(error) = crate::scan_control::dispatch::refresh_task_aggregate(
                &transaction,
                rows[0].get("task_id"),
            )
            .await
            {
                error_logs_error(
                    &req,
                    "ScannerTaskCancelledAggregateError",
                    "refresh_task_aggregate",
                    &error,
                );
                return HttpResponse::InternalServerError().finish();
            }
            if let Err(error) = transaction.commit().await {
                error_logs_error(
                    &req,
                    "ScannerTaskCancelledCommitError",
                    "commit_task_cancellation",
                    &error,
                );
                return HttpResponse::InternalServerError().finish();
            }
            HttpResponse::Ok().json(serde_json::json!({"success": true}))
        }
        Ok(_) => HttpResponse::Conflict().body("task cancellation was not requested"),
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerTaskCancelledUpdateError",
                "mark_task_cancelled",
                &error,
            );
            HttpResponse::InternalServerError().finish()
        }
    }
}

#[get("/api/task/{task_id}")]
async fn get_task(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    task_id: web::Path<Uuid>,
    query: web::Query<TaskDetailQuery>,
    user: UserBaseI,
) -> impl Responder {
    let connection = match pool.get().await {
        Ok(connection) => connection,
        Err(error) => {
            error_logs_error(
                &req,
                "GetTaskDatabaseError",
                "acquire_database_connection",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let task_id = task_id.into_inner().to_string();
    let task = match connection
        .query_opt(
            "SELECT t.id, t.task_id, CASE WHEN t.task_kind IN ('dns', 'domain_probe') THEN t.dns_targets ELSE t.task_target::text[] END AS display_targets, \
             t.task_kind, t.task_port, t.task_initiator, \
             t.task_level, t.task_create_time, t.task_start_time, t.task_end_time, \
             t.task_status, t.lease_expires_at, t.attempt_count, t.failure_reason, t.cancel_requested, \
             t.retry_of_task_id, t.remarks, t.dispatch_mode, t.task_source, t.api_client_id, t.user_access_version, \
             t.generation_strategy, t.generation_metadata, t.task_group_id, t.address_family, t.scan_profile, t.scan_plan, t.dns_resolvers, \
             t.sharding_mode, t.shard_total, t.estimated_packets \
             FROM scan_task t \
             WHERE t.task_id = $1 AND ($2 = 1 OR t.user_id = $3) LIMIT 1;",
            &[&task_id, &user.role, &user.id],
        )
        .await
    {
        Ok(Some(task)) => task,
        Ok(None) => {
            return HttpResponse::NotFound().json(serde_json::json!({
                "success": false,
                "message": "task not found",
            }));
        }
        Err(error) => {
            error_logs_error(&req, "GetTaskDatabaseError", "load_task", &error);
            return HttpResponse::InternalServerError().finish();
        }
    };

    let task_pk: i32 = task.get("id");
    let routing = match crate::scan_control::routing::decision(&connection, task_pk).await {
        Ok(value) => value,
        Err(error) => {
            error_logs_error(
                &req,
                "TaskRoutingReadError",
                "load_routing_decision",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let task_group_id: Option<Uuid> = task.get("task_group_id");
    let task_group = if let Some(id) = task_group_id {
        match connection.query("SELECT task_id,task_status,cardinality(task_target) AS target_count FROM scan_task WHERE task_group_id=$1 AND ($2=1 OR user_id=$3) ORDER BY id", &[&id,&user.role,&user.id]).await {
            Ok(rows)=>rows.into_iter().map(|r|json!({"task_id":r.get::<_,String>("task_id"),"status":r.get::<_,String>("task_status"),"target_count":r.get::<_,i32>("target_count")})).collect::<Vec<_>>(),
            Err(error)=>{error_logs_error(&req,"TaskGroupReadError","load_task_group",&error);return HttpResponse::InternalServerError().finish();}
        }
    } else {
        Vec::new()
    };
    let execution_rows = match connection.query(
        "SELECT e.id, e.execution_id, e.execution_kind, e.shard_index, \
         e.shard_targets::text[] AS shard_targets, e.shard_ports, e.estimated_packets, \
         e.progress_pct, e.measured_pps, e.rebalance_count, \
         e.requested_scanner_id, e.assigned_scanner_id, \
         COALESCE(s.name, e.assigned_scanner_id, e.requested_scanner_id) AS scanner_name, s.location, \
         e.execution_status, e.attempt_count, e.task_start_time, e.task_end_time, e.lease_expires_at, \
         e.maintenance_hold, (EXTRACT(EPOCH FROM e.maintenance_hold_until) * 1000)::BIGINT AS maintenance_hold_until_ms, \
         e.failure_reason, e.cancel_requested, e.performance, e.routing_decision, COALESCE(e.result_ip_count, 0)::BIGINT AS ip_count, \
         COALESCE(e.result_port_count, 0)::BIGINT AS port_count, COALESCE(e.result_observation_count, 0)::BIGINT AS result_count, \
         CASE WHEN t.scan_profile IN ('dns_records', 'dns_enum', 'dns_cdn_probe', 'domain_probe') THEN 'not_applicable' \
              WHEN e.execution_status <> 'succeeded' THEN 'not_started' \
              WHEN p.processed_at IS NOT NULL THEN 'ready' \
              WHEN p.claim_token IS NOT NULL AND p.lease_expires_at > clock_timestamp() THEN 'running' \
              WHEN p.last_error IS NOT NULL THEN 'retrying' ELSE 'pending' END AS projection_status \
         FROM scan_task_execution e JOIN scan_task t ON t.id = e.task_id \
         LEFT JOIN scan_projection_outbox p ON p.execution_id = e.id \
         LEFT JOIN scanner_info s ON s.scanner_id = COALESCE(e.assigned_scanner_id, e.requested_scanner_id) \
         WHERE e.task_id = $1 AND e.execution_status <> 'superseded' \
         ORDER BY e.shard_index NULLS LAST, e.id;", &[&task_pk]).await {
        Ok(rows) => rows,
        Err(error) => { error_logs_error(&req, "GetTaskExecutionsError", "load_task_executions", &error); return HttpResponse::InternalServerError().finish(); }
    };
    let sharding_mode: String = task.get("sharding_mode");
    let shard_total: i32 = task.get("shard_total");
    let task_estimated_packets: i64 = task.get("estimated_packets");
    let merged_shard_view = sharding_mode != "none" && query.execution_id.is_none();
    let selected_execution = query
        .execution_id
        .and_then(|id| {
            execution_rows
                .iter()
                .find(|row| row.get::<_, String>("execution_id") == id.to_string())
        })
        .or_else(|| execution_rows.first());
    let Some(selected_execution) = selected_execution else {
        error_logs(
            &req,
            "GetTaskExecutionsError",
            "task has no execution records",
        );
        return HttpResponse::InternalServerError().finish();
    };
    let mut completed_shards = 0i64;
    let mut running_shards = 0i64;
    let mut pending_shards = 0i64;
    let mut failed_shards = 0i64;
    let mut cancelled_shards = 0i64;
    let mut completed_packets = 0f64;
    for row in &execution_rows {
        let status: &str = row.get("execution_status");
        let packets = row.get::<_, i64>("estimated_packets").max(0) as f64;
        let pct = f64::from(row.get::<_, f32>("progress_pct").clamp(0.0, 100.0));
        match status {
            "succeeded" => {
                completed_shards += 1;
                completed_packets += packets;
            }
            "running" => {
                running_shards += 1;
                completed_packets += packets * (pct / 100.0);
            }
            "pending" => pending_shards += 1,
            "failed" => failed_shards += 1,
            "cancelled" => cancelled_shards += 1,
            _ => {}
        }
    }
    let sharding_progress_pct = if sharding_mode == "none" {
        if task.get::<_, String>("task_status") == "succeeded" {
            100.0
        } else {
            f64::from(selected_execution.get::<_, f32>("progress_pct"))
        }
    } else if task_estimated_packets > 0 {
        (completed_packets / task_estimated_packets as f64 * 100.0).clamp(0.0, 100.0)
    } else if shard_total > 0 {
        (completed_shards as f64 / f64::from(shard_total) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let sharding_summary = json!({
        "mode": sharding_mode,
        "merged_view": merged_shard_view,
        "total_shards": shard_total,
        "expanded_shards": execution_rows.len(),
        "completed_shards": completed_shards,
        "running_shards": running_shards,
        "pending_shards": pending_shards,
        "failed_shards": failed_shards,
        "cancelled_shards": cancelled_shards,
        "estimated_packets": task_estimated_packets,
        "progress_pct": (sharding_progress_pct * 10.0).round() / 10.0,
    });
    let executions: Vec<Value> = execution_rows.iter().map(|row| serde_json::json!({
        "execution_id": row.get::<_, String>("execution_id"),
        "execution_kind": row.get::<_, String>("execution_kind"),
        "shard_index": row.get::<_, Option<i32>>("shard_index"),
        "shard_targets": row.get::<_, Option<Vec<String>>>("shard_targets"),
        "shard_ports": row.get::<_, Option<String>>("shard_ports"),
        "estimated_packets": row.get::<_, i64>("estimated_packets"),
        "progress_pct": row.get::<_, f32>("progress_pct"),
        "measured_pps": row.get::<_, Option<f64>>("measured_pps"),
        "rebalance_count": row.get::<_, i32>("rebalance_count"),
        "requested_scanner_id": row.get::<_, Option<String>>("requested_scanner_id"),
        "scanner_id": row.get::<_, Option<String>>("assigned_scanner_id"),
        "scanner_name": row.get::<_, Option<String>>("scanner_name"),
        "scanner_location": row.get::<_, Option<String>>("location"),
        "performance": row.get::<_, Option<Value>>("performance"),
        "routing_decision": row.get::<_, Option<Value>>("routing_decision"),
        "status": row.get::<_, String>("execution_status"),
        "projection_status": row.get::<_, String>("projection_status"),
        "attempt_count": row.get::<_, i32>("attempt_count"),
        "task_start_time": row.get::<_, Option<i64>>("task_start_time"),
        "task_end_time": row.get::<_, Option<i64>>("task_end_time"),
        "lease_expires_at": row.get::<_, Option<i64>>("lease_expires_at"),
        "failure_reason": row.get::<_, Option<String>>("failure_reason"),
        "cancel_requested": row.get::<_, bool>("cancel_requested"),
        "summary": {"ip_count": row.get::<_, i64>("ip_count"), "port_count": row.get::<_, i64>("port_count"), "result_count": row.get::<_, i64>("result_count")}
    })).collect();
    let (page, page_size, _) = task_result_pagination(query.page, query.page_size);
    let expected_endpoint_after_len = if merged_shard_view { 4 } else { 3 };
    let after = match query
        .after
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()
    {
        Ok(value)
            if value.as_ref().is_none_or(|v| {
                v.as_array()
                    .is_some_and(|a| a.len() == expected_endpoint_after_len)
            }) =>
        {
            value
        }
        _ => return HttpResponse::BadRequest().finish(),
    };
    let (ip_count, port_count, result_count) = if merged_shard_view {
        execution_rows.iter().fold((0i64, 0i64, 0i64), |acc, row| {
            (
                acc.0.saturating_add(row.get::<_, i64>("ip_count")),
                acc.1.saturating_add(row.get::<_, i64>("port_count")),
                acc.2.saturating_add(row.get::<_, i64>("result_count")),
            )
        })
    } else {
        (
            selected_execution.get::<_, i64>("ip_count"),
            selected_execution.get::<_, i64>("port_count"),
            selected_execution.get::<_, i64>("result_count"),
        )
    };
    let selected_execution_pk: i32 = selected_execution.get("id");
    let task_kind = task.get::<_, String>("task_kind");
    let generation_metadata = task.get::<_, Option<Value>>("generation_metadata");
    let stored_scan_profile = task.get::<_, String>("scan_profile");

    let superseded_execution_ids: Vec<String> = if merged_shard_view {
        connection
            .query(
                "SELECT execution_id FROM scan_task_execution \
                 WHERE task_id = $1 AND execution_status = 'superseded';",
                &[&task_pk],
            )
            .await
            .map(|rows| rows.into_iter().map(|r| r.get("execution_id")).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    // Load detailed execution lifecycle timestamps for the task detail timeline.
    // All lookups use primary/foreign key indexes and degrade gracefully on error.
    let routing_updated_at: Option<i64> = connection
        .query_opt(
            "SELECT (EXTRACT(EPOCH FROM updated_at) * 1000)::BIGINT AS ts \
             FROM scan_task_routing WHERE task_id = $1 LIMIT 1;",
            &[&task_pk],
        )
        .await
        .ok()
        .flatten()
        .and_then(|row| row.get("ts"));

    let upload_timeline = if merged_shard_view {
        connection
            .query_one(
                "SELECT COUNT(*)::BIGINT AS batch_count, \
                 COALESCE(SUM(b.observation_count), 0)::BIGINT AS observation_count, \
                 (EXTRACT(EPOCH FROM MIN(b.created_at)) * 1000)::BIGINT AS first_batch_at, \
                 (EXTRACT(EPOCH FROM MAX(b.created_at)) * 1000)::BIGINT AS last_batch_at, \
                 COALESCE(BOOL_OR(b.is_final), FALSE) AS has_final_batch, \
                 MAX(b.protocol_version)::INT AS protocol_version, \
                 COUNT(*) FILTER (WHERE b.last_write_error IS NOT NULL)::BIGINT AS failed_batches \
                 FROM scan_result_batch b \
                 JOIN scan_task_execution e ON e.id = b.execution_id \
                 WHERE e.task_id = $1 AND e.execution_status <> 'superseded';",
                &[&task_pk],
            )
            .await
    } else {
        connection
            .query_one(
                "SELECT COUNT(*)::BIGINT AS batch_count, \
                 COALESCE(SUM(observation_count), 0)::BIGINT AS observation_count, \
                 (EXTRACT(EPOCH FROM MIN(created_at)) * 1000)::BIGINT AS first_batch_at, \
                 (EXTRACT(EPOCH FROM MAX(created_at)) * 1000)::BIGINT AS last_batch_at, \
                 COALESCE(BOOL_OR(is_final), FALSE) AS has_final_batch, \
                 MAX(protocol_version)::INT AS protocol_version, \
                 COUNT(*) FILTER (WHERE last_write_error IS NOT NULL)::BIGINT AS failed_batches \
                 FROM scan_result_batch WHERE execution_id = $1;",
                &[&selected_execution_pk],
            )
            .await
    }
    .ok()
    .map(|row| {
        json!({
            "batch_count": row.get::<_, i64>("batch_count"),
            "observation_count": row.get::<_, i64>("observation_count"),
            "first_batch_at": row.get::<_, Option<i64>>("first_batch_at"),
            "last_batch_at": row.get::<_, Option<i64>>("last_batch_at"),
            "has_final_batch": row.get::<_, bool>("has_final_batch"),
            "protocol_version": row.get::<_, Option<i32>>("protocol_version"),
            "failed_batches": row.get::<_, i64>("failed_batches"),
        })
    });

    let projection_timeline = if merged_shard_view {
        connection
            .query_opt(
                "SELECT (EXTRACT(EPOCH FROM MIN(p.created_at)) * 1000)::BIGINT AS created_at, \
                 CASE WHEN COUNT(*) > 0 AND COUNT(*) = COUNT(p.processed_at) THEN (EXTRACT(EPOCH FROM MAX(p.processed_at)) * 1000)::BIGINT ELSE NULL END AS processed_at, \
                 (EXTRACT(EPOCH FROM MAX(p.updated_at)) * 1000)::BIGINT AS updated_at, \
                 CASE WHEN COUNT(*) = 0 THEN NULL WHEN COUNT(*) = COUNT(p.processed_at) THEN 'completed' ELSE 'running' END AS phase, \
                 COALESCE(SUM(p.processed_endpoints), 0)::BIGINT AS processed_endpoints, \
                 COALESCE(MAX(p.attempts), 0)::INT AS attempts, \
                 MAX(p.last_error) AS last_error \
                 FROM scan_projection_outbox p \
                 JOIN scan_task_execution e ON e.id = p.execution_id \
                 WHERE e.task_id = $1 AND e.execution_status <> 'superseded' \
                 HAVING COUNT(*) > 0;",
                &[&task_pk],
            )
            .await
    } else {
        connection
            .query_opt(
                "SELECT (EXTRACT(EPOCH FROM created_at) * 1000)::BIGINT AS created_at, \
                 (EXTRACT(EPOCH FROM processed_at) * 1000)::BIGINT AS processed_at, \
                 (EXTRACT(EPOCH FROM updated_at) * 1000)::BIGINT AS updated_at, \
                 phase, processed_endpoints, attempts, last_error \
                 FROM scan_projection_outbox WHERE execution_id = $1 LIMIT 1;",
                &[&selected_execution_pk],
            )
            .await
    }
    .ok()
    .flatten()
    .map(|row| {
        json!({
            "created_at": row.get::<_, Option<i64>>("created_at"),
            "processed_at": row.get::<_, Option<i64>>("processed_at"),
            "updated_at": row.get::<_, Option<i64>>("updated_at"),
            "phase": row.get::<_, Option<String>>("phase").unwrap_or_default(),
            "processed_endpoints": row.get::<_, i64>("processed_endpoints"),
            "attempts": row.get::<_, i32>("attempts"),
            "last_error": row.get::<_, Option<String>>("last_error"),
        })
    });

    let os_detection_timeline = if merged_shard_view {
        connection
            .query_opt(
                "SELECT (EXTRACT(EPOCH FROM MIN(o.available_at)) * 1000)::BIGINT AS available_at, \
                 CASE WHEN COUNT(*) > 0 AND COUNT(*) = COUNT(o.processed_at) THEN (EXTRACT(EPOCH FROM MAX(o.processed_at)) * 1000)::BIGINT ELSE NULL END AS processed_at, \
                 (EXTRACT(EPOCH FROM MAX(o.updated_at)) * 1000)::BIGINT AS updated_at, \
                 COALESCE(MAX(o.attempts), 0)::INT AS attempts, \
                 MAX(o.last_error) AS last_error \
                 FROM os_detection_outbox o \
                 JOIN scan_task_execution e ON e.id = o.execution_id \
                 WHERE e.task_id = $1 AND e.execution_status <> 'superseded' \
                 HAVING COUNT(*) > 0;",
                &[&task_pk],
            )
            .await
    } else {
        connection
            .query_opt(
                "SELECT (EXTRACT(EPOCH FROM available_at) * 1000)::BIGINT AS available_at, \
                 (EXTRACT(EPOCH FROM processed_at) * 1000)::BIGINT AS processed_at, \
                 (EXTRACT(EPOCH FROM updated_at) * 1000)::BIGINT AS updated_at, \
                 attempts, last_error \
                 FROM os_detection_outbox WHERE execution_id = $1 \
                 ORDER BY ruleset_revision DESC LIMIT 1;",
                &[&selected_execution_pk],
            )
            .await
    }
    .ok()
    .flatten()
    .map(|row| {
        json!({
            "available_at": row.get::<_, Option<i64>>("available_at"),
            "processed_at": row.get::<_, Option<i64>>("processed_at"),
            "updated_at": row.get::<_, Option<i64>>("updated_at"),
            "attempts": row.get::<_, i32>("attempts"),
            "last_error": row.get::<_, Option<String>>("last_error"),
        })
    });

    let web_detection_timeline = if merged_shard_view {
        connection
            .query_opt(
                "SELECT (EXTRACT(EPOCH FROM MIN(w.available_at)) * 1000)::BIGINT AS available_at, \
                 CASE WHEN COUNT(*) > 0 AND COUNT(*) = COUNT(w.processed_at) THEN (EXTRACT(EPOCH FROM MAX(w.processed_at)) * 1000)::BIGINT ELSE NULL END AS processed_at, \
                 (EXTRACT(EPOCH FROM MAX(w.updated_at)) * 1000)::BIGINT AS updated_at, \
                 COALESCE(MAX(w.attempts), 0)::INT AS attempts, \
                 MAX(w.last_error) AS last_error \
                 FROM web_detection_outbox w \
                 JOIN scan_task_execution e ON e.id = w.execution_id \
                 WHERE e.task_id = $1 AND e.execution_status <> 'superseded' \
                 HAVING COUNT(*) > 0;",
                &[&task_pk],
            )
            .await
    } else {
        connection
            .query_opt(
                "SELECT (EXTRACT(EPOCH FROM available_at) * 1000)::BIGINT AS available_at, \
                 (EXTRACT(EPOCH FROM processed_at) * 1000)::BIGINT AS processed_at, \
                 (EXTRACT(EPOCH FROM updated_at) * 1000)::BIGINT AS updated_at, \
                 attempts, last_error \
                 FROM web_detection_outbox WHERE execution_id = $1 \
                 ORDER BY ruleset_revision DESC LIMIT 1;",
                &[&selected_execution_pk],
            )
            .await
    }
    .ok()
    .flatten()
    .map(|row| {
        json!({
            "available_at": row.get::<_, Option<i64>>("available_at"),
            "processed_at": row.get::<_, Option<i64>>("processed_at"),
            "updated_at": row.get::<_, Option<i64>>("updated_at"),
            "attempts": row.get::<_, i32>("attempts"),
            "last_error": row.get::<_, Option<String>>("last_error"),
        })
    });

    let aggregated_projection_status = if merged_shard_view {
        let statuses: Vec<&str> = execution_rows
            .iter()
            .map(|row| row.get::<_, &str>("projection_status"))
            .collect();
        if statuses.iter().all(|&s| s == "not_applicable") {
            "not_applicable".to_owned()
        } else if statuses.contains(&"retrying") {
            "retrying".to_owned()
        } else if statuses.contains(&"running") {
            "running".to_owned()
        } else if statuses.contains(&"pending") {
            "pending".to_owned()
        } else if !statuses.is_empty()
            && statuses.iter().all(|&s| s == "ready")
            && completed_shards >= i64::from(shard_total)
        {
            "ready".to_owned()
        } else if statuses.contains(&"ready") {
            "running".to_owned()
        } else {
            "not_started".to_owned()
        }
    } else {
        selected_execution.get::<_, String>("projection_status")
    };
    let merged_maintenance_hold = execution_rows
        .iter()
        .any(|row| row.get::<_, bool>("maintenance_hold"));
    let merged_maintenance_hold_until = execution_rows
        .iter()
        .filter_map(|row| row.get::<_, Option<i64>>("maintenance_hold_until_ms"))
        .max();

    let execution_timeline = json!({
        "routing_updated_at": routing_updated_at,
        "maintenance_hold": if merged_shard_view { merged_maintenance_hold } else { selected_execution.get::<_, bool>("maintenance_hold") },
        "maintenance_hold_until": if merged_shard_view { merged_maintenance_hold_until } else { selected_execution.get::<_, Option<i64>>("maintenance_hold_until_ms") },
        "upload": upload_timeline,
        "projection": projection_timeline,
        "os_detection": os_detection_timeline,
        "web_detection": web_detection_timeline,
    });

    // Rows own their values; permission checks and metadata loading are complete.
    drop(connection);
    let allow_web = crate::access::allows_web_detection(&req, &user);
    let allow_service = crate::access::allows_service_identification(&req, &user);
    let es_filter_field = if merged_shard_view {
        "task_id"
    } else {
        "execution_id"
    };
    let selected_exec_id_str: String = selected_execution.get("execution_id");
    let es_filter_value = if merged_shard_view {
        task_id.as_str()
    } else {
        selected_exec_id_str.as_str()
    };
    let (results, next_after, endpoint_results_available) =
        if should_load_endpoint_results(&task_kind, result_count) {
            match load_execution_results_from_elasticsearch(
                elasticsearch.get_ref(),
                es_filter_field,
                es_filter_value,
                &superseded_execution_ids,
                merged_shard_view,
                after,
                page_size,
                allow_web,
                allow_service,
            )
            .await
            {
                Ok((results, next)) => (results, next, true),
                Err(error) => {
                    error_logs(&req, "GetTaskResultsElasticsearchError", &error);
                    (Vec::new(), None, false)
                }
            }
        } else {
            (Vec::new(), None, true)
        };
    let expected_vuln_after_len = if merged_shard_view { 3 } else { 2 };
    let vulnerability_after = match query
        .vulnerability_after
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()
    {
        Ok(value)
            if value.as_ref().is_none_or(|v| {
                v.as_array()
                    .is_some_and(|a| a.len() == expected_vuln_after_len)
            }) =>
        {
            value
        }
        _ => return HttpResponse::BadRequest().finish(),
    };
    let (vulnerabilities, vulnerability_count, vulnerability_next, vulnerabilities_available) =
        if should_load_vulnerabilities(&task_kind, &stored_scan_profile, result_count) {
            match load_vulnerabilities_from_elasticsearch(
                elasticsearch.get_ref(),
                es_filter_field,
                es_filter_value,
                &superseded_execution_ids,
                merged_shard_view,
                vulnerability_after,
            )
            .await
            {
                Ok((vulnerabilities, vulnerability_count, next)) => {
                    (vulnerabilities, Some(vulnerability_count), next, true)
                }
                Err(error) => {
                    error_logs(&req, "GetTaskVulnerabilitiesElasticsearchError", &error);
                    (Vec::new(), None, None, false)
                }
            }
        } else {
            (Vec::new(), Some(0), None, true)
        };
    let display_scan_profile = crate::scan_control::creation::display_scan_profile(
        &stored_scan_profile,
        generation_metadata.as_ref(),
    );
    let retry_allowed = task.get::<_, Option<i32>>("api_client_id").is_none()
        && generation_metadata
            .as_ref()
            .is_none_or(|metadata| metadata.get("automatic_domain").is_none())
        && crate::access::Access::from_request(&req).is_some_and(|access| {
            access.allows(crate::access::Permission::RetryScan)
                && (access.role == 1
                    || access.legacy_user()
                    || task.get::<_, Option<i64>>("user_access_version") == Some(access.version))
        });
    let response_start_time = if merged_shard_view {
        task.get::<_, Option<i64>>("task_start_time")
    } else {
        selected_execution.get::<_, Option<i64>>("task_start_time")
    };
    let response_end_time = if merged_shard_view {
        task.get::<_, Option<i64>>("task_end_time")
    } else {
        selected_execution.get::<_, Option<i64>>("task_end_time")
    };
    let response_scanner_id = if merged_shard_view {
        None
    } else {
        selected_execution.get::<_, Option<String>>("assigned_scanner_id")
    };
    let response_scanner_name = if merged_shard_view {
        None
    } else {
        selected_execution.get::<_, Option<String>>("scanner_name")
    };
    let response_lease_expires_at = if merged_shard_view {
        None
    } else {
        selected_execution.get::<_, Option<i64>>("lease_expires_at")
    };
    let response_attempt_count = if merged_shard_view {
        task.get::<_, i32>("attempt_count")
    } else {
        selected_execution.get::<_, i32>("attempt_count")
    };
    let response_failure_reason = if merged_shard_view {
        task.get::<_, Option<String>>("failure_reason")
    } else {
        selected_execution.get::<_, Option<String>>("failure_reason")
    };
    let response_cancel_requested = if merged_shard_view {
        task.get::<_, bool>("cancel_requested")
    } else {
        selected_execution.get::<_, bool>("cancel_requested")
    };
    HttpResponse::Ok().json(serde_json::json!({
        "success": true,
        "data": {
            "retry_allowed": retry_allowed,
            "task_id": task.get::<_, String>("task_id"),
            "task_target": task.get::<_, Vec<String>>("display_targets"),
            "task_kind": task_kind,
            "task_port": task.get::<_, String>("task_port"),
            "task_initiator": task.get::<_, String>("task_initiator"),
            "task_level": task.get::<_, i32>("task_level"),
            "task_create_time": task.get::<_, i64>("task_create_time"),
            "task_start_time": response_start_time,
            "task_end_time": response_end_time,
            "task_status": task.get::<_, String>("task_status"),
            "dispatch_mode": task.get::<_, String>("dispatch_mode"),
            "routing": routing,
            "task_group_id": task_group_id,
            "task_group": task_group,
            "task_source": task.get::<_, String>("task_source"),
            "generation_strategy": task.get::<_, Option<String>>("generation_strategy"),
            "generation_metadata": generation_metadata,
            "address_family": task.get::<_, String>("address_family"),
            "scan_profile": display_scan_profile,
            "task_scan_profile": stored_scan_profile,
            "scan_plan": task.get::<_, Value>("scan_plan"),
            "dns_resolvers": task.get::<_, Value>("dns_resolvers"),
            "selected_execution_id": if merged_shard_view { Value::Null } else { json!(selected_execution.get::<_, String>("execution_id")) },
            "sharding": sharding_summary,
            "projection_status": aggregated_projection_status,
            "execution_timeline": execution_timeline,
            "executions": executions,
            "scanner_id": response_scanner_id,
            "scanner_name": response_scanner_name,
            "lease_expires_at": response_lease_expires_at,
            "attempt_count": response_attempt_count,
            "failure_reason": response_failure_reason,
            "cancel_requested": response_cancel_requested,
            "retry_of_task_id": task.get::<_, Option<String>>("retry_of_task_id"),
            "remarks": task.get::<_, Option<String>>("remarks"),
            "summary": {
                "ip_count": ip_count,
                "port_count": port_count,
                "result_count": result_count,
                "vulnerability_count": vulnerability_count,
            },
            "results": results,
            "vulnerabilities": vulnerabilities,
            "vulnerability_next": vulnerability_next,
            "result_availability": {
                "endpoints": endpoint_results_available,
                "vulnerabilities": vulnerabilities_available,
            },
            "pagination": {
                "page": page,
                "page_size": page_size,
                "next_after": next_after,
                "total_items": port_count,
                "total_pages": if port_count == 0 { 1 } else { (port_count + page_size - 1) / page_size },
            }
        }
    }))
}

/// Requeue only failed or cancelled shard executions of a sharded task without
/// re-running already succeeded shards (prefix/shard-level resume).
#[post("/api/task/{task_id}/retry-failed-shards")]
pub(crate) async fn retry_failed_shards(
    req: HttpRequest,
    pool: web::Data<Pool>,
    task_id: web::Path<Uuid>,
    user: UserBaseI,
) -> impl Responder {
    let public_task_id = task_id.into_inner().to_string();
    let mut connection = match pool.get().await {
        Ok(connection) => connection,
        Err(error) => {
            error_logs_error(
                &req,
                "RetryFailedShardsPoolError",
                "acquire_connection",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let tx = match connection.transaction().await {
        Ok(tx) => tx,
        Err(error) => {
            error_logs_error(
                &req,
                "RetryFailedShardsTxError",
                "begin_transaction",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let task_row = match tx
        .query_opt(
            "SELECT id, user_id, sharding_mode, user_access_version, api_client_id, generation_metadata \
             FROM scan_task WHERE task_id = $1 AND ($2 = 1 OR user_id = $3) FOR UPDATE",
            &[&public_task_id, &user.role, &user.id],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return HttpResponse::NotFound()
                .json(json!({"success": false, "message": "任务不存在或无权操作"}));
        }
        Err(error) => {
            error_logs_error(&req, "RetryFailedShardsLoadError", "load_task", &error);
            return HttpResponse::InternalServerError().finish();
        }
    };
    if task_row.get::<_, Option<i32>>("api_client_id").is_some() {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "开放平台任务须通过原应用重试"}));
    }
    let owner_id: i32 = task_row.get("user_id");
    let user_access_version: Option<i64> = task_row.get("user_access_version");
    let current_access = crate::access::Access::from_request(&req);
    if current_access.as_ref().is_some_and(|access| {
        access.role != 1
            && (access.legacy_user()
                || !access.allows(crate::access::Permission::RetryScan)
                || user_access_version != Some(access.version))
    }) {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "任务与当前授权不一致，请重新创建"}));
    }
    if let Err(error) =
        crate::access::ensure_scan_authorized(&tx, owner_id, user_access_version).await
    {
        return crate::handlers::access::update_error(error);
    }
    let owner_is_legacy: bool = match tx
        .query_one(
            "SELECT role=2 AND access_policy IS NULL FROM users WHERE id=$1",
            &[&owner_id],
        )
        .await
    {
        Ok(row) => row.get(0),
        Err(error) => {
            error_logs_error(
                &req,
                "RetryFailedShardsOwnerCheckError",
                "check_task_owner",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    if owner_is_legacy {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "任务属主必须配置显式扫描授权"}));
    }
    let generation_metadata: Option<Value> = task_row.get("generation_metadata");
    if generation_metadata
        .as_ref()
        .is_some_and(|metadata| metadata.get("automatic_domain").is_some())
    {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "旧版自动域名发现任务已下线"}));
    }
    if generation_metadata
        .as_ref()
        .and_then(|m| m.get("target_monitor"))
        .is_some()
    {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "请从原监控规则重新运行此任务"}));
    }
    let sharding_mode: String = task_row.get("sharding_mode");
    if sharding_mode == "none" {
        return HttpResponse::BadRequest()
            .json(json!({"success": false, "message": "当前任务不是分片任务，请使用普通重试"}));
    }
    let task_pk: i32 = task_row.get("id");
    let failed_rows = match tx
        .query(
            "SELECT e.id, e.shard_index, e.shard_targets::text[] AS shard_targets, \
             e.shard_ports, e.estimated_packets, e.masscan_seed, \
             EXISTS(SELECT 1 FROM scan_result_batch b WHERE b.execution_id = e.id) AS has_receipts \
             FROM scan_task_execution e \
             WHERE e.task_id = $1 AND e.execution_kind = 'shard' \
               AND e.execution_status IN ('failed', 'cancelled') \
             ORDER BY e.shard_index NULLS LAST, e.id FOR UPDATE",
            &[&task_pk],
        )
        .await
    {
        Ok(rows) => rows,
        Err(error) => {
            error_logs_error(
                &req,
                "RetryFailedShardsQueryError",
                "load_failed_shards",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    if failed_rows.is_empty() {
        return HttpResponse::BadRequest()
            .json(json!({"success": false, "message": "没有需要重跑的失败或已取消分片"}));
    }
    let now_ms = crate::clock::get_unix_epoch_ms();
    let mut retried_count = 0usize;
    for row in failed_rows {
        let exec_pk: i32 = row.get("id");
        let has_receipts: bool = row.get("has_receipts");
        let result = if has_receipts {
            let shard_index: Option<i32> = row.get("shard_index");
            let shard_targets: Option<Vec<String>> = row.get("shard_targets");
            let shard_ports: Option<String> = row.get("shard_ports");
            let estimated_packets: i64 = row.get("estimated_packets");
            let masscan_seed: Option<i64> = row.get("masscan_seed");
            let supersede = tx
                .execute(
                    "UPDATE scan_task_execution SET execution_status = 'superseded', \
                     lease_expires_at = NULL, task_end_time = COALESCE(task_end_time, $2), \
                     cancel_requested = false, cancel_reason = NULL \
                     WHERE id = $1",
                    &[&exec_pk, &now_ms],
                )
                .await;
            if let Err(error) = supersede {
                Err(error)
            } else {
                tx.execute(
                    "INSERT INTO scan_task_execution \
                     (execution_id, task_id, execution_kind, shard_index, shard_targets, shard_ports, estimated_packets, masscan_seed) \
                     VALUES ($1, $2, 'shard', $3, \
                       CASE WHEN $4::text[] IS NULL THEN NULL ELSE ARRAY(SELECT inet(unnest($4::text[]))) END, \
                       $5, $6, $7)",
                    &[
                        &Uuid::now_v7().to_string(),
                        &task_pk,
                        &shard_index,
                        &shard_targets,
                        &shard_ports,
                        &estimated_packets,
                        &masscan_seed,
                    ],
                )
                .await
            }
        } else {
            tx.execute(
                "UPDATE scan_task_execution SET execution_status = 'pending', \
                 assigned_scanner_id = NULL, task_start_time = NULL, task_end_time = NULL, \
                 lease_expires_at = NULL, cancel_requested = false, cancel_reason = NULL, \
                 failure_reason = NULL, attempt_count = 0, recovery_failure_count = 0, \
                 low_pps_strikes = 0, progress_pct = 0 \
                 WHERE id = $1",
                &[&exec_pk],
            )
            .await
        };
        if let Err(error) = result {
            error_logs_error(
                &req,
                "RetryFailedShardsUpdateError",
                "requeue_shard",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
        retried_count += 1;
    }
    if let Err(error) = crate::scan_control::dispatch::refresh_task_aggregate(&tx, task_pk).await {
        error_logs_error(
            &req,
            "RetryFailedShardsAggregateError",
            "refresh_task_aggregate",
            &error,
        );
        return HttpResponse::InternalServerError().finish();
    }
    let mut audit_event =
        crate::audit::AuditEvent::user("task", "task.retry_failed_shards", "success", &user)
            .resource("task", &public_task_id);
    audit_event.changes = Some(json!({"retried_shards": retried_count}));
    audit_event.response_status = Some(200);
    if let Err(error) = crate::audit::write(
        &tx,
        &crate::audit::AuditContext::from_request(&req),
        &audit_event,
    )
    .await
    {
        error_logs_error(&req, "RetryFailedShardsAuditError", "write_audit", &error);
        return HttpResponse::InternalServerError().finish();
    }
    if let Err(error) = tx.commit().await {
        error_logs_error(&req, "RetryFailedShardsCommitError", "commit", &error);
        return HttpResponse::InternalServerError().finish();
    }
    HttpResponse::Ok().json(json!({
        "success": true,
        "data": {
            "task_id": public_task_id,
            "retried_shards": retried_count,
        }
    }))
}

#[derive(Clone, Debug, Serialize)]
struct DnsComparisonResolverResult {
    id: String,
    label: String,
    ip: Option<String>,
    port: Option<u16>,
    transport: Option<String>,
    response_code: String,
    latency_ms: Option<u32>,
    answers: Vec<Value>,
}

#[derive(Clone, Debug, Serialize)]
struct DnsComparisonRecord {
    name: String,
    record_type: String,
    resolvers: Vec<DnsComparisonResolverResult>,
    common_answers: Vec<Value>,
    differences: Vec<Value>,
    response_code_difference: bool,
}

fn build_dns_comparison(payload: &Value) -> Vec<DnsComparisonRecord> {
    let mut latest =
        BTreeMap::<(String, String, String), (String, DnsComparisonResolverResult)>::new();
    for hit in payload
        .pointer("/hits/hits")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let source = hit.get("_source").unwrap_or(hit);
        let Some(name) = source.pointer("/dns/question/name").and_then(Value::as_str) else {
            continue;
        };
        let Some(record_type) = source.pointer("/dns/question/type").and_then(Value::as_str) else {
            continue;
        };
        let resolver_id = source
            .pointer("/resolver/id")
            .and_then(Value::as_str)
            .or_else(|| source.pointer("/dns_view/id").and_then(Value::as_str))
            .unwrap_or("system");
        let observed_at = source
            .get("@timestamp")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let answers = source
            .pointer("/dns/answers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let item = DnsComparisonResolverResult {
            id: resolver_id.to_owned(),
            label: source
                .pointer("/resolver/label")
                .and_then(Value::as_str)
                .unwrap_or(resolver_id)
                .to_owned(),
            ip: source
                .pointer("/resolver/ip")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            port: source
                .pointer("/resolver/port")
                .and_then(Value::as_u64)
                .and_then(|value| u16::try_from(value).ok()),
            transport: source
                .pointer("/resolver/transport")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            response_code: source
                .pointer("/dns/response_code")
                .and_then(Value::as_str)
                .unwrap_or("SERVFAIL")
                .to_owned(),
            latency_ms: source
                .get("latency_ms")
                .and_then(Value::as_u64)
                .and_then(|value| u32::try_from(value).ok()),
            answers,
        };
        let key = (
            name.to_owned(),
            record_type.to_owned(),
            resolver_id.to_owned(),
        );
        if latest
            .get(&key)
            .is_none_or(|(current, _)| observed_at > *current)
        {
            latest.insert(key, (observed_at, item));
        }
    }
    let mut groups = BTreeMap::<(String, String), Vec<DnsComparisonResolverResult>>::new();
    for ((name, record_type, _), (_, resolver)) in latest {
        groups
            .entry((name, record_type))
            .or_default()
            .push(resolver);
    }
    groups.into_iter().map(|((name, record_type), mut resolvers)| {
        resolvers.sort_by(|left, right| left.id.cmp(&right.id));
        let resolver_count = resolvers.len();
        let response_code_difference = resolvers
            .iter()
            .map(|resolver| resolver.response_code.as_str())
            .collect::<BTreeSet<_>>()
            .len()
            > 1;
        let mut occurrences = BTreeMap::<String, (Value, BTreeSet<String>)>::new();
        for resolver in &resolvers {
            for answer in &resolver.answers {
                let identity = format!("{}\u{0}{}", answer.get("type").and_then(Value::as_str).unwrap_or(""), answer.get("value").and_then(Value::as_str).unwrap_or(""));
                let entry = occurrences.entry(identity).or_insert_with(|| (answer.clone(), BTreeSet::new()));
                entry.1.insert(resolver.id.clone());
            }
        }
        let common_answers = occurrences.values()
            .filter(|(_, resolver_ids)| resolver_count > 0 && resolver_ids.len() == resolver_count)
            .map(|(answer, _)| answer.clone()).collect();
        let differences = occurrences.into_values()
            .filter(|(_, resolver_ids)| resolver_ids.len() != resolver_count)
            .map(|(answer, resolver_ids)| json!({"answer": answer, "resolver_ids": resolver_ids.into_iter().collect::<Vec<_>>() }))
            .collect();
        DnsComparisonRecord {
            name,
            record_type,
            resolvers,
            common_answers,
            differences,
            response_code_difference,
        }
    }).collect()
}

#[get("/api/task/{task_id}/dns-comparison")]
async fn get_dns_comparison(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    task_id: web::Path<Uuid>,
    user: UserBaseI,
    query: web::Query<TaskDetailQuery>,
) -> impl Responder {
    let task_id = task_id.into_inner().to_string();
    let connection = match pool.get().await {
        Ok(connection) => connection,
        Err(error) => {
            error_logs_error(
                &req,
                "DnsComparisonPoolError",
                "acquire_dns_comparison_connection",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let task_kind = match connection.query_opt(
        "SELECT task_kind FROM scan_task WHERE task_id = $1 AND ($2 = 1 OR user_id = $3) LIMIT 1;",
        &[&task_id, &user.role, &user.id],
    ).await {
        Ok(Some(task)) => task.get::<_, String>("task_kind"),
        Ok(None) => return HttpResponse::NotFound().json(json!({"success": false, "message": "task not found"})),
        Err(error) => { error_logs_error(&req, "GetDnsComparisonDatabaseError", "load_dns_task", &error); return HttpResponse::InternalServerError().finish(); }
    };
    if task_kind != "dns" {
        return HttpResponse::BadRequest()
            .json(json!({"success": false, "message": "task is not a DNS task"}));
    }
    let after = match query
        .after
        .as_deref()
        .map(serde_json::from_str::<Value>)
        .transpose()
    {
        Ok(value) if value.as_ref().is_none_or(Value::is_object) => value,
        _ => return HttpResponse::BadRequest().finish(),
    };
    match elasticsearch
        .dns_task_observations_page(&task_id, after)
        .await
    {
        Ok(payload) => {
            let mut hits = Vec::new();
            for question in payload["aggregations"]["questions"]["buckets"]
                .as_array()
                .into_iter()
                .flatten()
            {
                for resolver in question["resolvers"]["buckets"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    hits.extend(
                        resolver["latest"]["hits"]["hits"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .cloned(),
                    );
                }
            }
            let records = build_dns_comparison(&json!({"hits":{"hits":hits}}));
            HttpResponse::Ok().json(json!({"success": true, "data": {"records": records,"next_after":payload["aggregations"]["questions"]["after_key"]}}))
        }
        Err(error) => {
            error_logs(&req, "GetDnsComparisonElasticsearchError", &error);
            HttpResponse::ServiceUnavailable().json(
                json!({"success": false, "message": "DNS comparison is temporarily unavailable"}),
            )
        }
    }
}

#[post("/api/task/create")]
pub(crate) async fn create_task(
    req: HttpRequest,
    maxmind: web::Data<MaxMindState>,
    pool: web::Data<Pool>,
    create_data: web::Json<CreateTask>,
    user_base_i: UserBaseI,
) -> impl Responder {
    match create_data.level {
        0..5 => (),
        _ => {
            info_logs(
                &req,
                "InvalidParams",
                format!("任务优先级level不符合要求{}", create_data.level).as_str(),
            );
            return HttpResponse::BadRequest().body("400 Bad Request");
        }
    }

    let database_conn = pool.get_ref();
    let user_id = user_base_i.id;
    let user_name = user_base_i.username.clone();

    let (requested_profile, resolved_custom) = match create_data
        .scan_profile
        .as_deref()
        .map(str::trim)
        .filter(|profile| !profile.is_empty())
    {
        Some(profile) => {
            let lower = profile.to_lowercase();
            if let Some(custom_id) = crate::scan_control::profiles::parse_custom_profile_ref(&lower)
            {
                let profiles = match get_custom_scan_profiles_from_database(database_conn).await {
                    Ok(items) => items,
                    Err(error_value) => {
                        error_logs(
                            &req,
                            "ReadCustomScanProfilesError",
                            &error_value.to_string(),
                        );
                        return HttpResponse::InternalServerError().json(serde_json::json!({
                            "success": false,
                            "message": "自定义扫描模式暂时无法读取"
                        }));
                    }
                };
                let Some(custom) = profiles.into_iter().find(|item| item.id == custom_id) else {
                    return HttpResponse::BadRequest().json(serde_json::json!({
                        "success": false,
                        "message": "指定的自定义扫描模式不存在"
                    }));
                };
                (custom.effective_profile().to_owned(), Some(custom))
            } else {
                (lower, None)
            }
        }
        None => match get_scan_settings_from_database(database_conn).await {
            Ok(settings) => {
                if let Some(custom_id) = crate::scan_control::profiles::parse_custom_profile_ref(
                    &settings.default_scan_profile,
                ) && let Some(custom) = settings
                    .custom_profiles
                    .into_iter()
                    .find(|item| item.id == custom_id)
                {
                    (custom.effective_profile().to_owned(), Some(custom))
                } else {
                    (settings.default_scan_profile, None)
                }
            }
            Err(error_value) => {
                error_logs(
                    &req,
                    "ReadDefaultScanProfileError",
                    &error_value.to_string(),
                );
                return HttpResponse::InternalServerError().json(serde_json::json!({
                    "success": false,
                    "message": "默认扫描模式暂时无法读取"
                }));
            }
        },
    };
    let effective_port = if create_data.port.trim().is_empty()
        && let Some(custom) = &resolved_custom
        && !custom.ports.is_empty()
    {
        custom.ports.clone()
    } else {
        create_data.port.clone()
    };
    let effective_required_services = if create_data.required_services.is_empty()
        && let Some(custom) = &resolved_custom
        && custom.protocol_type == "udp"
    {
        custom.udp_services.clone()
    } else {
        create_data.required_services.clone()
    };
    let effective_inventory = if create_data.inventory.is_some() {
        create_data.inventory.as_ref().map(|inv| {
            crate::scan_control::creation::TransportInventory {
                tcp_services: inv.tcp_services.clone(),
                udp: inv
                    .udp
                    .as_ref()
                    .map(|u| crate::scan_control::creation::UdpInventory {
                        ports: u.ports.clone(),
                        services: u.services.clone(),
                        skip_open_tcp: u.skip_open_tcp,
                    }),
            }
        })
    } else if let Some(custom) = &resolved_custom
        && custom.protocol_type != "udp"
        && (custom.protocol_type == "both" || !custom.tcp_services.is_empty())
    {
        let udp = (custom.protocol_type == "both").then(|| {
            let ports = if !custom.udp_ports.is_empty() {
                custom.udp_ports.clone()
            } else if !effective_port.trim().is_empty() {
                effective_port.clone()
            } else {
                crate::scan_control::creation::DEFAULT_SCAN_PORTS.to_owned()
            };
            crate::scan_control::creation::UdpInventory {
                ports,
                services: custom.udp_services.clone(),
                skip_open_tcp: custom.skip_open_tcp,
            }
        });
        Some(crate::scan_control::creation::TransportInventory {
            tcp_services: custom.tcp_services.clone(),
            udp,
        })
    } else {
        None
    };
    let effective_web_content_enabled = create_data.web_content_enabled.or_else(|| {
        resolved_custom
            .as_ref()
            .filter(|custom| custom.protocol_type != "udp" && custom.base_profile != "port_only")
            .map(|custom| custom.web_content_enabled)
    });

    let task_info = match STask::new(
        TargetIP::S(&create_data.ip),
        &user_name,
        Some(&effective_port),
        create_data.remark.as_deref(),
    ) {
        Ok(task) => task,
        Err(error_value) => {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "success": false,
                "message": error_value.to_string()
            }));
        }
    };
    let address_family = match task_info.address_family() {
        Ok(family) => family,
        Err(message) => {
            return HttpResponse::BadRequest()
                .json(serde_json::json!({"success": false, "message": message}));
        }
    };
    let scan_profile = requested_profile;
    if scan_profile == "udp_passive" {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "success": false,
            "message": "udp_passive 模式已移除，主动 UDP 识别请使用 udp_inventory"
        }));
    }
    // Retired `legacy` requests are normalized at the boundary so no new task
    // rows are written with a deprecated profile.
    let scan_profile =
        if let Some(canonical) = crate::scan_control::profiles::ip_profile_alias(&scan_profile) {
            tracing::warn!(
                event = "DeprecatedScanProfileNormalized",
                requested = %scan_profile,
                canonical,
                "legacy 扫描模式已弃用，按规范模式创建任务"
            );
            canonical.to_owned()
        } else {
            scan_profile
        };
    if !crate::scan_control::creation::is_ip_scan_profile(&scan_profile)
        && scan_profile != "udp_inventory"
    {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "success": false,
            "message": "DNS scan profiles require the domain task endpoint"
        }));
    }
    let targets = task_info
        .ip
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let plan = if let Some(inventory) = &effective_inventory {
        inventory.build_plan(
            &scan_profile,
            &effective_required_services,
            &create_data.service_probe_options,
            &targets,
        )
    } else {
        crate::scan_control::creation::build_service_scan_plan_with_options(
            &scan_profile,
            &effective_required_services,
            &create_data.service_probe_options,
        )
    };
    let mut scan_plan = match plan {
        Ok(plan) => plan,
        Err(message) => {
            return HttpResponse::BadRequest()
                .json(serde_json::json!({"success": false, "message": message}));
        }
    };
    if let Some(enabled) = effective_web_content_enabled {
        scan_plan["web_content"] = serde_json::json!({"enabled": enabled});
    }
    if let Err(message) = crate::scan_control::creation::validate_tcp_inventory_ports(
        &effective_required_services,
        &effective_port,
    ) {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"success": false, "message": message}));
    }
    if let Err(message) = crate::scan_control::creation::validate_udp_targets(
        &scan_profile,
        &targets,
        &effective_port,
    ) {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({"success":false,"message":message}));
    }
    let required_services = scan_plan
        .get("required_services")
        .cloned()
        .unwrap_or_else(|| serde_json::json!([]));
    let capability_filter = if address_family == "ipv6" {
        "supports_ipv6 AND ipv6_ready"
    } else {
        "supports_ipv4 AND ipv4_ready"
    };

    let dispatch_mode = create_data.dispatch_mode.trim().to_lowercase();

    let access = crate::access::Access::from_request(&req);
    if access
        .as_ref()
        .is_some_and(crate::access::Access::legacy_user)
    {
        return HttpResponse::Forbidden()
            .json(json!({"success":false,"message":"普通账号必须配置显式扫描授权"}));
    }
    let user_access_version = if let Some(access) = access.as_ref().filter(|a| a.role != 1) {
        if !access.allows(crate::access::Permission::CreateScan)
            || access.policy.as_ref().is_none_or(|policy| {
                !policy.allows_dispatch(&dispatch_mode, &create_data.scanner_ids)
                    || (!effective_port.is_empty()
                        && !crate::scan_control::target::check_port(&effective_port))
                    || effective_inventory
                        .as_ref()
                        .and_then(|inventory| inventory.udp.as_ref())
                        .is_some_and(|udp| {
                            !policy.allows_targets(
                                &task_info.ip,
                                &[],
                                "udp_inventory",
                                create_data.level as u8,
                                &udp.ports,
                            )
                        })
                    || !policy.allows_targets(
                        &task_info.ip,
                        &[],
                        &scan_profile,
                        create_data.level as u8,
                        task_info
                            .port
                            .unwrap_or(crate::scan_control::creation::DEFAULT_SCAN_PORTS),
                    )
            })
        {
            return HttpResponse::Forbidden()
                .json(json!({"success":false,"message":"扫描请求超出当前授权范围"}));
        }
        Some(access.version)
    } else {
        None
    };

    let requested_scanners: Vec<Option<String>> = match dispatch_mode.as_str() {
        "automatic" if create_data.scanner_ids.is_empty() => vec![None],
        "selected" if !create_data.scanner_ids.is_empty() => {
            let ids: HashSet<String> = create_data.scanner_ids.iter().map(Uuid::to_string).collect();
            let connection = match database_conn.get().await {
                Ok(value) => value,
                Err(error) => {
                    error_logs_error(&req, "ResolveSelectedScannersPoolError", "acquire_scanner_connection", &error);
                    return HttpResponse::InternalServerError().finish();
                }
            };
            let values: Vec<String> = ids.into_iter().collect();
            let query = format!(
                "SELECT scanner_id FROM scanner_info WHERE scanner_id = ANY($1::text[]) \
                 AND is_enable = true AND deleted_at IS NULL AND {capability_filter} \
                 AND (dispatch_scope='shared' OR (dispatch_scope='dedicated' AND dispatch_owner_id=$5)) \
                 AND scan_capabilities->'profiles' ? $2 \
                 AND COALESCE(scan_capabilities->'service_protocols','[]'::jsonb) @> $3::jsonb AND COALESCE((scan_capabilities->>'max_service_probes')::INT,0) >= jsonb_array_length($3::jsonb) \
                 {engine_gate};",
                engine_gate = crate::scanner_config::required_stage_engine_gate("scanner_info", "$4::jsonb"),
            );
            let rows = match connection.query(&query, &[&values, &scan_profile, &required_services, &scan_plan, &user_id]).await {
                Ok(rows) => rows,
                Err(error) => { error_logs_error(&req, "ResolveTaskScannersError", "resolve_selected_scanners", &error); return HttpResponse::InternalServerError().finish(); }
            };
            if rows.len() != values.len() {
                return HttpResponse::BadRequest().json(serde_json::json!({"success": false, "message": format!("selected scanner is unavailable or does not support {address_family}/{scan_profile}")}));
            }
            rows.into_iter().map(|row| Some(row.get("scanner_id"))).collect()
        }
        "all" if create_data.scanner_ids.is_empty() => {
            let connection = match database_conn.get().await {
                Ok(value) => value,
                Err(error) => {
                    error_logs_error(&req, "ResolveAllScannersPoolError", "acquire_scanner_connection", &error);
                    return HttpResponse::InternalServerError().finish();
                }
            };
            let query = format!(
                "SELECT scanner_id FROM scanner_info WHERE is_enable = true AND deleted_at IS NULL \
                 AND {capability_filter} \
                 AND (dispatch_scope='shared' OR (dispatch_scope='dedicated' AND dispatch_owner_id=$4)) \
                 AND scan_capabilities->'profiles' ? $1 \
                 AND COALESCE(scan_capabilities->'service_protocols','[]'::jsonb) @> $2::jsonb AND COALESCE((scan_capabilities->>'max_service_probes')::INT,0) >= jsonb_array_length($2::jsonb) \
                 {engine_gate} ORDER BY scanner_id;",
                engine_gate = crate::scanner_config::required_stage_engine_gate("scanner_info", "$3::jsonb"),
            );
            let rows = match connection.query(&query, &[&scan_profile, &required_services, &scan_plan, &user_id]).await {
                Ok(rows) => rows,
                Err(error) => { error_logs_error(&req, "ResolveTaskScannersError", "resolve_all_scanners", &error); return HttpResponse::InternalServerError().finish(); }
            };
            if rows.is_empty() {
                return HttpResponse::Conflict().json(serde_json::json!({"success": false, "message": format!("no scanner supporting {address_family}/{scan_profile} is currently available")}));
            }
            rows.into_iter().map(|row| Some(row.get("scanner_id"))).collect()
        }
        _ => return HttpResponse::BadRequest().json(serde_json::json!({"success": false, "message": "invalid dispatch mode or scanner selection"})),
    };

    match task_info
        .add(
            database_conn,
            create_data.level as i32,
            user_id,
            &dispatch_mode,
            &requested_scanners,
            &scan_profile,
            &scan_plan,
            user_access_version,
            &AuditContext::from_request(&req),
            &user_base_i,
            &maxmind,
        )
        .await
    {
        Ok(created) => {
            HttpResponse::Ok().json(json!({"success":true,"message":"创建成功","data":created}))
        }
        Err(error) => {
            match error.downcast_ref::<crate::access::UpdateError>() {
                Some(crate::access::UpdateError::Forbidden) => {
                    return HttpResponse::Forbidden().finish();
                }
                Some(crate::access::UpdateError::Quota) => {
                    return HttpResponse::TooManyRequests()
                        .json(json!({"success":false,"message":"扫描任务数已达到当前授权配额"}));
                }
                _ => {}
            }
            error_logs_error(&req, "AddTaskError", "insert_scan_task", error.as_ref());
            HttpResponse::InternalServerError().body("500")
        }
    }
}

/// Creates the initial DNS task from an explicit domain list. DNS executions
/// use the same automatic, selected, or all-scanners dispatch contract as IP
/// tasks without inheriting the IP/CIDR target generator.
#[post("/api/task/create-dns")]
async fn create_dns_task(
    req: HttpRequest,
    pool: web::Data<Pool>,
    dns_follow_up: web::Data<RuntimeConfig<DnsFollowUpConfig>>,
    input: web::Json<CreateDnsTask>,
    user: UserBaseI,
) -> impl Responder {
    if !(0..=4).contains(&input.level) {
        return HttpResponse::BadRequest()
            .json(json!({"success": false, "message": "invalid task level"}));
    }
    if input.domains.is_empty() || input.domains.len() > 500 {
        return HttpResponse::BadRequest()
            .json(json!({"success": false, "message": "domains must contain 1 to 500 entries"}));
    }
    if input.dns_resolvers.len() > 8 {
        return HttpResponse::BadRequest().json(
            json!({"success": false, "message": "dns_resolvers must contain at most 8 entries"}),
        );
    }
    let mut dns_resolvers = match input
        .dns_resolvers
        .iter()
        .cloned()
        .map(CreateDnsResolver::normalize)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(resolvers) => resolvers,
        Err(error) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": error}));
        }
    };
    dns_resolvers.sort_by(|left, right| left.id.cmp(&right.id));
    if dns_resolvers
        .windows(2)
        .any(|pair| pair[0].id == pair[1].id)
    {
        return HttpResponse::BadRequest()
            .json(json!({"success": false, "message": "dns_resolvers contains duplicate IDs"}));
    }
    let requested_scan_profile = input.scan_profile.trim().to_ascii_lowercase();
    let resolved_scan = match resolve_dns_scan_request(
        &requested_scan_profile,
        input.follow_up_port_scan,
        input.follow_up_scan_profile.trim(),
    ) {
        Ok(resolved) => resolved,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    if matches!(
        requested_scan_profile.as_str(),
        "dns_ports" | "dns_full" | "legacy"
    ) {
        tracing::warn!(
            event = "DeprecatedScanProfileMapped",
            requested = %requested_scan_profile,
            task_profile = %resolved_scan.task_profile,
            follow_up_profile = ?resolved_scan.follow_up_profile,
            "旧 DNS 扫描模式已映射为统一域名流程，请更新调用方"
        );
    }
    let domain_probe_requested = resolved_scan.domain_probe || input.domain_probe_enabled;
    let domain_probe_policy = if let Some(settings) =
        req.app_data::<web::Data<crate::runtime_config::RuntimeSettings>>()
    {
        settings.domain_probe.get().await.value
    } else {
        crate::domain_probe::DomainProbeConfig::default()
    };
    if domain_probe_requested && !domain_probe_policy.enabled {
        return HttpResponse::Conflict().json(json!({
            "success": false,
            "message": "域名直连探测（domain_probe）策略已禁用，请在运行时配置中启用 domain_probe"
        }));
    }
    if resolved_scan.follow_up_profile.is_some() && !dns_follow_up.get().await.value.enabled {
        return HttpResponse::Conflict().json(json!({
            "success": false,
            "message": "DNS 解析后自动扫描未启用，请配置授权网段并启用 dns_follow_up"
        }));
    }
    let effective_domain_probe_ports = input
        .domain_probe_ports
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .or_else(|| {
            (resolved_scan.domain_probe)
                .then(|| {
                    input
                        .port
                        .as_deref()
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                })
                .flatten()
        });
    if let Some(ports) = effective_domain_probe_ports
        && !crate::scan_control::target::check_port(ports)
    {
        return HttpResponse::BadRequest()
            .json(json!({"success": false, "message": "invalid domain_probe_ports expression"}));
    }
    let task_port = if resolved_scan.domain_probe {
        effective_domain_probe_ports
            .unwrap_or(domain_probe_policy.default_ports.as_str())
            .to_owned()
    } else {
        match resolve_dns_task_port(
            &resolved_scan.task_profile,
            resolved_scan.follow_up_profile.is_some(),
            input.port.as_deref(),
        ) {
            Ok(port) => port,
            Err(message) => {
                return HttpResponse::BadRequest()
                    .json(json!({"success": false, "message": message}));
            }
        }
    };
    let mut domains = match input
        .domains
        .iter()
        .map(|domain| crate::dns::canonical_scan_domain(domain))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(domains) => domains,
        Err(error) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": error}));
        }
    };
    domains.sort();
    domains.dedup();
    let domain_policy = dns_follow_up.get().await.value;
    if domains.iter().any(|d| !domain_policy.allows_domain(d)) {
        return HttpResponse::Forbidden().json(
            json!({"success":false,"code":"domain_excluded","message":"目标命中 DNS 域名排除规则"}),
        );
    }
    let mut connection = match pool.get().await {
        Ok(connection) => connection,
        Err(error) => {
            error_logs_error(
                &req,
                "CreateDnsTaskPoolError",
                "acquire_dns_task_connection",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let dispatch_mode = input.dispatch_mode.trim().to_ascii_lowercase();
    let requires_explicit_resolvers = !dns_resolvers.is_empty();
    let access = crate::access::Access::from_request(&req);
    if access
        .as_ref()
        .is_some_and(crate::access::Access::legacy_user)
    {
        return HttpResponse::Forbidden()
            .json(json!({"success":false,"message":"普通账号必须配置显式扫描授权"}));
    }
    let user_access_version = if let Some(access) = access.as_ref().filter(|a| a.role != 1) {
        if !access.allows(crate::access::Permission::CreateScan)
            || access.policy.as_ref().is_none_or(|policy| {
                !policy.allows_dispatch(&dispatch_mode, &input.scanner_ids)
                    || requires_explicit_resolvers
                    || resolved_scan.follow_up_profile.is_some()
                    || domain_probe_requested
                    || !policy.allows_targets(
                        &[],
                        &domains,
                        &resolved_scan.task_profile,
                        input.level as u8,
                        &task_port,
                    )
            })
        {
            return HttpResponse::Forbidden()
                .json(json!({"success":false,"message":"DNS 扫描请求超出当前授权范围"}));
        }
        Some(access.version)
    } else {
        None
    };
    let requires_ipv6_resolver = dns_resolvers.iter().any(|resolver| {
        resolver
            .ip
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_ipv6())
    });
    let dns_parent_plan = match crate::scan_control::creation::build_scan_plan(
        crate::scan_control::profiles::DNS_PARENT_PROFILE,
    ) {
        Ok(plan) => plan,
        Err(message) => {
            error_logs_error(
                &req,
                "ResolveDnsTaskPlanError",
                "build_dns_parent_plan",
                &std::io::Error::other(message),
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let dns_engine_gate =
        crate::scanner_config::required_stage_engine_gate("scanner_info", "$4::jsonb");
    let requested_scanners: Vec<Option<String>> = match dispatch_mode.as_str() {
        "automatic" if input.scanner_ids.is_empty() => {
            match connection
                .query(
                    &format!(
                        "SELECT 1 FROM scanner_info WHERE is_enable = true AND deleted_at IS NULL \
                     AND (dispatch_scope='shared' OR (dispatch_scope='dedicated' AND dispatch_owner_id=$5)) \
                     AND supports_ipv4 AND ipv4_ready AND scan_capabilities->'profiles' ? $1 \
                     AND ($2 = FALSE OR COALESCE((scan_capabilities->>'explicit_dns_resolvers')::BOOLEAN, FALSE)) \
                     AND ($3 = FALSE OR (supports_ipv6 AND ipv6_ready)) \
                     {dns_engine_gate} \
                     LIMIT 1;"
                    ),
                    &[&resolved_scan.task_profile, &requires_explicit_resolvers, &requires_ipv6_resolver, &dns_parent_plan, &user.id],
                )
                .await
            {
                Ok(rows) if !rows.is_empty() => {}
                Ok(_) => return HttpResponse::ServiceUnavailable().json(json!({
                    "success": false,
                    "message": "no DNS-capable scanner is currently available; enable DNS in the scanner's local and server-side scan configuration and wait for its next heartbeat"
                })),
                Err(error) => {
                    error_logs_error(&req, "ResolveDnsTaskScannersError", "resolve_automatic_dns_scanner", &error);
                    return HttpResponse::InternalServerError().finish();
                }
            }
            vec![None]
        }
        "selected" if !input.scanner_ids.is_empty() => {
            let ids = input
                .scanner_ids
                .iter()
                .map(Uuid::to_string)
                .collect::<HashSet<_>>();
            let values = ids.into_iter().collect::<Vec<_>>();
            let rows = match connection
                .query(
                    &format!(
                        "SELECT scanner_id FROM scanner_info WHERE scanner_id = ANY($1::text[]) \
                     AND is_enable = true AND deleted_at IS NULL AND supports_ipv4 AND ipv4_ready \
                     AND (dispatch_scope='shared' OR (dispatch_scope='dedicated' AND dispatch_owner_id=$6)) \
                     AND scan_capabilities->'profiles' ? $2 \
                     AND ($3 = FALSE OR COALESCE((scan_capabilities->>'explicit_dns_resolvers')::BOOLEAN, FALSE)) \
                     AND ($4 = FALSE OR (supports_ipv6 AND ipv6_ready)) \
                     {engine_gate} \
                     ORDER BY scanner_id;",
                        engine_gate = crate::scanner_config::required_stage_engine_gate("scanner_info", "$5::jsonb"),
                    ),
                    &[&values, &resolved_scan.task_profile, &requires_explicit_resolvers, &requires_ipv6_resolver, &dns_parent_plan, &user.id],
                )
                .await
            {
                Ok(rows) => rows,
                Err(error) => {
                    error_logs_error(&req, "ResolveDnsTaskScannersError", "resolve_selected_dns_scanners", &error);
                    return HttpResponse::InternalServerError().finish();
                }
            };
            if rows.len() != values.len() {
                return HttpResponse::BadRequest().json(json!({
                    "success": false,
                    "message": "selected scanner is unavailable or does not support the DNS task configuration"
                }));
            }
            rows.into_iter()
                .map(|row| Some(row.get("scanner_id")))
                .collect()
        }
        "all" if input.scanner_ids.is_empty() => {
            let rows = match connection
                .query(
                    &format!(
                        "SELECT scanner_id FROM scanner_info WHERE is_enable = true AND deleted_at IS NULL \
                     AND (dispatch_scope='shared' OR (dispatch_scope='dedicated' AND dispatch_owner_id=$5)) \
                     AND supports_ipv4 AND ipv4_ready AND scan_capabilities->'profiles' ? $1 \
                     AND ($2 = FALSE OR COALESCE((scan_capabilities->>'explicit_dns_resolvers')::BOOLEAN, FALSE)) \
                     AND ($3 = FALSE OR (supports_ipv6 AND ipv6_ready)) \
                     {dns_engine_gate} \
                     ORDER BY scanner_id;"
                    ),
                    &[&resolved_scan.task_profile, &requires_explicit_resolvers, &requires_ipv6_resolver, &dns_parent_plan, &user.id],
                )
                .await
            {
                Ok(rows) => rows,
                Err(error) => {
                    error_logs_error(&req, "ResolveDnsTaskScannersError", "resolve_all_dns_scanners", &error);
                    return HttpResponse::InternalServerError().finish();
                }
            };
            if rows.is_empty() {
                return HttpResponse::ServiceUnavailable().json(json!({
                    "success": false,
                    "message": "no DNS-capable scanner is currently available"
                }));
            }
            rows.into_iter()
                .map(|row| Some(row.get("scanner_id")))
                .collect()
        }
        _ => {
            return HttpResponse::BadRequest().json(json!({
                "success": false,
                "message": "invalid dispatch mode or scanner selection"
            }));
        }
    };
    let task_id = Uuid::now_v7().to_string();
    let mut generation_metadata = json!({});
    if let Some(follow_up_profile) = &resolved_scan.follow_up_profile {
        let mut follow_up = json!({
            "enabled": true,
            "scan_profile": follow_up_profile,
        });
        if let Some(enabled) = input.web_content_enabled {
            follow_up["web_content_enabled"] = json!(enabled);
        }
        generation_metadata["dns_follow_up"] = follow_up;
    }
    if domain_probe_requested {
        let mut probe_meta = json!({"enabled": true});
        if let Some(ports) = effective_domain_probe_ports {
            probe_meta["ports"] = json!(ports);
        }
        if let Some(enabled) = input.web_content_enabled {
            probe_meta["web_content_enabled"] = json!(enabled);
        }
        generation_metadata["domain_probe"] = probe_meta;
    }
    let transaction = match connection.build_transaction().start().await {
        Ok(transaction) => transaction,
        Err(error) => {
            error_logs_error(
                &req,
                "CreateDnsTaskTransactionError",
                "start_transaction",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    if let Err(error) =
        crate::access::ensure_scan_authorized(&transaction, user.id, user_access_version).await
    {
        return crate::handlers::access::update_error(error);
    }
    let task = match transaction
        .query_one(
            "INSERT INTO scan_task (user_id, task_id, task_initiator, task_target, task_port, task_level, remarks, \
             dispatch_mode, address_family, scan_profile, scan_plan, task_kind, dns_targets, dns_resolvers, generation_metadata, user_access_version) \
             VALUES ($1, $2, $3, ARRAY[]::INET[], $4, $5, $6, $7, $13, $8, \
             $9, 'dns', $10, $11, $12, $14) RETURNING id;",
            &[
                &user.id,
                &task_id,
                &user.username,
                &task_port,
                &(i32::from(input.level)),
                &input.remark,
                &dispatch_mode,
                &resolved_scan.task_profile,
                &build_scan_plan(&resolved_scan.task_profile)
                    .expect("resolved DNS scan profile was validated"),
                &domains,
                &serde_json::to_value(&dns_resolvers).expect("DNS resolver input is serializable"),
                &generation_metadata,
                &DNS_TASK_ADDRESS_FAMILY,
                &user_access_version,
            ],
        )
        .await
    {
        Ok(task) => task,
        Err(error) => {
            error_logs_error(&req, "CreateDnsTaskError", "insert_scan_task", &error);
            return HttpResponse::InternalServerError().finish();
        }
    };
    let task_db_id: i32 = task.get("id");
    for requested_scanner in &requested_scanners {
        if let Err(error) = transaction
            .execute(
                "INSERT INTO scan_task_execution (execution_id, task_id, requested_scanner_id) VALUES ($1, $2, $3);",
                &[&Uuid::now_v7().to_string(), &task_db_id, requested_scanner],
            )
            .await
        {
            error_logs_error(&req, "CreateDnsTaskExecutionError", "insert_task_execution", &error);
            return HttpResponse::InternalServerError().finish();
        }
    }
    let mut audit_event = audit::AuditEvent::user("task", "task.create_dns", "success", &user)
        .resource("task", task_id.clone());
    audit_event.response_status = Some(200);
    audit_event.metadata = json!({
        "target_count": domains.len(),
        "requested_scan_profile": requested_scan_profile,
        "task_scan_profile": resolved_scan.task_profile,
        "dispatch_mode": dispatch_mode,
        "scanner_count": requested_scanners.len(),
        "dns_resolver_count": dns_resolvers.len(),
        "follow_up_scan_profile": resolved_scan.follow_up_profile,
    });
    if let Err(error) = audit::write(
        &transaction,
        &AuditContext::from_request(&req),
        &audit_event,
    )
    .await
    {
        error_logs_error(&req, "CreateDnsTaskAuditError", "write_audit_event", &error);
        return HttpResponse::InternalServerError().finish();
    }
    if let Err(error) = transaction.commit().await {
        error_logs_error(
            &req,
            "CreateDnsTaskCommitError",
            "commit_transaction",
            &error,
        );
        return HttpResponse::InternalServerError().finish();
    }
    HttpResponse::Ok().json(json!({
        "success": true,
        "task_id": task_id,
        "domains": domains,
        "dns_resolvers": dns_resolvers,
        "scan_profile": requested_scan_profile,
        "task_scan_profile": resolved_scan.task_profile,
        "dispatch_mode": dispatch_mode,
        "scanner_count": requested_scanners.len(),
        "follow_up_scan_profile": resolved_scan.follow_up_profile,
    }))
}

/// 返回并续租当前扫描器已经持有的未完成任务。
#[get("/api/task/current")]
async fn current_task_handler(
    req: HttpRequest,
    query: web::Query<CurrentTaskQuery>,
    pool: web::Data<Pool>,
    security: web::Data<SecurityConfig>,
    maintenance: web::Data<SystemMaintenanceState>,
) -> impl Responder {
    let token = req
        .headers()
        .get("Authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    let Some(token) = token else {
        return HttpResponse::Unauthorized().body("missing scanner token");
    };

    let maintenance_snapshot = maintenance.snapshot().await;
    let blocks_recovery = maintenance_snapshot.blocks_all_scanner_requests()
        || (query.taskid.is_none() && maintenance_snapshot.blocks_new_work());
    if let Some(response) = maintenance_gate_for_runtime_scanner(
        pool.get_ref(),
        security.get_ref(),
        query.scannerid,
        token,
        maintenance_snapshot,
        blocks_recovery,
    )
    .await
    {
        return response;
    }

    let recovery_failure = match (query.failure_taskid, query.failure_count) {
        (None, None) => None,
        (Some(task_id), Some(count)) if (1..=3).contains(&count) => {
            Some(crate::scan_control::dispatch::RecoveryFailureReport { task_id, count })
        }
        _ => {
            return HttpResponse::BadRequest()
                .body("failure_taskid and failure_count (1..=3) must be supplied together");
        }
    };
    match crate::scan_control::dispatch::recover_scanner_task_with_failure(
        pool.get_ref(),
        query.scannerid,
        query.taskid,
        query.executionid,
        query.uploadid,
        recovery_failure,
        token,
        &security.scanner_token_pepper,
    )
    .await
    {
        Ok(task) => HttpResponse::Ok().json(task),
        Err(ApplyTaskError::ScannerUnauthorized) => {
            HttpResponse::Unauthorized().body("unauthorized")
        }
        Err(ApplyTaskError::NoTask) => HttpResponse::NoContent().finish(),
        Err(ApplyTaskError::UnfinishedTask(_)) => unreachable!("recovery never claims new work"),
        Err(ApplyTaskError::Database(error)) => {
            error_logs_error(
                &req,
                "RecoverTaskDatabaseError",
                "recover_scanner_task",
                error.as_ref(),
            );
            HttpResponse::InternalServerError().finish()
        }
    }
}

/// 用于扫描器申请一个扫描目标
#[get("/api/task/apply")]
async fn apply_task_handler(
    req: HttpRequest,
    scanner_id: web::Query<ApplyTaskQuery>,
    maxmind: web::Data<MaxMindState>,
    pool: web::Data<Pool>,
    security: web::Data<SecurityConfig>,
    maintenance: web::Data<SystemMaintenanceState>,
    runtime_settings: Option<web::Data<crate::runtime_config::RuntimeSettings>>,
) -> impl Responder {
    let database_conn = pool.get_ref();
    let token = req
        .headers()
        .get("Authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));

    let Some(token) = token else {
        return HttpResponse::Unauthorized().body("missing scanner token");
    };

    let maintenance_snapshot = maintenance.snapshot().await;
    if let Some(response) = maintenance_gate_for_runtime_scanner(
        database_conn,
        security.get_ref(),
        scanner_id.scannerid,
        token,
        maintenance_snapshot.clone(),
        maintenance_snapshot.blocks_new_work(),
    )
    .await
    {
        return response;
    }

    if scanner_id.dryrun.unwrap_or(false) {
        return match validate_scanner_credentials(
            database_conn,
            scanner_id.scannerid,
            token,
            &security.scanner_token_pepper,
        )
        .await
        {
            Ok(()) => HttpResponse::Ok().finish(),
            Err(ApplyTaskError::ScannerUnauthorized) => {
                HttpResponse::Unauthorized().body("unauthorized")
            }
            Err(ApplyTaskError::UnfinishedTask(task_id)) => HttpResponse::Conflict().json(json!({
                "success": false,
                "code": "unfinished_task_exists",
                "task_id": task_id,
            })),
            Err(ApplyTaskError::NoTask) => HttpResponse::NoContent().finish(),
            Err(ApplyTaskError::Database(e)) => {
                error_logs_error(
                    &req,
                    "ScannerCredentialCheckError",
                    "validate_scanner_credentials",
                    e.as_ref(),
                );
                HttpResponse::InternalServerError().finish()
            }
        };
    }

    if validate_scanner_credentials(
        database_conn,
        scanner_id.scannerid,
        token,
        &security.scanner_token_pepper,
    )
    .await
    .is_ok()
    {
        match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            crate::scan_control::routing::plan_queue(database_conn, &maxmind),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(event="ScanRoutingClaimFallback", %error),
            Err(_) => tracing::warn!(
                event = "ScanRoutingClaimTimeout",
                "claiming continues with existing or expired preferences"
            ),
        }
    }
    let sharding_cfg = match runtime_settings.as_ref() {
        Some(rs) => Some(rs.scan_sharding.get().await.value),
        None => None,
    };
    match crate::scan_control::dispatch::apply_task_with_sharding_config(
        database_conn,
        scanner_id.scannerid,
        token,
        &security.scanner_token_pepper,
        sharding_cfg.as_ref(),
    )
    .await
    {
        Ok(a_t) => HttpResponse::Ok().json(a_t),
        Err(ApplyTaskError::ScannerUnauthorized) => {
            HttpResponse::Unauthorized().body("unauthorized")
        }
        Err(ApplyTaskError::UnfinishedTask(task_id)) => HttpResponse::Conflict().json(json!({
            "success": false,
            "code": "unfinished_task_exists",
            "task_id": task_id,
        })),
        Err(ApplyTaskError::NoTask) => HttpResponse::NoContent().finish(),
        Err(ApplyTaskError::Database(e)) => {
            error_logs_error(
                &req,
                "ApplyTaskDatabaseError",
                "claim_scan_task",
                e.as_ref(),
            );
            HttpResponse::InternalServerError().finish()
        }
    }
}

/// 用于扫描器上传扫描结果。
#[post("/api/scanner/result")]
#[allow(clippy::too_many_arguments)] // request-scoped dependencies supplied by Actix extractors
async fn upload_scanner_result_handler(
    req: HttpRequest,
    pool: web::Data<Pool>,
    maxmind: web::Data<MaxMindState>,
    elasticsearch: web::Data<crate::elasticsearch::ElasticsearchService>,
    dns_follow_up: web::Data<RuntimeConfig<DnsFollowUpConfig>>,
    security: web::Data<SecurityConfig>,
    maintenance: web::Data<SystemMaintenanceState>,
    upload_data: web::Json<ScannerResultUpload>,
) -> impl Responder {
    let token = req
        .headers()
        .get("Authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));

    let Some(token) = token else {
        return HttpResponse::Unauthorized().body("missing scanner token");
    };

    let maintenance_snapshot = maintenance.snapshot().await;
    if let Some(response) = maintenance_gate_for_runtime_scanner(
        pool.get_ref(),
        security.get_ref(),
        upload_data.scanner_id,
        token,
        maintenance_snapshot.clone(),
        maintenance_snapshot.blocks_all_scanner_requests(),
    )
    .await
    {
        return response;
    }

    let dns_follow_up = dns_follow_up.get().await.value;
    let domain_probe = if let Some(settings) =
        req.app_data::<web::Data<crate::runtime_config::RuntimeSettings>>()
    {
        settings.domain_probe.get().await.value
    } else {
        crate::domain_probe::DomainProbeConfig::default()
    };
    match crate::result_ingest::telemetry::UPLOAD_REQUEST_ID
        .scope(
            crate::logs::write::request_id(&req),
            crate::result_ingest::save_scanner_results_with_domain_probe(
                pool.get_ref(),
                maxmind.get_ref(),
                elasticsearch.get_ref(),
                &dns_follow_up,
                &domain_probe,
                &upload_data,
                token,
                &security.scanner_token_pepper,
            ),
        )
        .await
    {
        Ok(saved) => HttpResponse::Ok().json(serde_json::json!({
            "success": true,
            "saved": saved,
        })),
        Err(e) => {
            log_scanner_result_error(&req, &upload_data, &e);
            match e {
                SaveScannerResultsError::InvalidIp { .. } => {
                    HttpResponse::BadRequest().body("invalid ip")
                }
                SaveScannerResultsError::InvalidUpload(message) => {
                    HttpResponse::BadRequest().body(message)
                }
                SaveScannerResultsError::UnsupportedProtocolVersion { received } => {
                    HttpResponse::BadRequest()
                        .body(format!("unsupported protocol_version {received}"))
                }
                SaveScannerResultsError::InvalidBatchEnvelope { reason, .. } => {
                    HttpResponse::BadRequest().body(reason)
                }
                SaveScannerResultsError::UploadIdentityConflict {
                    execution_id,
                    ref conflicting_upload_id,
                    ..
                } => HttpResponse::BadRequest().json(serde_json::json!({
                    "success": false,
                    "code": "execution_upload_id_conflict",
                    "message": "an execution cannot contain batches from multiple upload_id values",
                    "retryable": false,
                    "action": "recover_execution",
                    "execution_id": execution_id,
                    "conflicting_upload_id": conflicting_upload_id,
                })),
                SaveScannerResultsError::BatchPayloadConflict { content_kind, .. } => {
                    HttpResponse::BadRequest().body(format!(
                        "batch identity was already used with different {content_kind} content"
                    ))
                }
                SaveScannerResultsError::NonContiguousFinalBatch { content_kind, .. } => {
                    HttpResponse::BadRequest().body(format!(
                        "final {content_kind} batch requires one contiguous sequence starting at batch_index 0"
                    ))
                }
                SaveScannerResultsError::CompletedExecutionNewBatch { .. } => {
                    HttpResponse::BadRequest()
                        .body("completed execution cannot accept a new batch")
                }
                SaveScannerResultsError::ObservationLimitExceeded { actual, limit } => {
                    HttpResponse::BadRequest()
                        .body(format!("observation count {actual} exceeds limit {limit}"))
                }
                SaveScannerResultsError::ScannerUnauthorized => {
                    HttpResponse::Unauthorized().body("unauthorized")
                }
                SaveScannerResultsError::TaskNotFound => {
                    HttpResponse::NotFound().body("task not found")
                }
                SaveScannerResultsError::TaskNotOwned => {
                    HttpResponse::Conflict().body("task is not owned by scanner")
                }
                SaveScannerResultsError::Database(_) if e.retryable() => {
                    HttpResponse::ServiceUnavailable()
                        .insert_header((header::RETRY_AFTER, "2"))
                        .body("scan database temporarily busy")
                }
                SaveScannerResultsError::Database(_) => {
                    HttpResponse::InternalServerError().body("500")
                }
                SaveScannerResultsError::Storage(_) => {
                    HttpResponse::ServiceUnavailable().body("scan storage unavailable")
                }
                SaveScannerResultsError::BatchBusy {
                    retry_after_seconds,
                } => HttpResponse::ServiceUnavailable()
                    .insert_header((header::RETRY_AFTER, retry_after_seconds.to_string()))
                    .body("scan result batch is already being written"),
            }
        }
    }
}

/// 获取所有任务接口
///
/// 分为管理员权限和普通用户权限
fn normalize_task_list_text(
    value: &Option<String>,
    max_length: usize,
    field_name: &str,
) -> Result<Option<String>, String> {
    let Some(value) = value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    if value.chars().count() > max_length {
        return Err(format!("{field_name}长度不能超过 {max_length} 个字符"));
    }
    Ok(Some(value.to_owned()))
}

fn normalize_task_list_query(query: &ReceiveTaskItemQueryInfo) -> Result<TaskListFilters, String> {
    let limit = query.limit.unwrap_or(20);
    if !(1..=100).contains(&limit) {
        return Err("limit 必须在 1 到 100 之间".to_owned());
    }
    if query.cursor.is_some_and(|cursor| cursor <= 0) {
        return Err("cursor 必须是正整数".to_owned());
    }
    if query.start_time.is_some_and(|value| value < 0)
        || query.end_time.is_some_and(|value| value < 0)
    {
        return Err("时间范围不能为负数".to_owned());
    }
    if matches!((query.start_time, query.end_time), (Some(start), Some(end)) if start > end) {
        return Err("开始时间不能晚于结束时间".to_owned());
    }
    let status = normalize_task_list_text(&query.status, 32, "状态")?;
    if status.as_deref().is_some_and(|value| {
        !matches!(
            value,
            "pending" | "running" | "succeeded" | "failed" | "cancelled" | "partial"
        )
    }) {
        return Err("任务状态无效".to_owned());
    }
    Ok(TaskListFilters {
        cursor: query.cursor,
        limit,
        include_system: query.include_system.unwrap_or(false),
        task_id: normalize_task_list_text(&query.task_id, 36, "任务 ID")?,
        target: normalize_task_list_text(&query.target, 128, "目标")?,
        status,
        operator: normalize_task_list_text(&query.operator, 64, "操作者")?,
        start_time: query.start_time,
        end_time: query.end_time,
        scanner_id: normalize_task_list_text(&query.scanner_id, 36, "扫描器 ID")?,
    })
}

#[get("/api/task/all")]
async fn get_all_task_handler(
    _req: HttpRequest,
    query_info: web::Query<ReceiveTaskItemQueryInfo>,
    pool: web::Data<Pool>,
    user_base_i: UserBaseI,
) -> impl Responder {
    let p = pool.get_ref();
    let filters = match normalize_task_list_query(&query_info) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(serde_json::json!({"message": message}));
        }
    };

    let user_id = user_base_i.id;
    let user_role = user_base_i.role;

    let permi = match user_role {
        1 => Permission::Administrator(user_id),
        2 | 3 => Permission::Users(user_id),
        _ => {
            error!(
                event = "UserRoleValueInvalid",
                operation = "authorize_task_list",
                error_kind = "data_integrity",
                error_code = "user_role_invalid",
                error_message = "stored user role is outside the supported set",
                retryable = false,
                outcome = "request_failed",
                user_id,
                user_role,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };

    let page = match get_filtered_task_page(p, &filters, permi).await {
        Ok(o) => o,
        Err(e) => {
            let diagnostics = crate::logs::write::error_diagnostics(e.as_ref());
            error!(
                event = "GetTaskError",
                operation = "list_tasks",
                error_kind = "database",
                error_code = "task_list_query_failed",
                error_message = %diagnostics.error_message,
                error_chain = %diagnostics.error_chain,
                root_cause = %diagnostics.root_cause,
                error_truncated = diagnostics.error_truncated,
                retryable = false,
                outcome = "request_failed",
                user_id,
                user_role,
                cursor = ?filters.cursor,
                limit = filters.limit,
                include_system = filters.include_system,
            );
            return HttpResponse::InternalServerError().body("500");
        }
    };

    let tmp_json = TaskItemJson {
        total: page.total,
        page_size: page.page_size,
        next_cursor: page.next_cursor,
        has_more: page.has_more,
        items: page.items,
    };

    HttpResponse::Ok().json(tmp_json)
}

#[cfg(test)]
mod tests {
    use super::{
        CreateDnsTask, ScannerHeartbeatLease, ScannerHeartbeatResponse, ScannerLatencyReport,
        ScannerScanCapabilities, build_dns_comparison, normalize_task_list_query,
        resolve_dns_scan_request, resolve_dns_task_port, should_load_endpoint_results,
        should_load_vulnerabilities, task_result_pagination, validate_latency_report,
        validate_public_ip, vulnerability_search_body,
    };
    use crate::scan_control::query::ReceiveTaskItemQueryInfo;
    use actix_web::web;
    use chrono::Utc;
    use serde_json::json;
    use uuid::Uuid;

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn transient_database_failures_are_retryable_for_heartbeat_and_upload() {
        let config: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let (client, connection) = config.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        for (code, retryable) in [
            ("55P03", true),
            ("57014", true),
            ("40001", true),
            ("40P01", true),
            ("23505", false),
            ("28P01", false),
            ("42601", false),
        ] {
            let error = client.batch_execute(&format!("DO $$ BEGIN RAISE EXCEPTION USING ERRCODE='{code}', MESSAGE='test database failure'; END $$")).await.unwrap_err();
            let response = super::scanner_heartbeat_database_failure(&error);
            assert_eq!(
                response.status().as_u16(),
                if retryable { 503 } else { 500 },
                "{code}"
            );
            assert_eq!(response.headers().contains_key("Retry-After"), retryable);
            let upload = crate::result_ingest::SaveScannerResultsError::Database(Box::new(error));
            assert_eq!(upload.retryable(), retryable, "upload {code}");
            assert_eq!(upload.http_status(), if retryable { 503 } else { 500 });
        }
        let response = super::scanner_heartbeat_database_failure(
            &deadpool_postgres::PoolError::Timeout(deadpool::managed::TimeoutType::Wait),
        );
        assert_eq!(response.status().as_u16(), 503);
    }

    #[test]
    fn vulnerability_search_uses_sortable_stable_tie_breaker() {
        let body = vulnerability_search_body("019c0000-0000-7000-8000-000000000001");

        assert_eq!(
            body["sort"],
            json!([
                {"observed_at": {"order": "desc", "format": "epoch_millis"}},
                {"observation_key": "asc"}
            ])
        );
        assert!(!body.to_string().contains("\"_id\""));

        let excluded = vec!["exec-superseded-1".to_owned()];
        let merged = super::vulnerability_search_body_for(
            "task_id",
            "019c0000-0000-7000-8000-000000000001",
            &excluded,
            true,
        );
        assert_eq!(
            merged["query"]["bool"]["must_not"],
            json!([{"terms": {"execution_id": ["exec-superseded-1"]}}])
        );
        assert_eq!(
            merged["sort"],
            json!([
                {"observed_at": {"order": "desc", "format": "epoch_millis"}},
                {"observation_key": "asc"},
                {"execution_id": "asc"}
            ])
        );
    }

    #[test]
    fn dns_task_dispatch_defaults_to_automatic_and_accepts_selected_scanners() {
        let automatic: CreateDnsTask = serde_json::from_value(json!({
            "domains": ["example.com"],
            "level": 1
        }))
        .unwrap();
        assert_eq!(automatic.dispatch_mode, "automatic");
        assert!(automatic.scanner_ids.is_empty());

        let scanner_id = Uuid::now_v7();
        let selected: CreateDnsTask = serde_json::from_value(json!({
            "domains": ["example.com"],
            "level": 1,
            "dispatch_mode": "selected",
            "scanner_ids": [scanner_id]
        }))
        .unwrap();
        assert_eq!(selected.dispatch_mode, "selected");
        assert_eq!(selected.scanner_ids, vec![scanner_id]);
    }

    #[test]
    fn latency_reports_are_bounded_and_recomputed() {
        let report = ScannerLatencyReport {
            version: 1,
            probe_id: Uuid::now_v7(),
            rtt_us: 42_000,
            server_processing_us: 7_000,
            network_rtt_us: 1,
            server_sent_at_ms: Utc::now().timestamp_millis(),
        };
        let validated = validate_latency_report(&report).expect("valid latency report");
        assert_eq!(validated.network_rtt_us, 35_000);

        let invalid = ScannerLatencyReport {
            server_processing_us: 50_000,
            ..report
        };
        assert!(validate_latency_report(&invalid).is_err());
    }

    #[test]
    fn task_list_query_excludes_system_tasks_by_default() {
        let default_query =
            web::Query::<ReceiveTaskItemQueryInfo>::from_query("").expect("empty query is valid");
        assert!(!default_query.include_system.unwrap_or(false));
        let normalized = normalize_task_list_query(&default_query).expect("normalize defaults");
        assert_eq!(normalized.limit, 20);
        assert!(!normalized.include_system);

        let include_query =
            web::Query::<ReceiveTaskItemQueryInfo>::from_query("include_system=true&count=10")
                .expect("include_system query is valid");
        assert_eq!(include_query.include_system, Some(true));
        assert_eq!(include_query.limit, Some(10));
    }

    #[test]
    fn task_list_query_validates_filters_and_pagination() {
        let valid = web::Query::<ReceiveTaskItemQueryInfo>::from_query(
            "limit=20&status=running&operator=admin&start_time=10&end_time=20",
        )
        .expect("valid task query");
        let normalized = normalize_task_list_query(&valid).expect("normalize task query");
        assert_eq!(normalized.limit, 20);
        assert_eq!(normalized.status.as_deref(), Some("running"));
        assert_eq!(normalized.operator.as_deref(), Some("admin"));

        let invalid_status = web::Query::<ReceiveTaskItemQueryInfo>::from_query("status=unknown")
            .expect("deserialize invalid status");
        assert!(normalize_task_list_query(&invalid_status).is_err());

        let invalid_range =
            web::Query::<ReceiveTaskItemQueryInfo>::from_query("start_time=20&end_time=10")
                .expect("deserialize invalid range");
        assert!(normalize_task_list_query(&invalid_range).is_err());

        let invalid_cursor = web::Query::<ReceiveTaskItemQueryInfo>::from_query("cursor=0")
            .expect("deserialize invalid cursor");
        assert!(normalize_task_list_query(&invalid_cursor).is_err());
    }

    #[test]
    fn task_result_pagination_uses_safe_bounds() {
        assert_eq!(task_result_pagination(None, None), (1, 20, 0));
        assert_eq!(task_result_pagination(Some(-5), Some(0)), (1, 1, 0));
        assert_eq!(task_result_pagination(Some(3), Some(500)), (3, 100, 200));
    }

    #[test]
    fn task_detail_skips_elasticsearch_when_no_indexed_results_exist() {
        for task_kind in ["ip", "dns"] {
            assert!(!should_load_endpoint_results(task_kind, 0));
            assert!(!should_load_vulnerabilities(
                task_kind,
                "vulnerability_scan",
                0
            ));
        }
    }

    #[test]
    fn task_detail_only_loads_relevant_elasticsearch_results() {
        assert!(should_load_endpoint_results("ip", 1));
        assert!(!should_load_endpoint_results("dns", 1));
        assert!(should_load_vulnerabilities("ip", "vulnerability_scan", 1));
        assert!(!should_load_vulnerabilities("ip", "port_only", 1));
        assert!(!should_load_vulnerabilities("dns", "vulnerability_scan", 1));
    }

    #[test]
    fn public_probe_addresses_must_match_the_reported_family() {
        assert_eq!(
            validate_public_ip(Some("203.0.113.10"), false).unwrap(),
            Some("203.0.113.10".to_owned())
        );
        assert_eq!(
            validate_public_ip(Some("::ffff:64.81.116.137"), false).unwrap(),
            Some("64.81.116.137".to_owned())
        );
        assert!(validate_public_ip(Some("2001:db8::1"), false).is_err());
        assert!(validate_public_ip(Some("::ffff:64.81.116.137"), true).is_err());
        assert!(validate_public_ip(Some("not-an-ip"), true).is_err());
    }

    #[test]
    fn scan_capabilities_are_allowlisted() {
        let valid = ScannerScanCapabilities {
            plan_versions: vec![1, 2, 5],
            profiles: vec![
                "legacy".into(),
                "port_only".into(),
                "vulnerability_scan".into(),
                "dns_enum".into(),
                "dns_cdn_probe".into(),
                "domain_probe".into(),
                "udp_inventory".into(),
            ],
            stages: vec![
                "port_discovery".into(),
                "vulnerability_detection".into(),
                "dns_lookup".into(),
                "domain_probe".into(),
            ],
            explicit_dns_resolvers: true,
            supports_sharding: true,
            supports_masscan_resume: true,
            service_protocols: [
                "dns_udp",
                "enip_udp",
                "bacnet",
                "ntp",
                "stun",
                "enip_io",
                "ldap",
                "ldaps",
                "amqp",
                "amqps",
                "snmp",
                "coap",
                "rpcbind_udp",
                "sql_browser",
                "http3",
                "quic",
                "dtls",
                "tftp",
                "elasticsearch_transport",
                "mssql",
                "rpcbind",
            ]
            .map(String::from)
            .to_vec(),
            c2_active_probes: vec![
                "havoc_ws".into(),
                "cobalt_strike_http_404".into(),
                "sliver_mtls_probe".into(),
            ],
            max_service_probes: 5,
            max_supported_service_probes: 38,
        };
        assert!(valid.validate().is_ok());

        let invalid = ScannerScanCapabilities {
            plan_versions: vec![1],
            profiles: vec!["run_arbitrary_command".into()],
            stages: vec!["port_discovery".into()],
            explicit_dns_resolvers: false,
            supports_sharding: false,
            supports_masscan_resume: false,
            service_protocols: vec![],
            c2_active_probes: vec![],
            max_service_probes: 0,
            max_supported_service_probes: 0,
        };
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn database_schema_allows_all_scan_profiles() {
        let initialization_sql = include_str!("../../source/database/init.sql");

        for profile in [
            "legacy",
            "port_only",
            "service_inventory",
            "vulnerability_scan",
            "full_scan",
            "udp_inventory",
            "dns_records",
            "dns_ports",
            "dns_full",
            "dns_enum",
            "dns_cdn_probe",
            "domain_probe",
        ] {
            assert!(
                initialization_sql.contains(&format!("'{profile}'")),
                "database schema must allow {profile}"
            );
        }
    }

    #[test]
    fn database_schema_indexes_running_execution_recovery() {
        let initialization_sql = include_str!("../../source/database/init.sql");
        assert!(initialization_sql.contains("idx_scan_task_execution_running_scanner"));
        assert!(initialization_sql.contains("ON scan_task_execution (assigned_scanner_id)"));
    }

    #[test]
    fn database_schema_indexes_bounded_task_claim_paths() {
        let initialization_sql = include_str!("../../source/database/init.sql");
        for index in [
            "idx_scan_task_claim_priority",
            "idx_scan_task_execution_selected_pending",
            "idx_scan_task_execution_public_pending",
            "idx_scan_task_execution_expired_running",
            "idx_scan_task_execution_cancel_reaper",
        ] {
            assert!(initialization_sql.contains(index));
        }
        let online_migration =
            include_str!("../../source/database/migrate_dns_lease_and_dispatch.sql");
        assert!(online_migration.contains("CREATE INDEX CONCURRENTLY"));
    }

    #[test]
    fn retired_dns_profiles_converge_to_unified_flow_and_ports() {
        for profile in ["dns_ports", "dns_full"] {
            let resolved = resolve_dns_scan_request(profile, false, "port_only").unwrap();
            assert_eq!(resolved.task_profile, "dns_records");
            assert_eq!(resolved.follow_up_profile.as_deref(), Some("port_only"));
            assert!(resolve_dns_scan_request(profile, true, "port_only").is_err());
        }
        // The mapped parent task resolves ports through the follow-up path.
        for port in [None, Some(""), Some("  ")] {
            assert_eq!(
                resolve_dns_task_port("dns_records", true, port).unwrap(),
                crate::scan_control::creation::DEFAULT_SCAN_PORTS
            );
        }
        assert_eq!(
            resolve_dns_task_port("dns_records", true, Some("80,443")).unwrap(),
            "80,443"
        );
        assert_eq!(
            resolve_dns_task_port("dns_records", true, Some("80,abc")).unwrap_err(),
            "invalid port range"
        );
    }

    #[test]
    fn dns_only_mode_rejects_ports() {
        assert_eq!(
            resolve_dns_task_port("dns_records", false, Some("53")).unwrap_err(),
            "port must be omitted for DNS-only tasks"
        );
        assert_eq!(
            resolve_dns_task_port("dns_records", false, Some("  ")).unwrap(),
            "53"
        );
    }

    #[test]
    fn unified_domain_modes_resolve_to_dns_parent_and_ip_follow_up() {
        for profile in ["port_only", "service_inventory", "vulnerability_scan"] {
            let resolved = resolve_dns_scan_request(profile, false, "port_only").unwrap();
            assert_eq!(resolved.task_profile, "dns_records");
            assert_eq!(resolved.follow_up_profile.as_deref(), Some(profile));
        }

        // A retired `legacy` domain request normalizes its follow-up child.
        let legacy_input = resolve_dns_scan_request("legacy", false, "port_only").unwrap();
        assert_eq!(legacy_input.task_profile, "dns_records");
        assert_eq!(legacy_input.follow_up_profile.as_deref(), Some("port_only"));

        let dns_only = resolve_dns_scan_request("dns_records", false, "port_only").unwrap();
        assert_eq!(dns_only.task_profile, "dns_records");
        assert_eq!(dns_only.follow_up_profile, None);
        assert!(resolve_dns_scan_request("unsupported", false, "port_only").is_err());
    }

    #[test]
    fn legacy_dns_follow_up_accepts_vulnerability_profile() {
        // A stored `legacy` follow-up profile normalizes to `port_only`.
        let normalized = resolve_dns_scan_request("dns_records", true, "legacy").unwrap();
        assert_eq!(normalized.follow_up_profile.as_deref(), Some("port_only"));
        let resolved = resolve_dns_scan_request("dns_records", true, "vulnerability_scan").unwrap();
        assert_eq!(resolved.task_profile, "dns_records");
        assert_eq!(
            resolved.follow_up_profile.as_deref(),
            Some("vulnerability_scan")
        );
    }

    #[test]
    fn dns_comparison_groups_answers_by_resolver_and_question() {
        let comparison = build_dns_comparison(&json!({
            "hits": {"hits": [
                {"_source": {
                    "@timestamp": "2026-01-01T00:00:00Z", "dns_view": {"id": "dns-a"},
                    "resolver": {"id": "dns-a", "label": "DNS A", "ip": "192.0.2.53", "port": 53, "transport": "udp"},
                    "dns": {"question": {"name": "example.com", "type": "A"}, "response_code": "NOERROR", "answers": [{"type": "A", "value": "192.0.2.10", "ttl": 60}]}
                }},
                {"_source": {
                    "@timestamp": "2026-01-01T00:00:01Z", "dns_view": {"id": "dns-b"},
                    "resolver": {"id": "dns-b", "label": "DNS B", "ip": "192.0.2.54", "port": 53, "transport": "udp"},
                    "dns": {"question": {"name": "example.com", "type": "A"}, "response_code": "NOERROR", "answers": [{"type": "A", "value": "192.0.2.10", "ttl": 55}, {"type": "A", "value": "192.0.2.11", "ttl": 60}]}
                }}
            ]}
        }));
        assert_eq!(comparison.len(), 1);
        assert_eq!(comparison[0].resolvers.len(), 2);
        assert_eq!(comparison[0].common_answers.len(), 1);
        assert_eq!(comparison[0].differences.len(), 1);
    }

    #[test]
    fn heartbeat_reports_lost_task_lease_explicitly() {
        let task_id = uuid::Uuid::now_v7();
        let body = serde_json::to_value(ScannerHeartbeatResponse {
            diagnostics_enabled: false,
            diagnostic_requests: Vec::new(),
            success: true,
            lease: Some(ScannerHeartbeatLease {
                task_id,
                execution_id: None,
                status: "lost",
                expires_at_ms: None,
                ttl_ms: crate::scan_control::dispatch::TASK_LEASE_MS,
                maintenance_hold: false,
            }),
            command: None,
            maintenance: None,
            configuration: None,
        })
        .unwrap();

        assert_eq!(body["lease"]["task_id"], task_id.to_string());
        assert_eq!(body["lease"]["status"], "lost");
        assert!(body["lease"]["expires_at_ms"].is_null());
        assert_eq!(
            body["lease"]["ttl_ms"],
            crate::scan_control::dispatch::TASK_LEASE_MS
        );
        assert_eq!(body["lease"]["maintenance_hold"], false);
    }
}

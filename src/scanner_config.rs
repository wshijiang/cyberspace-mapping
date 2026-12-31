use actix_web::{HttpRequest, HttpResponse, Responder, get, put, web};
use deadpool_postgres::{GenericClient, Pool};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::admin::UserBaseI;
use crate::audit::{AuditContext, AuditEvent, write as write_audit};
use crate::config::SecurityConfig;
use crate::logs::write::error_logs_error;
use crate::{
    scan_control::dispatch::ApplyTaskError, scan_control::dispatch::validate_scanner_credentials,
};

pub const SCHEMA_VERSION: i32 = 1;

pub fn default_batch_endpoints() -> usize {
    512
}
pub fn default_idle_timeout() -> u64 {
    120
}
pub fn default_service_runtime() -> u64 {
    1800
}

pub(crate) const MAX_SERVICE_PROBES: usize = 50;
const PREVIOUS_SERVICE_PROBE_BUDGET: i32 = 45;
const LEGACY_SERVICE_PROBE_BUDGETS: [i32; 2] = [41, 38];

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScannerRuntimeConfig {
    pub masscan: MasscanRuntimeConfig,
    pub service_detection: ServiceDetectionRuntimeConfig,
    pub dns: DnsRuntimeConfig,
    pub nuclei: NucleiRuntimeConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MasscanRuntimeConfig {
    pub rate: i32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ServiceDetectionRuntimeConfig {
    #[serde(default = "default_batch_endpoints")]
    pub batch_endpoints: usize,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_seconds: u64,
    #[serde(default = "default_service_runtime")]
    pub max_runtime_seconds: u64,
    pub enabled: bool,
    pub strategy: String,
    pub max_probes_per_endpoint: usize,
    pub confidence_threshold: u8,
    pub senders: u32,
    pub server_rate_limit: u32,
    pub connect_timeout_seconds: u64,
    pub target_timeout_seconds: u64,
    pub max_result_bytes: usize,
    /// Web content enrichment (favicon / JS / landing body). Absent in older
    /// documents: defaults apply, so upgrades keep enrichment enabled.
    #[serde(default)]
    pub web_content: WebContentRuntimeConfig,
    #[serde(default)]
    pub jarm: JarmRuntimeConfig,
    #[serde(default)]
    pub c2_probe: C2ProbeRuntimeConfig,
}

pub const SUPPORTED_C2_PROBES: [&str; 3] =
    ["havoc_ws", "cobalt_strike_http_404", "sliver_mtls_probe"];

/// Server-controlled, two-stage, read-only C2 active probe configuration.
/// Defaults to enabled with unlimited concurrency/stage budget (0); synced centrally via runtime config.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct C2ProbeRuntimeConfig {
    pub enabled: bool,
    pub concurrency: usize,
    pub probe_timeout_seconds: u64,
    pub max_stage_seconds: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probes: Vec<String>,
}

impl Default for C2ProbeRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            concurrency: 0,
            probe_timeout_seconds: 3,
            max_stage_seconds: 0,
            probes: Vec::new(),
        }
    }
}

impl C2ProbeRuntimeConfig {
    pub fn validate(&self) -> Result<(), String> {
        check_range(
            "service_detection.c2_probe.concurrency",
            self.concurrency,
            0,
            1024,
        )?;
        check_range(
            "service_detection.c2_probe.probe_timeout_seconds",
            self.probe_timeout_seconds,
            1,
            15,
        )?;
        check_range(
            "service_detection.c2_probe.max_stage_seconds",
            self.max_stage_seconds,
            0,
            86_400,
        )?;
        if self.probes.len() > 16
            || self
                .probes
                .iter()
                .any(|p| !SUPPORTED_C2_PROBES.contains(&p.as_str()))
        {
            return Err("service_detection.c2_probe.probes contains an unsupported probe".into());
        }
        let mut seen = std::collections::HashSet::with_capacity(self.probes.len());
        if self.probes.iter().any(|p| !seen.insert(p.as_str())) {
            return Err("service_detection.c2_probe.probes contains duplicate entries".into());
        }
        Ok(())
    }
}

/// Optional, bounded Salesforce JARM collection. Ten connections per TLS endpoint.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct JarmRuntimeConfig {
    pub enabled: bool,
    pub concurrency: usize,
    pub probe_timeout_seconds: u64,
    pub max_stage_seconds: u64,
}
impl Default for JarmRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            concurrency: 4,
            probe_timeout_seconds: 3,
            max_stage_seconds: 60,
        }
    }
}
impl JarmRuntimeConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=32).contains(&self.concurrency)
            || !(1..=30).contains(&self.probe_timeout_seconds)
            || !(1..=3600).contains(&self.max_stage_seconds)
        {
            return Err("jarm bounds: concurrency 1..32, probe_timeout_seconds 1..30, max_stage_seconds 1..3600".into());
        }
        Ok(())
    }
}

/// Server-published bounds for the scanner's web content enrichment pass.
/// Every value is manageable from the web console and the server CLI.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct WebContentRuntimeConfig {
    pub enabled: bool,
    pub concurrency: usize,
    pub fetch_timeout_seconds: u64,
    pub max_redirects: usize,
    pub max_stage_seconds: u64,
    pub max_favicon_bytes: usize,
    pub max_js_files: usize,
    pub max_js_bytes: usize,
    pub max_body_bytes: usize,
    pub user_agent: Option<String>,
}

impl Default for WebContentRuntimeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            concurrency: 16,
            fetch_timeout_seconds: 10,
            max_redirects: 3,
            max_stage_seconds: 120,
            max_favicon_bytes: 65_536,
            max_js_files: 10,
            max_js_bytes: 524_288,
            max_body_bytes: 262_144,
            user_agent: None,
        }
    }
}

impl WebContentRuntimeConfig {
    pub fn validate(&self) -> Result<(), String> {
        check_range(
            "service_detection.web_content.concurrency",
            self.concurrency,
            1,
            256,
        )?;
        check_range(
            "service_detection.web_content.fetch_timeout_seconds",
            self.fetch_timeout_seconds,
            1,
            120,
        )?;
        check_range(
            "service_detection.web_content.max_redirects",
            self.max_redirects,
            0,
            10,
        )?;
        check_range(
            "service_detection.web_content.max_stage_seconds",
            self.max_stage_seconds,
            1,
            3600,
        )?;
        check_range(
            "service_detection.web_content.max_favicon_bytes",
            self.max_favicon_bytes,
            1_024,
            1_048_576,
        )?;
        check_range(
            "service_detection.web_content.max_js_files",
            self.max_js_files,
            0,
            64,
        )?;
        check_range(
            "service_detection.web_content.max_js_bytes",
            self.max_js_bytes,
            1_024,
            4_194_304,
        )?;
        check_range(
            "service_detection.web_content.max_body_bytes",
            self.max_body_bytes,
            1_024,
            1_048_576,
        )?;
        if self.user_agent.as_ref().is_some_and(|value| {
            value.is_empty()
                || value.len() > 256
                || value.bytes().any(|byte| byte.is_ascii_control())
        }) {
            return Err("service_detection.web_content.user_agent is invalid".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DnsRuntimeConfig {
    pub enabled: bool,
    pub record_types: Vec<String>,
    pub query_timeout_seconds: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct NucleiRuntimeConfig {
    pub enabled: bool,
    pub port_fallback: bool,
    pub severities: Vec<String>,
    pub rate_limit: u32,
    pub bulk_size: usize,
    pub concurrency: usize,
    pub timeout_seconds: u64,
    pub retries: u8,
    pub max_runtime_seconds: u64,
    pub max_findings: usize,
    pub max_result_bytes: usize,
}

impl Default for ScannerRuntimeConfig {
    fn default() -> Self {
        Self {
            masscan: MasscanRuntimeConfig { rate: 10_000 },
            service_detection: ServiceDetectionRuntimeConfig {
                batch_endpoints: default_batch_endpoints(),
                idle_timeout_seconds: default_idle_timeout(),
                max_runtime_seconds: default_service_runtime(),
                enabled: true,
                strategy: "adaptive".into(),
                max_probes_per_endpoint: MAX_SERVICE_PROBES,
                confidence_threshold: 80,
                senders: 200,
                server_rate_limit: 20,
                connect_timeout_seconds: 5,
                target_timeout_seconds: 10,
                max_result_bytes: 65_536,
                web_content: WebContentRuntimeConfig::default(),
                jarm: JarmRuntimeConfig::default(),
                c2_probe: C2ProbeRuntimeConfig::default(),
            },
            dns: DnsRuntimeConfig {
                enabled: true,
                record_types: crate::dns::DNS_RECORD_TYPES
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                query_timeout_seconds: 5,
            },
            nuclei: NucleiRuntimeConfig {
                enabled: false,
                port_fallback: true,
                severities: vec!["medium".into(), "high".into(), "critical".into()],
                rate_limit: 20,
                bulk_size: 5,
                concurrency: 5,
                timeout_seconds: 10,
                retries: 1,
                max_runtime_seconds: 1_800,
                max_findings: 10_000,
                max_result_bytes: 262_144,
            },
        }
    }
}

impl ScannerRuntimeConfig {
    pub fn validate(&self) -> Result<(), String> {
        check_range(
            "service_detection.batch_endpoints",
            self.service_detection.batch_endpoints,
            1,
            4096,
        )?;
        check_range(
            "service_detection.idle_timeout_seconds",
            self.service_detection.idle_timeout_seconds,
            1,
            3600,
        )?;
        check_range(
            "service_detection.max_runtime_seconds",
            self.service_detection.max_runtime_seconds,
            1,
            86400,
        )?;
        check_range("masscan.rate", self.masscan.rate, 1, i32::MAX)?;
        if !matches!(
            self.service_detection.strategy.as_str(),
            "standard" | "adaptive" | "exhaustive"
        ) {
            return Err(
                "service_detection.strategy must be standard, adaptive or exhaustive".into(),
            );
        }
        check_range(
            "service_detection.max_probes_per_endpoint",
            self.service_detection.max_probes_per_endpoint,
            1,
            MAX_SERVICE_PROBES,
        )?;
        check_range(
            "service_detection.confidence_threshold",
            self.service_detection.confidence_threshold,
            1,
            100,
        )?;
        check_range(
            "service_detection.senders",
            self.service_detection.senders,
            1,
            10_000,
        )?;
        check_range(
            "service_detection.server_rate_limit",
            self.service_detection.server_rate_limit,
            1,
            10_000,
        )?;
        check_range(
            "service_detection.connect_timeout_seconds",
            self.service_detection.connect_timeout_seconds,
            1,
            60,
        )?;
        check_range(
            "service_detection.target_timeout_seconds",
            self.service_detection.target_timeout_seconds,
            self.service_detection.connect_timeout_seconds,
            300,
        )?;
        check_range(
            "service_detection.max_result_bytes",
            self.service_detection.max_result_bytes,
            1_024,
            1_048_576,
        )?;
        self.service_detection.web_content.validate()?;
        self.service_detection.jarm.validate()?;
        self.service_detection.c2_probe.validate()?;
        check_range(
            "dns.query_timeout_seconds",
            self.dns.query_timeout_seconds,
            1,
            60,
        )?;
        if self.dns.record_types.is_empty()
            || self.dns.record_types.len() > crate::dns::DNS_RECORD_TYPES.len()
            || self
                .dns
                .record_types
                .iter()
                .any(|value| crate::dns::canonical_record_type(value).is_err())
        {
            return Err("dns.record_types contains an unsupported record type".into());
        }
        if self.nuclei.severities.is_empty()
            || self.nuclei.severities.len() > 5
            || self.nuclei.severities.iter().any(|value| {
                !matches!(
                    value.as_str(),
                    "info" | "low" | "medium" | "high" | "critical"
                )
            })
        {
            return Err("nuclei.severities contains an unsupported value".into());
        }
        check_range("nuclei.rate_limit", self.nuclei.rate_limit, 1, 10_000)?;
        check_range("nuclei.bulk_size", self.nuclei.bulk_size, 1, 1_000)?;
        check_range("nuclei.concurrency", self.nuclei.concurrency, 1, 1_000)?;
        check_range(
            "nuclei.timeout_seconds",
            self.nuclei.timeout_seconds,
            1,
            300,
        )?;
        check_range("nuclei.retries", self.nuclei.retries, 0, 10)?;
        check_range(
            "nuclei.max_runtime_seconds",
            self.nuclei.max_runtime_seconds,
            10,
            86_400,
        )?;
        check_range("nuclei.max_findings", self.nuclei.max_findings, 1, 100_000)?;
        check_range(
            "nuclei.max_result_bytes",
            self.nuclei.max_result_bytes,
            4_096,
            1_048_576,
        )?;
        Ok(())
    }
}

fn check_range<T>(field: &str, value: T, minimum: T, maximum: T) -> Result<(), String>
where
    T: PartialOrd + std::fmt::Display,
{
    if value < minimum || value > maximum {
        Err(format!("{field} must be between {minimum} and {maximum}"))
    } else {
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct ScannerConfigurationEnvelope {
    pub revision: i64,
    pub schema_version: i32,
    pub document: ScannerRuntimeConfig,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScannerConfigurationNotice {
    pub revision: i64,
    pub schema_version: i32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateScannerConfiguration {
    expected_revision: i64,
    document: ScannerRuntimeConfig,
    #[serde(default)]
    change_reason: String,
}

#[derive(Debug, Deserialize)]
pub struct RuntimeConfigurationQuery {
    scannerid: Uuid,
}

/// SQL gate keeping dispatch consistent with the runtime configuration the
/// server itself publishes: a scanner must not be matched to a task whose
/// required stage is disabled by its `scanner_runtime_configuration` document.
/// Heartbeat capabilities only reflect the scanner's local configuration, while
/// the effective engine switch is local AND remote, so routing must apply the
/// remote half itself. A missing row means the scanner has not fetched a
/// document yet and runs on local configuration only (no restriction).
///
/// `scanner_alias` is the `scanner_info` alias in the surrounding query;
/// `plan_expr` must resolve to the task's `scan_plan` jsonb (column or
/// parameter). Append the returned fragment to the WHERE clause.
pub fn required_stage_engine_gate(scanner_alias: &str, plan_expr: &str) -> String {
    let engine_enabled = |engine: &str| {
        format!(
            "COALESCE((SELECT (c.document->'{engine}'->>'enabled')::BOOLEAN \
             FROM scanner_runtime_configuration c WHERE c.scanner_id = {scanner_alias}.scanner_id), TRUE)"
        )
    };
    format!(
        "AND (COALESCE(({plan_expr})::jsonb->>'version','1') NOT IN ('3','4','5') \
         OR COALESCE({scanner_alias}.scan_capabilities->'plan_versions','[]'::jsonb) \
            @> jsonb_build_array(({plan_expr})::jsonb->'version')) \
         AND NOT EXISTS ( \
         SELECT 1 FROM jsonb_array_elements_text(COALESCE(({plan_expr})::jsonb->'tcp_services','[]'::jsonb)) AS nm_tcp_service \
         WHERE nm_tcp_service = ANY(ARRAY[\
            'dns','vnc','dot','doh','modbus','enip','s7','opcua','mqtt','mqtts',\
            'ldap','ldaps','amqp','amqps','mssql','rpcbind','elasticsearch_transport','nats','socks5','rtsp',\
            'kafka','cassandra','clickhouse_native','rsync','zookeeper','oracle_tns','kerberos','pptp','iec104'\
         ]) \
         AND NOT (COALESCE({scanner_alias}.scan_capabilities->'service_protocols','[]'::jsonb) ? nm_tcp_service)) \
         AND (NOT COALESCE((({plan_expr})::jsonb->'service_probe_options'->>'c2_active_probe')::BOOLEAN, FALSE) \
         OR (CASE WHEN jsonb_typeof({scanner_alias}.scan_capabilities->'c2_active_probes') = 'array' \
                  THEN jsonb_array_length({scanner_alias}.scan_capabilities->'c2_active_probes') \
                  ELSE 0 END > 0 \
             AND COALESCE((SELECT (c.document #>> '{{service_detection,c2_probe,enabled}}')::BOOLEAN \
                  FROM scanner_runtime_configuration c WHERE c.scanner_id = {scanner_alias}.scanner_id), TRUE))) \
         AND NOT EXISTS ( \
         SELECT 1 FROM jsonb_array_elements(COALESCE(({plan_expr})::jsonb->'stages','[]'::jsonb)) AS nm_required_stage \
         WHERE COALESCE((nm_required_stage->>'required')::BOOLEAN, FALSE) AND ( \
         (nm_required_stage->>'type' = 'vulnerability_detection' AND NOT {nuclei}) \
         OR (nm_required_stage->>'type' IN ('service_detection', 'domain_probe') AND NOT {service}) \
         OR (nm_required_stage->>'type' = 'dns_lookup' AND NOT {dns})))",
        nuclei = engine_enabled("nuclei"),
        service = engine_enabled("service_detection"),
        dns = engine_enabled("dns"),
    )
}

pub async fn ensure_configuration<C>(
    client: &C,
    scanner_id: &str,
) -> Result<(), tokio_postgres::Error>
where
    C: GenericClient + Sync,
{
    let document = serde_json::to_value(ScannerRuntimeConfig::default())
        .expect("default scanner configuration must serialize");
    let supported_budget = MAX_SERVICE_PROBES as i32;
    client
        .execute(
            "INSERT INTO scanner_runtime_configuration (scanner_id, document) \
         SELECT scanner_id, jsonb_set($2::jsonb, '{service_detection,max_probes_per_endpoint}', \
                    to_jsonb(CASE \
                        WHEN COALESCE((scan_capabilities->>'max_supported_service_probes')::int, 0) >= $3 THEN $3::int \
                        WHEN COALESCE((scan_capabilities->>'max_supported_service_probes')::int, 0) >= $4 THEN $4::int \
                        WHEN COALESCE((scan_capabilities->>'max_supported_service_probes')::int, 0) >= $5 THEN $5::int \
                        WHEN COALESCE((scan_capabilities->>'max_supported_service_probes')::int, 0) >= $6 THEN $6::int \
                        ELSE 8 END)) \
         FROM scanner_info WHERE scanner_id = $1 AND deleted_at IS NULL \
         ON CONFLICT (scanner_id) DO NOTHING;",
            &[
                &scanner_id,
                &document,
                &supported_budget,
                &PREVIOUS_SERVICE_PROBE_BUDGET,
                &LEGACY_SERVICE_PROBE_BUDGETS[0],
                &LEGACY_SERVICE_PROBE_BUDGETS[1],
            ],
        )
        .await?;
    client.execute(
        "INSERT INTO scanner_runtime_configuration_revision (scanner_id, revision, schema_version, document, change_reason) \
         SELECT scanner_id, revision, schema_version, document, 'initial defaults' FROM scanner_runtime_configuration \
         WHERE scanner_id = $1 ON CONFLICT (scanner_id, revision) DO NOTHING;",
        &[&scanner_id],
    ).await?;
    // Only a pristine initial revision is distinguishable from a saved opt-out.
    // Update the effective configuration and its history in the same statement.
    client
        .execute(
            "WITH upgraded AS (
                 UPDATE scanner_runtime_configuration AS current_config
                 SET document = jsonb_set(current_config.document, '{service_detection,jarm,enabled}', 'true'),
                     revision = current_config.revision + 1, updated_at = NOW()
                 FROM scanner_runtime_configuration_revision AS initial
                 WHERE current_config.scanner_id = $1
                   AND current_config.revision = 1 AND current_config.updated_by_user_id IS NULL
                   AND current_config.document #> '{service_detection,jarm,enabled}' = 'false'::jsonb
                   AND initial.scanner_id = current_config.scanner_id
                   AND initial.revision = 1 AND initial.changed_by_user_id IS NULL
                   AND initial.change_reason = 'initial defaults'
                   AND initial.document = current_config.document
                 RETURNING current_config.scanner_id, current_config.revision,
                           current_config.schema_version, current_config.document
             )
             INSERT INTO scanner_runtime_configuration_revision
                 (scanner_id, revision, schema_version, document, change_reason)
             SELECT scanner_id, revision, schema_version, document, 'enable JARM for initial defaults'
             FROM upgraded;",
            &[&scanner_id],
        )
        .await?;
    client.execute(
        "WITH budgets AS (
             SELECT c.scanner_id, c.revision,
                    CASE
                        WHEN COALESCE((s.scan_capabilities->>'max_supported_service_probes')::int, 0) >= $2 THEN $2::int
                        WHEN COALESCE((s.scan_capabilities->>'max_supported_service_probes')::int, 0) >= $3 THEN $3::int
                        WHEN COALESCE((s.scan_capabilities->>'max_supported_service_probes')::int, 0) >= $4 THEN $4::int
                        WHEN COALESCE((s.scan_capabilities->>'max_supported_service_probes')::int, 0) >= $5 THEN $5::int
                        ELSE 8 END AS supported_budget,
                    (c.document #>> '{service_detection,max_probes_per_endpoint}')::int AS current_budget,
                    c.document #> '{service_detection,target_timeout_seconds}' = '15'::jsonb AS shorten_timeout
             FROM scanner_runtime_configuration c
             JOIN scanner_info s USING (scanner_id)
             JOIN scanner_runtime_configuration_revision r USING (scanner_id, revision)
             WHERE c.scanner_id = $1 AND c.updated_by_user_id IS NULL AND r.changed_by_user_id IS NULL
               AND r.document = c.document
               AND r.change_reason IN ('initial defaults', 'enable JARM for initial defaults', 'update service detection defaults')
         ), defaults AS (
             SELECT *, current_budget IN (8, $3, $4, $5) AND current_budget < supported_budget AS raise_budget FROM budgets
         ), upgraded AS (
             UPDATE scanner_runtime_configuration c SET
               document = jsonb_set(jsonb_set(c.document, '{service_detection,max_probes_per_endpoint}',
                 CASE WHEN d.raise_budget THEN to_jsonb(d.supported_budget) ELSE c.document #> '{service_detection,max_probes_per_endpoint}' END),
                 '{service_detection,target_timeout_seconds}',
                 CASE WHEN d.shorten_timeout THEN '10'::jsonb ELSE c.document #> '{service_detection,target_timeout_seconds}' END),
               revision = c.revision + 1, updated_at = NOW()
             FROM defaults d WHERE c.scanner_id = d.scanner_id AND c.revision = d.revision
               AND (d.raise_budget OR d.shorten_timeout)
             RETURNING c.scanner_id, c.revision, c.schema_version, c.document
         ) INSERT INTO scanner_runtime_configuration_revision
           (scanner_id, revision, schema_version, document, change_reason)
         SELECT scanner_id, revision, schema_version, document, 'update service detection defaults' FROM upgraded;",
        &[&scanner_id, &supported_budget, &PREVIOUS_SERVICE_PROBE_BUDGET, &LEGACY_SERVICE_PROBE_BUDGETS[0], &LEGACY_SERVICE_PROBE_BUDGETS[1]],
    ).await?;
    let default_c2_probe = serde_json::to_value(C2ProbeRuntimeConfig::default())
        .expect("default c2_probe configuration must serialize");
    client
        .execute(
            "WITH upgraded AS (
                 UPDATE scanner_runtime_configuration c
                 SET document = jsonb_set(c.document, '{service_detection,c2_probe}', $2::jsonb, TRUE),
                     revision = c.revision + 1, updated_at = NOW()
                 WHERE c.scanner_id = $1
                   AND c.document #> '{service_detection,c2_probe}' IS NULL
                 RETURNING c.scanner_id, c.revision, c.schema_version, c.document
             )
             INSERT INTO scanner_runtime_configuration_revision
                 (scanner_id, revision, schema_version, document, change_reason)
             SELECT scanner_id, revision, schema_version, document, 'backfill c2_probe defaults'
             FROM upgraded;",
            &[&scanner_id, &default_c2_probe],
        )
        .await?;
    Ok(())
}

fn supported_service_probe_budget(max_supported_service_probes: u16) -> i32 {
    let probes = i32::from(max_supported_service_probes);
    if probes >= MAX_SERVICE_PROBES as i32 {
        MAX_SERVICE_PROBES as i32
    } else if probes >= PREVIOUS_SERVICE_PROBE_BUDGET {
        PREVIOUS_SERVICE_PROBE_BUDGET
    } else if let Some(&legacy) = LEGACY_SERVICE_PROBE_BUDGETS
        .iter()
        .find(|&&budget| probes >= budget)
    {
        legacy
    } else {
        8
    }
}

fn needs_configuration_upgrade(
    revision: i64,
    updated_by_user_id: Option<i32>,
    current_budget: Option<i32>,
    jarm_off: bool,
    shorten_timeout: bool,
    missing_c2_probe: bool,
    max_supported_service_probes: u16,
) -> bool {
    if missing_c2_probe {
        return true;
    }
    if updated_by_user_id.is_some() {
        return false;
    }
    if revision == 1 && jarm_off {
        return true;
    }
    if shorten_timeout {
        return true;
    }
    let supported_budget = supported_service_probe_budget(max_supported_service_probes);
    current_budget.is_some_and(|budget| {
        (budget == 8
            || budget == PREVIOUS_SERVICE_PROBE_BUDGET
            || LEGACY_SERVICE_PROBE_BUDGETS.contains(&budget))
            && budget < supported_budget
    })
}

/// 心跳热路径读取配置通知：常规场景仅执行 1 次主键只读查询，避免在持有 `scanner_info`
/// 行锁期间执行 `ensure_configuration` 的多次写 DML 和整份 JSON 反序列化校验。
pub async fn load_configuration_notice<C>(
    client: &C,
    scanner_id: &str,
    supported_schema_versions: &[i32],
    applied_revision: Option<i64>,
    max_supported_service_probes: u16,
) -> Result<Option<ScannerConfigurationNotice>, Box<dyn std::error::Error + Send + Sync>>
where
    C: GenericClient,
{
    let row = client
        .query_opt(
            "SELECT revision, schema_version, updated_by_user_id, \
                    (document #>> '{service_detection,max_probes_per_endpoint}')::int AS current_budget, \
                    (document #> '{service_detection,jarm,enabled}' = 'false'::jsonb) AS jarm_off, \
                    (document #> '{service_detection,target_timeout_seconds}' = '15'::jsonb) AS shorten_timeout, \
                    (document #> '{service_detection,c2_probe}' IS NULL) AS missing_c2_probe \
             FROM scanner_runtime_configuration WHERE scanner_id = $1;",
            &[&scanner_id],
        )
        .await?;

    let (revision, schema_version) = match row {
        Some(row)
            if !needs_configuration_upgrade(
                row.get("revision"),
                row.get("updated_by_user_id"),
                row.get("current_budget"),
                row.get::<_, Option<bool>>("jarm_off").unwrap_or(false),
                row.get::<_, Option<bool>>("shorten_timeout")
                    .unwrap_or(false),
                row.get::<_, Option<bool>>("missing_c2_probe")
                    .unwrap_or(false),
                max_supported_service_probes,
            ) =>
        {
            (
                row.get::<_, i64>("revision"),
                row.get::<_, i32>("schema_version"),
            )
        }
        _ => {
            ensure_configuration(client, scanner_id).await?;
            let Some(row) = client
                .query_opt(
                    "SELECT revision, schema_version FROM scanner_runtime_configuration WHERE scanner_id = $1;",
                    &[&scanner_id],
                )
                .await?
            else {
                return Ok(None);
            };
            (
                row.get::<_, i64>("revision"),
                row.get::<_, i32>("schema_version"),
            )
        }
    };

    if supported_schema_versions.contains(&schema_version) && applied_revision != Some(revision) {
        Ok(Some(ScannerConfigurationNotice {
            revision,
            schema_version,
        }))
    } else {
        Ok(None)
    }
}

pub async fn load_configuration<C>(
    client: &C,
    scanner_id: &str,
) -> Result<Option<ScannerConfigurationEnvelope>, Box<dyn std::error::Error + Send + Sync>>
where
    C: GenericClient + Sync,
{
    ensure_configuration(client, scanner_id).await?;
    let row = client.query_opt(
        "SELECT revision, schema_version, document FROM scanner_runtime_configuration WHERE scanner_id = $1;",
        &[&scanner_id],
    ).await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let document: Value = row.get("document");
    let document: ScannerRuntimeConfig = serde_json::from_value(document)?;
    document.validate()?;
    Ok(Some(ScannerConfigurationEnvelope {
        revision: row.get("revision"),
        schema_version: row.get("schema_version"),
        document,
    }))
}

#[get("/api/scanner/{scanner_id}/configuration")]
pub async fn get_scanner_configuration(
    req: HttpRequest,
    pool: web::Data<Pool>,
    scanner_id: web::Path<Uuid>,
    user: UserBaseI,
) -> impl Responder {
    if user.role != 1 {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以查看扫描器配置"}));
    }
    let scanner_id = scanner_id.into_inner().to_string();
    let client = match pool.get().await {
        Ok(value) => value,
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerConfigurationPoolError",
                "acquire_connection",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    match load_configuration(&client, &scanner_id).await {
        Ok(Some(configuration)) => {
            let status = client.query_one(
                "SELECT name, applied_config_revision, config_status, config_error, config_reported_at, local_config_check FROM scanner_info WHERE scanner_id = $1;",
                &[&scanner_id],
            ).await;
            match status {
                Ok(row) => HttpResponse::Ok().json(json!({"success": true, "data": {
                    "scanner_id": scanner_id,
                    "scanner_name": row.get::<_, Option<String>>("name"),
                    "revision": configuration.revision,
                    "schema_version": configuration.schema_version,
                    "document": configuration.document,
                    "applied_revision": row.get::<_, Option<i64>>("applied_config_revision"),
                    "status": row.get::<_, Option<String>>("config_status"),
                    "error": row.get::<_, Option<String>>("config_error"),
                    "reported_at": row.get::<_, Option<chrono::DateTime<chrono::Utc>>>("config_reported_at"),
                    "local_config_check": row.get::<_, Option<Value>>("local_config_check"),
                }})),
                Err(error) => {
                    error_logs_error(&req, "ScannerConfigurationStatusError", "load_status", &error);
                    HttpResponse::InternalServerError().finish()
                }
            }
        }
        Ok(None) => {
            HttpResponse::NotFound().json(json!({"success": false, "message": "scanner not found"}))
        }
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerConfigurationLoadError",
                "load_configuration",
                error.as_ref(),
            );
            HttpResponse::InternalServerError().finish()
        }
    }
}

#[put("/api/scanner/{scanner_id}/configuration")]
pub async fn update_scanner_configuration(
    req: HttpRequest,
    pool: web::Data<Pool>,
    scanner_id: web::Path<Uuid>,
    body: web::Json<UpdateScannerConfiguration>,
    user: UserBaseI,
) -> impl Responder {
    if user.role != 1 {
        return HttpResponse::Forbidden().finish();
    }
    if let Err(message) = body.document.validate() {
        return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
    }
    if body.change_reason.chars().count() > 500 {
        return HttpResponse::BadRequest().json(
            json!({"success": false, "message": "changeReason must contain at most 500 characters"}),
        );
    }
    let scanner_id = scanner_id.into_inner().to_string();
    let document = match serde_json::to_value(&body.document) {
        Ok(value) => value,
        Err(_) => return HttpResponse::BadRequest().finish(),
    };
    let mut client = match pool.get().await {
        Ok(value) => value,
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerConfigurationPoolError",
                "acquire_connection",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let transaction = match client.transaction().await {
        Ok(value) => value,
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerConfigurationTransactionError",
                "begin_transaction",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    if let Err(error) = ensure_configuration(&transaction, &scanner_id).await {
        error_logs_error(
            &req,
            "ScannerConfigurationEnsureError",
            "ensure_configuration",
            &error,
        );
        return HttpResponse::InternalServerError().finish();
    }
    let updated = transaction.query_opt(
        "UPDATE scanner_runtime_configuration SET document = $1, revision = revision + 1, schema_version = $2, \
         updated_at = NOW(), updated_by_user_id = $3 WHERE scanner_id = $4 AND revision = $5 \
         RETURNING revision;",
        &[&document, &SCHEMA_VERSION, &user.id, &scanner_id, &body.expected_revision],
    ).await;
    let revision = match updated {
        Ok(Some(row)) => row.get::<_, i64>("revision"),
        Ok(None) => {
            return HttpResponse::Conflict()
                .json(json!({"success": false, "message": "configuration revision conflict"}));
        }
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerConfigurationUpdateError",
                "update_configuration",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    if let Err(error) = transaction.execute(
        "INSERT INTO scanner_runtime_configuration_revision (scanner_id, revision, schema_version, document, changed_by_user_id, change_reason) VALUES ($1, $2, $3, $4, $5, $6);",
        &[&scanner_id, &revision, &SCHEMA_VERSION, &document, &user.id, &body.change_reason.trim()],
    ).await {
        error_logs_error(&req, "ScannerConfigurationHistoryError", "write_history", &error);
        return HttpResponse::InternalServerError().finish();
    }
    let mut event = AuditEvent::user("scanner", "scanner.configuration.update", "success", &user)
        .resource("scanner", &scanner_id);
    event.changes = Some(json!({"revision": revision, "change_reason": body.change_reason.trim()}));
    event.response_status = Some(200);
    if let Err(error) = write_audit(&transaction, &AuditContext::from_request(&req), &event).await {
        error_logs_error(
            &req,
            "ScannerConfigurationAuditError",
            "write_configuration_audit",
            &error,
        );
        return HttpResponse::InternalServerError().finish();
    }
    if let Err(error) = transaction.commit().await {
        error_logs_error(
            &req,
            "ScannerConfigurationCommitError",
            "commit_configuration_update",
            &error,
        );
        return HttpResponse::InternalServerError().finish();
    }
    HttpResponse::Ok().json(json!({"success": true, "data": {
        "scanner_id": scanner_id,
        "revision": revision,
        "schema_version": SCHEMA_VERSION,
        "document": body.document,
    }}))
}

#[get("/api/scanner/runtime-config")]
pub async fn get_runtime_scanner_configuration(
    req: HttpRequest,
    pool: web::Data<Pool>,
    security: web::Data<SecurityConfig>,
    query: web::Query<RuntimeConfigurationQuery>,
) -> impl Responder {
    let Some(token) = req
        .headers()
        .get("Authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return HttpResponse::Unauthorized().body("missing scanner token");
    };
    match validate_scanner_credentials(
        pool.get_ref(),
        query.scannerid,
        token,
        &security.scanner_token_pepper,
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
                "ScannerRuntimeCredentialError",
                "validate_scanner_credentials",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    }
    let client = match pool.get().await {
        Ok(value) => value,
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerRuntimePoolError",
                "acquire_scanner_configuration_connection",
                &error,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    match load_configuration(&client, &query.scannerid.to_string()).await {
        Ok(Some(configuration)) => {
            HttpResponse::Ok().json(json!({"success": true, "data": configuration}))
        }
        Ok(None) => HttpResponse::NotFound().finish(),
        Err(error) => {
            error_logs_error(
                &req,
                "ScannerRuntimeConfigurationError",
                "load_configuration",
                error.as_ref(),
            );
            HttpResponse::InternalServerError().finish()
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn old_configuration_documents_use_service_runtime_defaults() {
        let mut value = serde_json::to_value(super::ScannerRuntimeConfig::default()).unwrap();
        let service = value["service_detection"].as_object_mut().unwrap();
        service.remove("batch_endpoints");
        service.remove("idle_timeout_seconds");
        service.remove("max_runtime_seconds");
        let config: super::ScannerRuntimeConfig = serde_json::from_value(value).unwrap();
        config.validate().unwrap();
        assert_eq!(config.service_detection.batch_endpoints, 512);
        assert_eq!(config.service_detection.idle_timeout_seconds, 120);
        assert_eq!(config.service_detection.max_runtime_seconds, 1800);
    }

    use super::*;

    #[test]
    fn defaults_are_valid() {
        let config = ScannerRuntimeConfig::default();
        config.validate().unwrap();
        assert_eq!(config.masscan.rate, 10_000);
    }

    #[test]
    fn old_documents_without_web_content_use_enabled_defaults() {
        let mut value = serde_json::to_value(ScannerRuntimeConfig::default()).unwrap();
        value["service_detection"]
            .as_object_mut()
            .unwrap()
            .remove("web_content");
        let config: ScannerRuntimeConfig = serde_json::from_value(value).unwrap();
        config.validate().unwrap();
        assert!(config.service_detection.web_content.enabled);
        assert_eq!(
            config.service_detection.web_content.max_favicon_bytes,
            65_536
        );
        assert_eq!(config.service_detection.web_content.max_js_files, 10);
    }

    #[test]
    fn rejects_out_of_range_web_content_bounds() {
        let mut config = ScannerRuntimeConfig::default();
        config.service_detection.web_content.concurrency = 0;
        assert!(config.validate().is_err());
        config.service_detection.web_content.concurrency = 16;
        config.service_detection.web_content.max_favicon_bytes = 2_000_000;
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_excessive_probe_budget() {
        let mut config = ScannerRuntimeConfig::default();
        config.service_detection.max_probes_per_endpoint = super::MAX_SERVICE_PROBES + 1;
        assert!(config.validate().is_err());
    }
}

#[cfg(test)]
mod jarm_tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn stored_jarm_migration_changes_only_untouched_initial_defaults() {
        let config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse::<tokio_postgres::Config>()
            .unwrap();
        let pool = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
            config,
            tokio_postgres::NoTls,
        ))
        .max_size(1)
        .build()
        .unwrap();
        let client = pool.get().await.unwrap();
        client
            .batch_execute(
                "CREATE TEMP TABLE scanner_info (scanner_id text PRIMARY KEY, deleted_at timestamptz, scan_capabilities jsonb DEFAULT '{}');
                 CREATE TEMP TABLE scanner_runtime_configuration (
                     scanner_id text PRIMARY KEY, document jsonb NOT NULL, revision bigint DEFAULT 1,
                     schema_version int DEFAULT 1, updated_by_user_id int, updated_at timestamptz DEFAULT NOW()
                 );
                 CREATE TEMP TABLE scanner_runtime_configuration_revision (
                     scanner_id text, document jsonb NOT NULL, revision bigint, schema_version int,
                     changed_by_user_id int, change_reason text, PRIMARY KEY(scanner_id, revision)
                 );
                 INSERT INTO scanner_info(scanner_id) VALUES ('initial'), ('opted-out'), ('new'), ('fallback');",
            )
            .await
            .unwrap();
        let mut config = serde_json::to_value(ScannerRuntimeConfig::default()).unwrap();
        config["service_detection"]["jarm"]["enabled"] = Value::Bool(false);
        client.execute(
            "INSERT INTO scanner_runtime_configuration(scanner_id, document, revision, updated_by_user_id)
             VALUES ('initial', $1, 1, NULL), ('opted-out', $1, 2, 9);", &[&config]
        ).await.unwrap();
        client
            .execute(
                "INSERT INTO scanner_runtime_configuration_revision
             (scanner_id, document, revision, schema_version, changed_by_user_id, change_reason)
             VALUES ('initial', $1, 1, 1, NULL, 'initial defaults'),
                    ('opted-out', $1, 1, 1, NULL, 'initial defaults'),
                    ('opted-out', $1, 2, 1, 9, 'disabled by operator');",
                &[&config],
            )
            .await
            .unwrap();

        let initial = load_configuration(&client, "initial")
            .await
            .unwrap()
            .unwrap();
        assert!(initial.document.service_detection.jarm.enabled);
        assert_eq!(initial.revision, 2);
        let observed = load_configuration(&client, "initial")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed.revision, initial.revision);
        let reason: String = client
            .query_one(
                "SELECT change_reason FROM scanner_runtime_configuration_revision
             WHERE scanner_id = 'initial' AND revision = 2",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(reason, "enable JARM for initial defaults");
        let opted_out = load_configuration(&client, "opted-out")
            .await
            .unwrap()
            .unwrap();
        assert!(!opted_out.document.service_detection.jarm.enabled);
        assert_eq!(opted_out.revision, 2);
        let fresh = load_configuration(&client, "new").await.unwrap().unwrap();
        assert!(fresh.document.service_detection.jarm.enabled);
        assert_eq!(fresh.revision, 1);
        assert_eq!(fresh.document.service_detection.max_probes_per_endpoint, 8);
        assert_eq!(fresh.document.service_detection.target_timeout_seconds, 10);

        let mut previous = serde_json::to_value(ScannerRuntimeConfig::default()).unwrap();
        previous["service_detection"]["max_probes_per_endpoint"] = json!(8);
        previous["service_detection"]["target_timeout_seconds"] = json!(15);
        client.execute("INSERT INTO scanner_runtime_configuration(scanner_id, document) VALUES ('fallback', $1)", &[&previous]).await.unwrap();
        let legacy = load_configuration(&client, "fallback")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(legacy.document.service_detection.max_probes_per_endpoint, 8);
        assert_eq!(legacy.document.service_detection.target_timeout_seconds, 10);
        client
            .execute(
                "UPDATE scanner_info SET scan_capabilities = $1 WHERE scanner_id = 'fallback'",
                &[&json!({"max_supported_service_probes":MAX_SERVICE_PROBES})],
            )
            .await
            .unwrap();
        let upgraded = load_configuration(&client, "fallback")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            upgraded.document.service_detection.max_probes_per_endpoint,
            MAX_SERVICE_PROBES
        );
        assert_eq!(
            upgraded.document.service_detection.target_timeout_seconds,
            10
        );
        let observed = load_configuration(&client, "fallback")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed.revision, upgraded.revision);
    }

    #[test]
    fn web_request_round_trips_jarm_bounds_and_expected_revision() {
        let mut document = serde_json::to_value(ScannerRuntimeConfig::default()).unwrap();
        document["service_detection"]["jarm"] = json!({"enabled":true,"concurrency":8,"probe_timeout_seconds":5,"max_stage_seconds":90});
        let request: UpdateScannerConfiguration = serde_json::from_value(json!({"expectedRevision":7,"document":document,"changeReason":"controlled collection"})).unwrap();
        assert_eq!(request.expected_revision, 7);
        request.document.validate().unwrap();
        let result = serde_json::to_value(request.document).unwrap();
        assert_eq!(
            result["service_detection"]["jarm"],
            document["service_detection"]["jarm"]
        );
        assert_eq!(
            result["service_detection"]["web_content"],
            document["service_detection"]["web_content"]
        );
    }
    #[test]
    fn legacy_documents_use_jarm_defaults_and_bounds_are_validated() {
        let mut document = serde_json::to_value(ScannerRuntimeConfig::default()).unwrap();
        document["service_detection"]
            .as_object_mut()
            .unwrap()
            .remove("jarm");
        let mut config: ScannerRuntimeConfig = serde_json::from_value(document).unwrap();
        assert!(config.service_detection.jarm.enabled);
        config.validate().unwrap();
        config.service_detection.jarm.concurrency = 0;
        assert!(config.validate().is_err());
        config.service_detection.jarm.concurrency = 4;
        config.service_detection.jarm.probe_timeout_seconds = 31;
        assert!(config.validate().is_err());
        config.service_detection.jarm.probe_timeout_seconds = 3;
        config.service_detection.jarm.max_stage_seconds = 3601;
        assert!(config.validate().is_err());
    }

    #[test]
    fn heartbeat_config_fast_path_skips_upgrade_for_current_and_user_edited_configs() {
        let max_probes_u16 = MAX_SERVICE_PROBES as u16;
        let max_probes = MAX_SERVICE_PROBES as i32;
        // Already up-to-date default config: fast path (no DML upgrade needed).
        assert!(!needs_configuration_upgrade(
            2,
            None,
            Some(max_probes),
            false,
            false,
            false,
            max_probes_u16
        ));
        // User-edited config with c2_probe already present: never auto-upgraded even with old values.
        assert!(!needs_configuration_upgrade(
            1,
            Some(1),
            Some(8),
            true,
            true,
            false,
            max_probes_u16
        ));
        // Any legacy row missing c2_probe triggers safe backfill upgrade.
        assert!(needs_configuration_upgrade(
            3,
            Some(1),
            Some(max_probes),
            false,
            false,
            true,
            max_probes_u16
        ));
        // Pristine revision 1 with JARM disabled: needs upgrade.
        assert!(needs_configuration_upgrade(
            1,
            None,
            Some(max_probes),
            true,
            false,
            false,
            max_probes_u16
        ));
        // Old target timeout 15s: needs upgrade.
        assert!(needs_configuration_upgrade(
            2,
            None,
            Some(max_probes),
            false,
            true,
            false,
            max_probes_u16
        ));
        // Legacy probe budget when scanner supports higher budget: needs upgrade.
        assert!(needs_configuration_upgrade(
            2,
            None,
            Some(8),
            false,
            false,
            false,
            max_probes_u16
        ));
        assert!(needs_configuration_upgrade(
            2,
            None,
            Some(PREVIOUS_SERVICE_PROBE_BUDGET),
            false,
            false,
            false,
            max_probes_u16
        ));
        // Legacy scanner only supporting 8 probes: already at budget, fast path.
        assert!(!needs_configuration_upgrade(
            2,
            None,
            Some(8),
            false,
            false,
            false,
            8
        ));
    }

    #[test]
    fn c2_probe_validation_rejects_duplicates_and_gate_guards_null_and_disabled() {
        let mut cfg = C2ProbeRuntimeConfig::default();
        cfg.probes = vec!["havoc_ws".into(), "havoc_ws".into()];
        assert!(cfg.validate().is_err());

        let gate = required_stage_engine_gate("s", "$1::jsonb");
        assert!(gate.contains("jsonb_typeof(s.scan_capabilities->'c2_active_probes') = 'array'"));
        assert!(gate.contains("'{service_detection,c2_probe,enabled}'"));
    }
}

//! scan_control / creation domain implementation, migrated from the library root.

use deadpool_postgres::GenericClient;
use ipnet::{AddrParseError, IpNet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::target::{TargetIP, check_port, parsing_target};
use crate::{admin, audit};

pub(crate) const UDP_RANGE_PLAN_VERSION: u16 = 4;

/// Default task port set when the caller leaves ports empty: the low 11000
/// ports plus well-known service ports above that range.
pub const DEFAULT_SCAN_PORTS: &str = "1-11000,11211,20000,27017,47808,11210,11300,11371,12174,13720,13721,16379,16992,16993,17185,19071,26379,27018,27019,28015,29015,34962-34964,37777,44818,50000,50090,51413,51820,60010,60030,61613,61616,62078,64738";
/// Historical full-port default; existing tasks keep it and stay reusable.
pub const LEGACY_FULL_SCAN_PORTS: &str = "1-65535";
pub(crate) const UDP_INVENTORY_SERVICES: [&str; 20] = [
    "dns_udp",
    "enip_udp",
    "bacnet",
    "ntp",
    "stun",
    "snmp",
    "coap",
    "rpcbind_udp",
    "sql_browser",
    "http3",
    "quic",
    "dtls",
    "tftp",
    "nbns",
    "sip",
    "memcached_udp",
    "ike",
    "ipmi",
    "cldap",
    "l2tp",
];
pub(crate) const TCP_INVENTORY_ONLY_SERVICES: [&str; 19] = [
    "ldap",
    "ldaps",
    "amqp",
    "amqps",
    "mssql",
    "rpcbind",
    "elasticsearch_transport",
    "nats",
    "socks5",
    "rtsp",
    "kafka",
    "cassandra",
    "clickhouse_native",
    "rsync",
    "zookeeper",
    "oracle_tns",
    "kerberos",
    "pptp",
    "iec104",
];
const DEFAULT_UDP_SERVICES: [&str; 20] = UDP_INVENTORY_SERVICES;

/// Expands a comma-separated port expression (`80,443,8000-8010`) into a set.
/// Returns `None` for malformed segments so callers can fail closed.
pub(crate) fn expand_port_set(expression: &str) -> Option<std::collections::BTreeSet<u16>> {
    let mut ports = std::collections::BTreeSet::new();
    for segment in expression.split(',') {
        let segment = segment.trim();
        let (start, end) = match segment.split_once('-') {
            Some((start, end)) => (start.parse::<u16>().ok()?, end.parse::<u16>().ok()?),
            None => {
                let value = segment.parse::<u16>().ok()?;
                (value, value)
            }
        };
        if start == 0 || start > end {
            return None;
        }
        ports.extend(start..=end);
    }
    Some(ports)
}

/// Whether the default task port set covers every port in `expression`.
/// Search freshness may only reuse a default-port task when it actually
/// scanned the configured `automatic_target.common_ports`; a customized
/// common_ports reaching outside the default set must not be treated as
/// covered. The default set is expanded once and cached.
pub fn default_scan_ports_cover(expression: &str) -> bool {
    static DEFAULT_SET: std::sync::OnceLock<std::collections::BTreeSet<u16>> =
        std::sync::OnceLock::new();
    let Some(inner) = expand_port_set(expression) else {
        return false;
    };
    let outer = DEFAULT_SET.get_or_init(|| {
        expand_port_set(DEFAULT_SCAN_PORTS).expect("DEFAULT_SCAN_PORTS is a valid port set")
    });
    inner.is_subset(outer)
}

/// 该结构体用于接收用户创建任务时的数据
/// 仅有三个参数
#[derive(Deserialize)]
pub struct CreateTask {
    pub ip: String,
    pub port: String,
    pub level: i8,
    pub remark: Option<String>,
    #[serde(default = "default_dispatch_mode")]
    pub dispatch_mode: String,
    #[serde(default)]
    pub scanner_ids: Vec<Uuid>,
    #[serde(default)]
    pub scan_profile: Option<String>,
    #[serde(default)]
    pub required_services: Vec<String>,
    #[serde(default)]
    pub inventory: Option<TransportInventory>,
    #[serde(default)]
    pub service_probe_options: ServiceProbeOptions,
    /// Per-task override of the web content enrichment switch (favicon / JS /
    /// landing body). None keeps the scanner runtime configuration default.
    #[serde(default)]
    pub web_content_enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportInventory {
    #[serde(default)]
    pub tcp_services: Vec<String>,
    pub udp: Option<UdpInventory>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UdpInventory {
    pub ports: String,
    pub services: Vec<String>,
    #[serde(default = "skip_open_tcp")]
    pub skip_open_tcp: bool,
}

fn skip_open_tcp() -> bool {
    true
}

pub(crate) const TCP_PROBES: [&str; 50] = [
    "modbus",
    "enip",
    "s7",
    "opcua",
    "dns",
    "vnc",
    "dot",
    "doh",
    "banner",
    "tls",
    "http",
    "https",
    "ssh",
    "ftp",
    "telnet",
    "smtp",
    "pop3",
    "imap",
    "redis",
    "mysql",
    "postgres",
    "mongodb",
    "mqtt",
    "mqtts",
    "smb",
    "rdp",
    "memcached",
    "smtps",
    "ftps",
    "pop3s",
    "imaps",
    "mssql",
    "rpcbind",
    "ldap",
    "ldaps",
    "amqp",
    "amqps",
    "elasticsearch_transport",
    "nats",
    "socks5",
    "rtsp",
    "kafka",
    "cassandra",
    "clickhouse_native",
    "rsync",
    "zookeeper",
    "oracle_tns",
    "kerberos",
    "pptp",
    "iec104",
];

impl TransportInventory {
    pub fn build_plan(
        &self,
        profile: &str,
        required_services: &[String],
        options: &ServiceProbeOptions,
        targets: &[String],
    ) -> Result<Value, &'static str> {
        if !matches!(profile, "service_inventory" | "full_scan")
            || !required_services.is_empty()
            || (self.tcp_services.is_empty() && self.udp.is_none())
            || self.tcp_services.len() > TCP_PROBES.len()
            || self
                .tcp_services
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != self.tcp_services.len()
            || self
                .tcp_services
                .iter()
                .any(|name| !TCP_PROBES.contains(&name.as_str()))
        {
            return Err("invalid transport inventory");
        }
        let mut plan = build_service_scan_plan_with_options(profile, &[], options)?;
        plan["version"] = serde_json::json!(3);
        plan["tcp_services"] = serde_json::json!(self.tcp_services);
        if let Some(udp) = &self.udp {
            validate_udp_targets("udp_inventory", targets, &udp.ports)?;
            if udp.services.is_empty() {
                return Err("select at least one UDP service");
            }
            let udp_plan = build_service_scan_plan("udp_inventory", &udp.services)?;
            plan["version"] = serde_json::json!(UDP_RANGE_PLAN_VERSION);
            plan["required_services"] = udp_plan["required_services"].clone();
            plan["udp_inventory"] = serde_json::json!({
                "ports": udp.ports,
                "skip_open_tcp": udp.skip_open_tcp,
            });
        }
        Ok(plan)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceProbeOptions {
    pub modbus_unit_id: Option<u8>,
    pub s7_tsap: Option<u16>,
    pub mqtt_version: Option<u8>,
    pub server_name: Option<String>,
    pub doh_path: Option<String>,
    pub tls_ca_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c2_active_probe: Option<bool>,
}
impl ServiceProbeOptions {
    pub fn normalized(&self) -> Self {
        let mut out = self.clone();
        out.server_name = out.server_name.as_deref().and_then(|s| {
            let trimmed = s.trim().trim_end_matches('.').to_ascii_lowercase();
            (!trimmed.is_empty()).then_some(trimmed)
        });
        out
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.mqtt_version.is_some_and(|v| !matches!(v, 4 | 5)) {
            return Err("MQTT protocol version must be 4 (3.1.1) or 5");
        }
        if self.server_name.as_ref().is_some_and(|s| {
            s.is_empty()
                || s.len() > 253
                || !s.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }) {
            return Err("invalid probe server name");
        }
        if self.doh_path.as_ref().is_some_and(|s| {
            s.len() > 256
                || !s.starts_with('/')
                || s.starts_with("//")
                || s.bytes()
                    .any(|b| b.is_ascii_control() || matches!(b, b'?' | b'#' | b' '))
        }) {
            return Err("invalid DNS-over-HTTPS path");
        }
        if self.tls_ca_pem.as_ref().is_some_and(|s| {
            s.is_empty()
                || s.len() > 65536
                || !s.contains("-----BEGIN CERTIFICATE-----")
                || s.contains("PRIVATE KEY")
        }) {
            return Err("invalid probe CA certificate");
        }
        Ok(())
    }
}
pub fn build_service_scan_plan_with_options(
    profile: &str,
    services: &[String],
    options: &ServiceProbeOptions,
) -> Result<Value, &'static str> {
    let options = options.normalized();
    options.validate()?;
    let automatic_tcp = services.is_empty()
        && matches!(
            profile,
            "service_inventory" | "vulnerability_scan" | "full_scan"
        );
    let udp_tls = profile == "udp_inventory"
        && (services.is_empty()
            || services
                .iter()
                .any(|service| matches!(service.as_str(), "http3" | "quic" | "dtls")));
    if profile == "udp_inventory" {
        let mut remaining = options.clone();
        if udp_tls {
            remaining.server_name = None;
            remaining.tls_ca_pem = None;
        }
        if remaining != ServiceProbeOptions::default() {
            return Err("UDP inventory accepts TLS options for HTTP/3, QUIC and DTLS");
        }
    }
    if (options.server_name.is_some() || options.tls_ca_pem.is_some())
        && !automatic_tcp
        && !udp_tls
        && !services.iter().any(|s| {
            matches!(
                s.as_str(),
                "dot" | "doh" | "mqtts" | "ldaps" | "amqps" | "elasticsearch_transport"
            )
        })
    {
        return Err("TLS options require an encrypted protocol");
    }
    if options.doh_path.is_some() && !automatic_tcp && !services.iter().any(|s| s == "doh") {
        return Err("DoH path requires DoH selection");
    }
    if options.modbus_unit_id.is_some() && !automatic_tcp && !services.iter().any(|s| s == "modbus")
    {
        return Err("unit ID requires Modbus selection");
    }
    if options.s7_tsap.is_some() && !automatic_tcp && !services.iter().any(|s| s == "s7") {
        return Err("TSAP requires S7 selection");
    }
    if options.mqtt_version.is_some()
        && !automatic_tcp
        && !services
            .iter()
            .any(|s| matches!(s.as_str(), "mqtt" | "mqtts"))
    {
        return Err("MQTT version requires MQTT selection");
    }
    if options.c2_active_probe.is_some()
        && !matches!(
            profile,
            "service_inventory" | "vulnerability_scan" | "full_scan"
        )
    {
        return Err("C2 active probe option requires a TCP service detection profile");
    }
    let mut plan = build_service_scan_plan(profile, services)?;
    if options != ServiceProbeOptions::default() {
        plan["service_probe_options"] = serde_json::json!(options);
    }
    Ok(plan)
}

pub(crate) fn default_dispatch_mode() -> String {
    "automatic".into()
}

pub fn build_scan_plan(profile: &str) -> Result<Value, &'static str> {
    let stages = match profile {
        "legacy" => serde_json::json!([
            {"type": "port_discovery", "required": true},
            {"type": "service_detection", "required": false}
        ]),
        "port_only" => serde_json::json!([
            {"type": "port_discovery", "required": true}
        ]),
        "udp_inventory" => {
            serde_json::json!([{"type":"service_detection","required":true}])
        }
        "service_inventory" => serde_json::json!([
            {"type": "port_discovery", "required": true},
            {"type": "service_detection", "required": true}
        ]),
        "vulnerability_scan" => serde_json::json!([
            {"type": "port_discovery", "required": true},
            {"type": "service_detection", "required": false},
            {"type": "vulnerability_detection", "required": true}
        ]),
        "full_scan" => serde_json::json!([
            {"type": "port_discovery", "required": true},
            {"type": "service_detection", "required": true},
            {"type": "vulnerability_detection", "required": true}
        ]),
        "dns_records" | "dns_enum" | "dns_cdn_probe" => serde_json::json!([
            {"type": "dns_lookup", "required": true}
        ]),
        "dns_ports" => serde_json::json!([
            {"type": "dns_lookup", "required": true},
            {"type": "port_discovery", "required": true}
        ]),
        "dns_full" => serde_json::json!([
            {"type": "dns_lookup", "required": true},
            {"type": "port_discovery", "required": true}
        ]),
        _ => return Err("unsupported scan profile"),
    };
    Ok(serde_json::json!({
        "version": if profile == "udp_inventory" {UDP_RANGE_PLAN_VERSION} else {1},
        "profile": profile,
        "stages": stages,
    }))
}

/// Empty TCP requirements enable automatic detection. UDP plans persist their
/// automatic protocol set so dispatch, recovery and workers share requirements.
pub fn build_service_scan_plan(profile: &str, services: &[String]) -> Result<Value, &'static str> {
    if profile == "udp_inventory" {
        if services.len() > UDP_INVENTORY_SERVICES.len()
            || services
                .iter()
                .any(|service| !UDP_INVENTORY_SERVICES.contains(&service.as_str()))
            || services
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != services.len()
        {
            return Err("unsupported UDP service protocols");
        }
        let mut plan = build_scan_plan(profile)?;
        plan["required_services"] = if services.is_empty() {
            serde_json::json!(DEFAULT_UDP_SERVICES)
        } else {
            serde_json::json!(services)
        };
        return Ok(plan);
    }
    if services.len() > 10 + TCP_INVENTORY_ONLY_SERVICES.len()
        || services.iter().any(|s| {
            !(matches!(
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
            ) || (matches!(profile, "service_inventory" | "full_scan")
                && TCP_INVENTORY_ONLY_SERVICES.contains(&s.as_str())))
        })
        || services
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != services.len()
        || (!services.is_empty()
            && !matches!(
                profile,
                "service_inventory" | "vulnerability_scan" | "full_scan"
            ))
    {
        return Err("unsupported required service protocols or scan profile");
    }
    let mut plan = build_scan_plan(profile)?;
    if !services.is_empty() {
        plan["required_services"] = serde_json::json!(services);
        for stage in plan["stages"].as_array_mut().unwrap() {
            if stage["type"] == "service_detection" {
                stage["required"] = Value::Bool(true);
            }
        }
    }
    Ok(plan)
}

pub(crate) fn validate_tcp_inventory_ports(
    services: &[String],
    ports: &str,
) -> Result<(), &'static str> {
    if services
        .iter()
        .any(|service| TCP_INVENTORY_ONLY_SERVICES.contains(&service.as_str()))
        && !expand_port_set(ports).is_some_and(|ports| (1..=32).contains(&ports.len()))
    {
        return Err("explicit TCP inventory requires 1 to 32 explicit ports");
    }
    Ok(())
}

#[cfg(test)]
mod service_plan_tests {
    use super::*;

    #[test]
    fn mixed_service_inventory_keeps_udp_ports_and_tcp_filter_separate() {
        let input: TransportInventory = serde_json::from_value(serde_json::json!({
            "tcp_services": ["ssh"],
            "udp": {"ports": "53,443", "services": ["dns_udp", "http3"]}
        }))
        .unwrap();
        let targets = ["192.0.2.1".to_owned()];
        let build = |profile, targets: &[String]| {
            input.build_plan(profile, &[], &Default::default(), targets)
        };
        let plan = build("service_inventory", &targets).unwrap();
        assert_eq!(plan["version"], UDP_RANGE_PLAN_VERSION);
        assert_eq!(plan["tcp_services"], serde_json::json!(["ssh"]));
        assert_eq!(
            plan["required_services"],
            serde_json::json!(["dns_udp", "http3"])
        );
        assert_eq!(plan["udp_inventory"]["ports"], "53,443");
        assert_eq!(plan["udp_inventory"]["skip_open_tcp"], true);
        assert!(build("service_inventory", &["192.0.0.0/16".into()]).is_ok());
        let full_plan = build("full_scan", &targets).unwrap();
        assert_eq!(full_plan["version"], UDP_RANGE_PLAN_VERSION);
        assert_eq!(full_plan["stages"].as_array().unwrap().len(), 3);
        assert_eq!(full_plan["stages"][1]["required"], true);
        assert!(build("vulnerability_scan", &targets).is_err());
    }

    #[test]
    fn extended_tcp_inventory_requires_selected_protocols_and_explicit_ports() {
        let services = TCP_INVENTORY_ONLY_SERVICES.map(String::from);
        let options = ServiceProbeOptions {
            server_name: Some("internal.example".into()),
            ..Default::default()
        };
        let plan = build_service_scan_plan_with_options("service_inventory", &services, &options)
            .expect("explicit inventory plan");
        assert_eq!(plan["required_services"], serde_json::json!(services));
        assert_eq!(plan["stages"].as_array().unwrap().len(), 2);
        assert!(build_service_scan_plan("vulnerability_scan", &services).is_err());
        assert!(build_service_scan_plan("udp_inventory", &services).is_err());
        assert!(validate_tcp_inventory_ports(&services, "111,389,636,1433,5671-5672").is_ok());
        for ports in ["", "1-11000", "0"] {
            assert!(validate_tcp_inventory_ports(&services, ports).is_err());
        }
    }
    #[test]
    fn explicit_service_requirements_are_bounded_and_need_a_service_stage() {
        let plan =
            build_service_scan_plan("vulnerability_scan", &["dns".into(), "vnc".into()]).unwrap();
        assert_eq!(plan["required_services"], serde_json::json!(["dns", "vnc"]));
        assert_eq!(plan["stages"][1]["required"], true);
        assert!(build_service_scan_plan("port_only", &["dns".into()]).is_err());
        assert!(build_service_scan_plan("dns_records", &["dns".into()]).is_err());
        assert!(
            build_service_scan_plan("service_inventory", &["unknown-protocol".into()]).is_err()
        );
        assert!(
            build_service_scan_plan("service_inventory", &["dns".into(), "dns".into()]).is_err()
        );
        assert_eq!(
            build_service_scan_plan("port_only", &[]).unwrap(),
            build_scan_plan("port_only").unwrap()
        );
    }
}

/// Profiles valid for IP/CIDR tasks. The authoritative registry lives in
/// [`super::profiles`]; this re-export keeps existing call paths working.
pub use super::profiles::is_ip_scan_profile;

/// Returns the profile selected by the user for display purposes. A domain
/// follow-up request keeps `dns_records` as its executable parent profile and
/// stores the requested IP profile in generation metadata.
pub fn display_scan_profile(stored_profile: &str, generation_metadata: Option<&Value>) -> String {
    generation_metadata
        .and_then(|metadata| metadata.pointer("/dns_follow_up/scan_profile"))
        .and_then(Value::as_str)
        .filter(|profile| is_ip_scan_profile(profile))
        .unwrap_or(stored_profile)
        .to_owned()
}

/// 该结构体用于表示一个任务，该结构体不适合直接接收用户创建任务时的数据
#[derive(Serialize)]
pub struct CreatedTasks {
    pub task_ids: Vec<String>,
    pub task_group_id: Option<Uuid>,
}

pub struct STask<'a> {
    pub task_id: Option<uuid::Uuid>,
    pub task_initiator: &'a str,
    pub ip: Vec<IpNet>,
    // 未提供或非法时默认为 DEFAULT_SCAN_PORTS（低端口段加常用高端口）
    pub port: Option<&'a str>,
    pub start_at: Option<i64>,
    pub end_at: Option<i64>,
    pub remark: Option<&'a str>,
}

impl STask<'_> {
    pub fn address_family(&self) -> Result<&'static str, &'static str> {
        let has_ipv4 = self.ip.iter().any(|target| matches!(target, IpNet::V4(_)));
        let has_ipv6 = self.ip.iter().any(|target| matches!(target, IpNet::V6(_)));
        match (has_ipv4, has_ipv6) {
            (true, false) => Ok("ipv4"),
            (false, true) => Ok("ipv6"),
            (true, true) => Err("同一扫描任务不能混合 IPv4 和 IPv6 目标"),
            (false, false) => Err("扫描目标不能为空"),
        }
    }
}

impl<'a> STask<'a> {
    pub fn new(
        ip: TargetIP,
        initiator: &'a str,
        port: Option<&'a str>,
        remark: Option<&'a str>,
    ) -> Result<Self, AddrParseError> {
        let t_ip = parsing_target(ip)?;

        let t_port = match port {
            Some(p) if check_port(p) => p,
            Some(_) => DEFAULT_SCAN_PORTS,
            None => DEFAULT_SCAN_PORTS,
        };
        Ok(Self {
            task_id: Some(Uuid::now_v7()),
            task_initiator: initiator,
            ip: t_ip,
            port: Some(t_port),
            start_at: None,
            end_at: None,
            remark,
        })
    }

    /// 用于向数据库中添加一条扫描任务条目
    /// 返回一个 Result，当执行成功时返回 OK
    #[allow(clippy::too_many_arguments)]
    pub async fn add(
        &self,
        pool: &deadpool_postgres::Pool,
        level: i32,
        user_id: i32,
        dispatch_mode: &str,
        requested_scanners: &[Option<String>],
        scan_profile: &str,
        scan_plan: &Value,
        user_access_version: Option<i64>,
        audit_context: &audit::AuditContext,
        actor: &admin::UserBaseI,
        maxmind: &crate::maxmind::MaxMindState,
    ) -> Result<CreatedTasks, Box<dyn std::error::Error>> {
        let mut p = pool.get().await?;
        let client = p.transaction().await?;
        let t_id = self
            .task_id
            .map(|task_id| task_id.to_string())
            .ok_or("task_id 为 None")?;

        let address_family = self.address_family()?;
        let sharding_cfg = super::sharding::load_config(&client)
            .await
            .map_err(std::io::Error::other)?;
        let effective_ports = self.port.unwrap_or(DEFAULT_SCAN_PORTS);
        let automatic_single_unassigned = dispatch_mode == "automatic"
            && requested_scanners.len() == 1
            && requested_scanners[0].is_none();
        let whole_plan = if automatic_single_unassigned
            && super::sharding::profile_supports_sharding(scan_profile)
        {
            super::sharding::plan_shards(&self.ip, effective_ports, &sharding_cfg)
        } else {
            super::sharding::ShardPlanOutcome::Single {
                estimated_packets: 0,
            }
        };
        let is_sharded = !matches!(whole_plan, super::sharding::ShardPlanOutcome::Single { .. });
        let groups = if !is_sharded
            && dispatch_mode == "automatic"
            && super::routing::config(&client)
                .await
                .map_err(std::io::Error::other)?
                .enabled
        {
            super::routing::group_targets(&self.ip, |net| {
                super::routing::target_geo(&[net.to_string()], maxmind)
            })
        } else {
            vec![self.ip.clone()]
        };
        crate::access::ensure_scan_batch_authorized(
            &client,
            user_id,
            user_access_version,
            i64::try_from(groups.len())?,
        )
        .await?;
        let group_id = (groups.len() > 1).then(Uuid::now_v7);
        let mut task_ids = Vec::new();
        for (index, group) in groups.iter().enumerate() {
            let public_id = if index == 0 {
                t_id.clone()
            } else {
                Uuid::now_v7().to_string()
            };
            task_ids.push(public_id.clone());
            let targets: Vec<String> = group.iter().map(ToString::to_string).collect();
            let (sharding_mode, shard_total, estimated_packets, shard_plan_json, initial_shards) =
                if is_sharded && index == 0 {
                    match &whole_plan {
                        super::sharding::ShardPlanOutcome::Eager {
                            shards,
                            estimated_packets,
                        } => (
                            "eager",
                            shards.len() as i32,
                            *estimated_packets,
                            None,
                            Some(shards.clone()),
                        ),
                        super::sharding::ShardPlanOutcome::Lazy {
                            plan,
                            initial_shards,
                            estimated_packets,
                        } => (
                            "lazy",
                            plan.total_shards,
                            *estimated_packets,
                            Some(serde_json::to_value(plan)?),
                            Some(initial_shards.clone()),
                        ),
                        super::sharding::ShardPlanOutcome::Single { estimated_packets } => {
                            ("none", 1, *estimated_packets, None, None)
                        }
                    }
                } else {
                    let est = match &whole_plan {
                        super::sharding::ShardPlanOutcome::Single { estimated_packets } => {
                            *estimated_packets
                        }
                        _ => 0,
                    };
                    ("none", 1, est, None, None)
                };
            let task_db_id:i32 = client.query_one(
                "INSERT INTO scan_task (user_id, task_id, task_initiator, task_target, task_port, task_level, remarks, dispatch_mode, address_family, scan_profile, scan_plan, task_group_id, user_access_version, sharding_mode, shard_total, estimated_packets, shard_plan) \
                 VALUES ($1,$2,$3,ARRAY(SELECT inet(unnest($4::text[]))),$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id",
                &[&user_id,&public_id,&self.task_initiator,&targets,&self.port,&level,&self.remark,&dispatch_mode,&address_family,&scan_profile,&scan_plan,&group_id,&user_access_version,&sharding_mode,&shard_total,&estimated_packets,&shard_plan_json]
            ).await?.get("id");
            if let Some(shards) = initial_shards {
                for shard in shards {
                    let seed = super::sharding::deterministic_seed(&public_id, shard.index);
                    client.execute(
                        "INSERT INTO scan_task_execution(execution_id,task_id,execution_kind,shard_index,shard_targets,shard_ports,estimated_packets,masscan_seed) \
                         VALUES($1,$2,'shard',$3,ARRAY(SELECT inet(unnest($4::text[]))),$5,$6,$7)",
                        &[
                            &Uuid::now_v7().to_string(),
                            &task_db_id,
                            &shard.index,
                            &shard.targets,
                            &shard.ports,
                            &shard.estimated_packets,
                            &seed,
                        ],
                    ).await?;
                }
            } else {
                for requested_scanner in requested_scanners {
                    client.execute("INSERT INTO scan_task_execution(execution_id,task_id,requested_scanner_id,estimated_packets) VALUES($1,$2,$3,$4)", &[&Uuid::now_v7().to_string(),&task_db_id,requested_scanner,&estimated_packets]).await?;
                }
            }
            let mut event = audit::AuditEvent::user("task", "task.create", "success", actor)
                .resource("task", public_id);
            event.response_status = Some(200);
            event.metadata = serde_json::json!({"dispatch_mode":dispatch_mode,"scanner_count":requested_scanners.len(),"target_count":group.len(),"scan_profile":scan_profile,"task_group_id":group_id,"group_task_count":groups.len(),"sharding_mode":sharding_mode,"shard_total":shard_total,"estimated_packets":estimated_packets});
            audit::write(&client, audit_context, &event).await?;
        }

        client.commit().await?;
        Ok(CreatedTasks {
            task_ids,
            task_group_id: group_id,
        })
    }
}

pub fn validate_udp_targets(
    profile: &str,
    targets: &[String],
    ports: &str,
) -> Result<(), &'static str> {
    if profile != "udp_inventory" {
        return Ok(());
    }
    if targets.is_empty() {
        return Err("empty UDP targets");
    }
    for target in targets {
        let net = crate::scan_control::target::parse_ip_or_cidr(target)
            .map_err(|_| "invalid UDP IP target")?;
        let last = match net {
            IpNet::V4(net) if net.prefix_len() < 31 => {
                std::net::IpAddr::V4(std::net::Ipv4Addr::from_bits(net.broadcast().to_bits() - 1))
            }
            _ => net.broadcast(),
        };
        let unicast = |ip: std::net::IpAddr| {
            let ip = ip.to_canonical();
            !ip.is_multicast() && !ip.is_unspecified() && ip != std::net::Ipv4Addr::BROADCAST
        };
        if !unicast(net.addr()) || !unicast(last) {
            return Err("UDP targets must be unicast");
        }
    }
    if !crate::scan_control::target::check_port(ports)
        || !ports
            .split(',')
            .all(|range| crate::access::parse_port_range(range).is_some())
    {
        return Err("explicit UDP ports required");
    }
    Ok(())
}

#[cfg(test)]
mod protocol_options_tests {
    use super::*;
    #[test]
    fn automatic_detection_accepts_protocol_options_without_restricting_services() {
        let options = ServiceProbeOptions {
            server_name: Some("probe.internal".into()),
            doh_path: Some("/custom-dns".into()),
            modbus_unit_id: Some(7),
            s7_tsap: Some(258),
            mqtt_version: Some(5),
            ..Default::default()
        };
        for profile in ["service_inventory", "vulnerability_scan"] {
            let plan = build_service_scan_plan_with_options(profile, &[], &options).unwrap();
            assert!(plan.get("required_services").is_none());
            assert_eq!(plan["service_probe_options"]["mqtt_version"], 5);
        }
        for profile in ["port_only", "dns_records", "udp_inventory"] {
            assert!(build_service_scan_plan_with_options(profile, &[], &options).is_err());
        }
    }

    #[test]
    fn automatic_udp_requirements_are_persisted_for_dispatch_and_recovery() {
        let plan = build_service_scan_plan("udp_inventory", &[]).unwrap();
        assert_eq!(
            plan["required_services"],
            serde_json::json!(DEFAULT_UDP_SERVICES)
        );
        // The retired passive profile must no longer produce a plan.
        assert!(build_service_scan_plan("udp_passive", &[]).is_err());
    }

    #[test]
    fn encrypted_and_industrial_options_are_scoped_and_roundtrip() {
        let options = ServiceProbeOptions {
            server_name: Some("dns.internal".into()),
            doh_path: Some("/dns-query".into()),
            ..Default::default()
        };
        let plan =
            build_service_scan_plan_with_options("service_inventory", &["doh".into()], &options)
                .unwrap();
        assert_eq!(plan["service_probe_options"]["server_name"], "dns.internal");
        assert!(
            build_service_scan_plan_with_options("service_inventory", &["vnc".into()], &options)
                .is_err()
        );
        for path in [
            "https://other.test/dns-query",
            "//other.test/dns-query",
            "/dns?other=1",
            "/dns\r\n",
        ] {
            assert!(
                ServiceProbeOptions {
                    doh_path: Some(path.into()),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
        assert!(
            ServiceProbeOptions {
                mqtt_version: Some(3),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ServiceProbeOptions {
                tls_ca_pem: Some("-----BEGIN CERTIFICATE-----\nPRIVATE KEY".into()),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        let industrial = ServiceProbeOptions {
            modbus_unit_id: Some(7),
            s7_tsap: Some(258),
            mqtt_version: Some(5),
            ..Default::default()
        };
        assert!(
            build_service_scan_plan_with_options(
                "service_inventory",
                &["modbus".into(), "s7".into(), "mqtt".into()],
                &industrial
            )
            .is_ok()
        );
    }
    #[test]
    fn udp_inventory_supports_automatic_protocols_and_normal_scan_ranges() {
        let services = UDP_INVENTORY_SERVICES.map(String::from);
        let plan =
            build_service_scan_plan_with_options("udp_inventory", &services, &Default::default())
                .unwrap();
        assert_eq!(plan["version"], UDP_RANGE_PLAN_VERSION);
        assert_eq!(plan["stages"].as_array().unwrap().len(), 1);
        assert_eq!(plan["required_services"], serde_json::json!(services));
        assert_eq!(
            build_service_scan_plan("udp_inventory", &[]).unwrap()["required_services"],
            serde_json::json!(UDP_INVENTORY_SERVICES)
        );
        assert!(build_service_scan_plan("udp_inventory", &["dns".into()]).is_err());
        for profile in ["service_inventory", "vulnerability_scan"] {
            for service in UDP_INVENTORY_SERVICES {
                assert!(build_service_scan_plan(profile, &[service.into()]).is_err());
            }
        }
        assert!(
            validate_udp_targets("udp_inventory", &["192.0.2.1".into()], "53,44818,47808").is_ok()
        );
        assert!(validate_udp_targets("udp_inventory", &["10.0.0.0/16".into()], "53").is_ok());
        assert!(
            validate_udp_targets("udp_inventory", &["::ffff:224.0.0.1".into()], "123").is_err()
        );
        assert!(validate_udp_targets("udp_inventory", &["192.0.2.1".into()], "1-65535").is_ok());
        assert!(validate_udp_targets("udp_inventory", &["192.0.2.1".into()], "53, 443").is_err());
        assert!(validate_udp_targets("udp_inventory", &["192.0.2.1".into()], "53-1").is_err());
        let options = ServiceProbeOptions {
            modbus_unit_id: Some(7),
            ..Default::default()
        };
        // TCP probe options stay incompatible with UDP plans, and the retired
        // passive profile/protocols are rejected everywhere.
        assert!(
            build_service_scan_plan_with_options("udp_inventory", &["dns_udp".into()], &options)
                .is_err()
        );
        assert!(build_service_scan_plan_with_options("udp_inventory", &[], &options).is_err());
        let tls = ServiceProbeOptions {
            server_name: Some("web.example".into()),
            ..Default::default()
        };
        for services in [
            vec![],
            vec!["http3".into()],
            vec!["quic".into()],
            vec!["dtls".into()],
        ] {
            let plan =
                build_service_scan_plan_with_options("udp_inventory", &services, &tls).unwrap();
            assert_eq!(plan["service_probe_options"]["server_name"], "web.example");
        }
        assert!(
            build_service_scan_plan_with_options("udp_inventory", &["dns_udp".into()], &tls)
                .is_err()
        );
        assert!(build_scan_plan("udp_passive").is_err());
        assert!(
            build_service_scan_plan("udp_inventory", &["opcua_pubsub".into(), "enip_io".into()])
                .is_err()
        );
    }
}

#[cfg(test)]
mod default_port_tests {
    use super::*;

    fn expand_ports(expression: &str) -> std::collections::BTreeSet<u16> {
        let mut ports = std::collections::BTreeSet::new();
        for segment in expression.split(',') {
            let (start, end) = match segment.split_once('-') {
                Some((start, end)) => (start.parse::<u16>().unwrap(), end.parse::<u16>().unwrap()),
                None => {
                    let value = segment.parse::<u16>().unwrap();
                    (value, value)
                }
            };
            ports.extend(start..=end);
        }
        ports
    }

    #[test]
    fn empty_or_invalid_ports_fall_back_to_the_default_set() {
        for port in [None, Some(""), Some("abc")] {
            let task = STask::new(TargetIP::S("192.0.2.1"), "test", port, None).unwrap();
            assert_eq!(task.port, Some(DEFAULT_SCAN_PORTS));
        }
        let explicit = STask::new(TargetIP::S("192.0.2.1"), "test", Some("80,443"), None).unwrap();
        assert_eq!(explicit.port, Some("80,443"));
    }

    #[test]
    fn default_port_set_is_valid_and_covers_the_automatic_common_ports() {
        assert!(check_port(DEFAULT_SCAN_PORTS));
        let default = expand_ports(DEFAULT_SCAN_PORTS);
        let common = expand_ports(crate::config::DEFAULT_COMMON_SCAN_PORTS);
        assert!(
            common.is_subset(&default),
            "default ports must cover automatic-target common ports"
        );
        assert!(default.contains(&11000) && !default.contains(&11001));
        for port in [11211, 27017, 47808, 34962, 34963, 34964, 64738] {
            assert!(default.contains(&port), "missing high port {port}");
        }
    }

    #[test]
    fn default_port_coverage_gates_search_reuse() {
        // The shipped common ports and any subset stay covered.
        assert!(default_scan_ports_cover(
            crate::config::DEFAULT_COMMON_SCAN_PORTS
        ));
        assert!(default_scan_ports_cover("80,443"));
        assert!(default_scan_ports_cover("1-11000"));
        assert!(default_scan_ports_cover("11211,27017,34962-34964"));
        // A customized common port outside the default set is NOT covered, so a
        // default-port task must not be reported fresh for it.
        assert!(!default_scan_ports_cover("80,443,12345"));
        assert!(!default_scan_ports_cover("11001"));
        assert!(!default_scan_ports_cover("65535"));
        // Malformed expressions fail closed.
        assert!(!default_scan_ports_cover(""));
        assert!(!default_scan_ports_cover("abc"));
        assert!(!default_scan_ports_cover("443-80"));
    }
}

//! Scanner-bound inventory generation. Policies never expand platform-authorized ranges.
mod data;
pub(crate) mod resources;
mod routes;
mod selector;
mod service;
mod worker;

#[cfg(test)]
mod performance_tests;

pub use data::GenerationData;
pub use routes::configure;
pub(crate) use worker::{GENERATION_LOCK, record_result, run};

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Location {
    pub country: String,
    pub region: Option<String>,
    pub city_id: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub cidrs: Vec<String>,
    pub excluded_cidrs: Vec<String>,
    pub asns: Vec<u32>,
    pub excluded_asns: Vec<u32>,
    pub locations: Vec<Location>,
    pub excluded_locations: Vec<Location>,
    pub strategy: String,
    pub scan_profile: String,
    pub ports: String,
    pub priority: i32,
    pub ipv4_task_prefix: u8,
    pub ipv6_task_prefix: u8,
    pub pending_low_watermark: i64,
    pub pending_high_watermark: i64,
    pub interval_seconds: i64,
    pub daily_task_limit: i64,
    pub daily_address_limit: i64,
    pub repeat_after_seconds: i64,
    pub failure_backoff_seconds: i64,
    pub change_refresh_seconds: i64,
    pub max_data_age_days: u32,
    /// When true, generated tasks use automatic dispatch (shared pool) instead
    /// of statically pinning each task to the generating scanner.
    #[serde(default)]
    pub shared_pool: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            cidrs: vec![],
            excluded_cidrs: vec![],
            asns: vec![],
            excluded_asns: vec![],
            locations: vec![],
            excluded_locations: vec![],
            strategy: "smart_refresh".into(),
            scan_profile: "port_only".into(),
            ports: "80,443".into(),
            priority: 0,
            ipv4_task_prefix: 24,
            ipv6_task_prefix: 120,
            pending_low_watermark: 2,
            pending_high_watermark: 5,
            interval_seconds: 30,
            daily_task_limit: 0,
            daily_address_limit: 0,
            repeat_after_seconds: 604_800,
            failure_backoff_seconds: 300,
            change_refresh_seconds: 3600,
            max_data_age_days: 240,
            shared_pool: false,
        }
    }
}

impl Policy {
    pub fn validate(&mut self) -> Result<(), String> {
        if self.cidrs.is_empty() && self.asns.is_empty() {
            return Err("目标网段和包含 ASN 至少填写一项".into());
        }
        if self.cidrs.len() > 64 || self.excluded_cidrs.len() > 128 {
            return Err("目标网段最多 64 个，排除网段最多 128 个".into());
        }
        for value in self.cidrs.iter_mut().chain(&mut self.excluded_cidrs) {
            let net = value
                .parse::<ipnet::IpNet>()
                .map_err(|_| "目标或排除网段格式无效")?;
            *value = net.trunc().to_string();
        }
        self.cidrs.sort();
        self.cidrs.dedup();
        self.excluded_cidrs.sort();
        self.excluded_cidrs.dedup();
        if self.asns.len() > 128
            || self.excluded_asns.len() > 128
            || self.asns.iter().chain(&self.excluded_asns).any(|n| *n == 0)
        {
            return Err("ASN 必须为非零 32 位整数，每组最多 128 个".into());
        }
        self.asns.sort_unstable();
        self.asns.dedup();
        self.excluded_asns.sort_unstable();
        self.excluded_asns.dedup();
        if self.locations.len() > 64 || self.excluded_locations.len() > 64 {
            return Err("每组地理条件最多 64 条".into());
        }
        for loc in self
            .locations
            .iter_mut()
            .chain(&mut self.excluded_locations)
        {
            loc.country = loc.country.trim().to_ascii_uppercase();
            if loc.country.len() != 2
                || !loc.country.bytes().all(|b| b.is_ascii_uppercase())
                || loc.city_id == Some(0)
            {
                return Err("国家须为两位代码，城市须为有效 GeoNames ID".into());
            }
            if let Some(region) = &mut loc.region {
                *region = region.trim().to_ascii_uppercase();
                if region.is_empty()
                    || region.len() > 8
                    || !region
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err("行政区须为数据源中的行政区代码".into());
                }
            }
        }
        if !matches!(
            self.strategy.as_str(),
            "sequential_subnet" | "smart_refresh"
        ) || !matches!(
            self.scan_profile.as_str(),
            "port_only"
                | "service_inventory"
                | "vulnerability_scan"
                | "full_scan"
                | "udp_inventory"
        ) {
            return Err("请选择顺序覆盖或智能刷新，以及有效的 IP 扫描配置".into());
        }
        if !crate::scan_control::target::check_port(&self.ports) {
            return Err("端口表达式无效".into());
        }
        if !(0..=4).contains(&self.priority)
            || !(16..=32).contains(&self.ipv4_task_prefix)
            || !(112..=128).contains(&self.ipv6_task_prefix)
        {
            return Err("优先级须为 0 至 4，单任务最多包含 65536 个地址".into());
        }
        if self.pending_low_watermark < 0
            || self.pending_high_watermark <= 0
            || self.pending_low_watermark > self.pending_high_watermark
            || self.pending_high_watermark > 100
            || !(5..=86400).contains(&self.interval_seconds)
            || !(0..=10000).contains(&self.daily_task_limit)
            || !(0..=16_777_216).contains(&self.daily_address_limit)
            || !(30..=315_360_000).contains(&self.repeat_after_seconds)
            || !(30..=86400).contains(&self.failure_backoff_seconds)
            || !(30..=86400).contains(&self.change_refresh_seconds)
            || !(1..=3650).contains(&self.max_data_age_days)
        {
            return Err("队列水位、生成间隔、每日预算、刷新周期或数据有效期超出范围".into());
        }
        self.plan()?;
        if !self.cidrs.is_empty() {
            crate::scan_control::creation::validate_udp_targets(
                &self.scan_profile,
                &self.cidrs,
                &self.ports,
            )
            .map_err(str::to_owned)?;
        }
        Ok(())
    }

    pub fn plan(&self) -> Result<Value, String> {
        crate::scan_control::creation::build_service_scan_plan(&self.scan_profile, &[])
            .map_err(str::to_owned)
    }
}

pub(crate) fn hash(value: &impl Serialize) -> String {
    // All callers use concrete serializable configuration types.
    let bytes = serde_json::to_vec(value).expect("serializable generation configuration");
    openssl::sha::sha256(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests;

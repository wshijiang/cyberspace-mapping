use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use maxminddb::{Reader, WithinOptions, geoip2};
use serde::Serialize;
use tracing::warn;

use crate::cli_progress::{NoopProgressReporter, ProgressReporter, ProgressUpdate};

mod asn_catalogue;
pub(crate) use asn_catalogue::{AsnCatalogue, AsnPage};

const CITY_DB: &str = "GeoLite2-City.mmdb";
const COUNTRY_DB: &str = "GeoLite2-Country.mmdb";
const ASN_DB: &str = "GeoLite2-ASN.mmdb";
const REFRESH_BATCH_SIZE: i64 = 500;

fn generation_requires_city(policy: &crate::task_generation::Policy) -> bool {
    policy
        .locations
        .iter()
        .chain(&policy.excluded_locations)
        .any(|l| l.region.is_some() || l.city_id.is_some())
}

#[derive(Clone, Debug, Serialize, Default)]
pub struct IpIntel {
    pub asn: Option<String>,
    pub as_org: Option<String>,
    pub isp: Option<String>,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub region_name: Option<String>,
    pub city_name: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub accuracy_radius: Option<u16>,
    pub time_zone: Option<String>,
}

pub struct MaxMindState {
    city: Option<Reader<Vec<u8>>>,
    country: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
    // Shared by previews and workers for this immutable database snapshot.
    pub(crate) generation_catalogues:
        std::sync::Mutex<crate::task_generation::resources::CatalogueCache>,
    pub(crate) generation_catalogue_ready: tokio::sync::Notify,
    generation_asns: OnceLock<Result<HashMap<u32, Vec<ipnet::IpNet>>, String>>,
    // Owned by this immutable MMDB snapshot; replaced with the snapshot on refresh.
    asn_catalogue: OnceLock<Result<AsnCatalogue, String>>,
}

/// Exact database-record boundaries used by generation, unlike display enrichment.
#[derive(Default, Clone, Debug)]
pub(crate) struct GenerationIntel {
    pub coverage: Vec<ipnet::IpNet>,
    pub asn: Option<u32>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city_id: Option<u32>,
}

#[derive(Debug, Default)]
pub struct RefreshIpIntelReport {
    pub scanned: usize,
    pub updated: usize,
    pub unmatched: usize,
}

impl MaxMindState {
    pub(crate) fn generation_asn_networks(
        &self,
        included: &[u32],
        excluded: &[u32],
    ) -> Result<Vec<ipnet::IpNet>, String> {
        let index = self.generation_asns.get_or_init(|| {
            let started = std::time::Instant::now();
            let reader = self.asn.as_ref().ok_or("缺少 ASN 数据库")?;
            let records = reader
                .networks(WithinOptions::default().skip_empty_values())
                .map_err(|_| "ASN 数据库遍历失败")?;
            let mut index = HashMap::<u32, Vec<ipnet::IpNet>>::new();
            // Many networks share a data record. Decode each record only once;
            // this temporary map is dropped after building the snapshot index.
            let mut decoded = HashMap::new();
            let mut record_count = 0usize;
            for record in records {
                let record = record.map_err(|_| "ASN 数据库遍历失败")?;
                record_count += 1;
                let asn = match decoded.entry(record.offset()) {
                    std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let asn = record
                            .decode_path::<u32>(&maxminddb::path!["autonomous_system_number"])
                            .map_err(|_| "ASN 数据解码失败")?;
                        *entry.insert(asn)
                    }
                };
                let Some(asn) = asn else { continue };
                let network = record.network().map_err(|_| "ASN 数据库网段无效")?;
                let net = ipnet::IpNet::new(network.ip(), network.prefix())
                    .map_err(|_| "ASN 数据库网段无效")?;
                index.entry(asn).or_default().push(net);
            }
            for networks in index.values_mut() {
                *networks = ipnet::IpNet::aggregate(networks);
            }
            tracing::info!(
                event = "GenerationAsnIndexBuilt",
                elapsed_ms = started.elapsed().as_secs_f64() * 1000.0,
                networks = record_count,
                decoded_records = decoded.len(),
                asns = index.len()
            );
            Ok(index)
        });
        let index = index.as_ref().map_err(Clone::clone)?;
        let networks = included
            .iter()
            .filter(|asn| !excluded.contains(asn))
            .filter_map(|asn| index.get(asn))
            .flatten()
            .copied()
            .collect();
        Ok(ipnet::IpNet::aggregate(&networks))
    }

    pub(crate) fn generation_database_presence(&self) -> [bool; 3] {
        [
            self.city.is_some(),
            self.country.is_some(),
            self.asn.is_some(),
        ]
    }
    pub(crate) fn generation_versions(
        &self,
        policy: &crate::task_generation::Policy,
    ) -> Result<serde_json::Value, String> {
        let needs_asn = !policy.asns.is_empty() || !policy.excluded_asns.is_empty();
        let locations = policy.locations.iter().chain(&policy.excluded_locations);
        let needs_city = generation_requires_city(policy);
        let needs_geo = locations.count() > 0;
        let mut versions = serde_json::Map::new();
        for (needed, kind, reader) in [
            (needs_asn, "asn", self.asn.as_ref()),
            (
                needs_geo,
                "location",
                if needs_city {
                    self.city.as_ref()
                } else {
                    self.country.as_ref().or(self.city.as_ref())
                },
            ),
        ] {
            if !needed {
                continue;
            }
            let reader = reader.ok_or_else(|| format!("缺少 {kind} 地理/ASN 数据库"))?;
            let now = crate::clock::get_unix_epoch_ms().max(0) as u64 / 1000;
            if now.saturating_sub(reader.metadata().build_epoch)
                > u64::from(policy.max_data_age_days) * 86400
            {
                return Err(format!("{kind} 数据库已超过策略允许的数据有效期"));
            }
            versions.insert(kind.into(), serde_json::json!({"database_type":reader.metadata().database_type,"build_epoch":reader.metadata().build_epoch}));
        }
        Ok(serde_json::Value::Object(versions))
    }

    pub(crate) fn generation_lookup(
        &self,
        ip: IpAddr,
        policy: &crate::task_generation::Policy,
    ) -> Result<GenerationIntel, String> {
        let mut intel = GenerationIntel::default();
        let mut boundary = |reader: &Reader<Vec<u8>>| -> Result<(), String> {
            let result = reader.lookup(ip).map_err(|_| "目标归属数据库查询失败")?;
            let network = result.network().map_err(|_| "目标归属数据库网段无效")?;
            let net = ipnet::IpNet::new(network.ip(), network.prefix())
                .map_err(|_| "目标归属数据库网段无效")?;
            // An IPv6-only database can return ::/0 for an IPv4 miss.
            if net.addr().is_ipv4() == ip.is_ipv4() {
                intel.coverage.push(net);
            }
            Ok(())
        };
        if !policy.asns.is_empty() || !policy.excluded_asns.is_empty() {
            let reader = self.asn.as_ref().ok_or("缺少 ASN 数据库")?;
            boundary(reader)?;
            intel.asn = reader
                .lookup(ip)
                .map_err(|_| "ASN 查询失败")?
                .decode::<geoip2::Asn>()
                .map_err(|_| "ASN 数据解码失败")?
                .and_then(|a| a.autonomous_system_number);
        }
        if !policy.locations.is_empty() || !policy.excluded_locations.is_empty() {
            // Country-only filters must not inherit every unrelated city
            // boundary. Use City only for finer filters or as a fallback.
            if let Some(reader) = self
                .country
                .as_ref()
                .filter(|_| !generation_requires_city(policy))
            {
                boundary(reader)?;
                if let Some(record) = reader
                    .lookup(ip)
                    .map_err(|_| "地理查询失败")?
                    .decode::<geoip2::Country>()
                    .map_err(|_| "地理数据解码失败")?
                {
                    intel.country = record.country.iso_code.map(str::to_owned);
                }
            } else if let Some(reader) = &self.city {
                boundary(reader)?;
                if let Some(record) = reader
                    .lookup(ip)
                    .map_err(|_| "地理查询失败")?
                    .decode::<geoip2::City>()
                    .map_err(|_| "地理数据解码失败")?
                {
                    intel.country = record.country.iso_code.map(str::to_owned);
                    intel.region = record
                        .subdivisions
                        .first()
                        .and_then(|s| s.iso_code)
                        .map(str::to_owned);
                    intel.city_id = record.city.geoname_id;
                }
            } else {
                return Err("缺少地理数据库".into());
            }
        }
        Ok(intel)
    }

    pub fn from_directory(directory: impl AsRef<Path>) -> Self {
        let directory = directory.as_ref();
        Self {
            city: open_database(directory.join(CITY_DB)),
            country: open_database(directory.join(COUNTRY_DB)),
            asn: open_database(directory.join(ASN_DB)),
            generation_catalogues: std::sync::Mutex::new(Default::default()),
            generation_asns: OnceLock::new(),
            asn_catalogue: OnceLock::new(),
            generation_catalogue_ready: tokio::sync::Notify::new(),
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> IpIntel {
        let mut intel = IpIntel::default();

        if let Some(reader) = &self.asn
            && let Some(asn) = lookup_asn(reader, ip)
        {
            intel.asn = asn.autonomous_system_number.map(|n| n.to_string());
            intel.as_org = asn.autonomous_system_organization.map(str::to_string);
        }

        if let Some(reader) = &self.city
            && let Some(city) = lookup_city(reader, ip)
        {
            intel.country_code = city.country.iso_code.map(str::to_string);
            intel.country_name = city.country.names.english.map(str::to_string);
            intel.region_name = city
                .subdivisions
                .first()
                .and_then(|subdivision| subdivision.names.english)
                .map(str::to_string);
            intel.city_name = city.city.names.english.map(str::to_string);
            intel.latitude = city.location.latitude;
            intel.longitude = city.location.longitude;
            intel.accuracy_radius = city.location.accuracy_radius;
            intel.time_zone = city.location.time_zone.map(str::to_string);
        }

        if (intel.country_code.is_none() || intel.country_name.is_none())
            && let Some(reader) = &self.country
            && let Some(country) = lookup_country(reader, ip)
        {
            if intel.country_code.is_none() {
                intel.country_code = country.country.iso_code.map(str::to_string);
            }
            if intel.country_name.is_none() {
                intel.country_name = country.country.names.english.map(str::to_string);
            }
        }

        // GeoLite2-ASN does not include a dedicated ISP field. Until a GeoIP2-ISP
        // database is added, the AS organization is the closest available value.
        intel.isp = intel.as_org.clone();

        intel
    }

    pub async fn refresh_ip_intel(
        &self,
        pool: &deadpool_postgres::Pool,
    ) -> Result<RefreshIpIntelReport, Box<dyn std::error::Error + Send + Sync>> {
        self.refresh_ip_intel_with_progress(pool, &NoopProgressReporter)
            .await
    }

    pub async fn refresh_ip_intel_with_progress(
        &self,
        pool: &deadpool_postgres::Pool,
        reporter: &dyn ProgressReporter,
    ) -> Result<RefreshIpIntelReport, Box<dyn std::error::Error + Send + Sync>> {
        if self.city.is_none() && self.country.is_none() && self.asn.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "没有可用的 MaxMind 数据库",
            )
            .into());
        }

        let mut client = pool.get().await?;
        let expected_total = if reporter.is_enabled() {
            reporter.report(ProgressUpdate::phase("正在统计历史 IP 记录"));
            let total: i64 = client
                .query_one("SELECT COUNT(*)::BIGINT AS total FROM ips;", &[])
                .await?
                .get("total");
            Some(u64::try_from(total)?)
        } else {
            None
        };
        let mut report = RefreshIpIntelReport::default();
        let mut last_ip_id = 0_i32;
        reporter.report(ProgressUpdate::count(
            "刷新 IP 情报",
            0,
            expected_total,
            "条",
            "更新 0 条，无匹配 0 条",
        ));

        loop {
            let rows = client
                .query(
                    "SELECT ip_id, host(ip_address) AS ip FROM ips \
                     WHERE ip_id > $1 ORDER BY ip_id LIMIT $2;",
                    &[&last_ip_id, &REFRESH_BATCH_SIZE],
                )
                .await?;
            if rows.is_empty() {
                break;
            }

            let transaction = client.transaction().await?;
            for row in rows {
                let ip_id: i32 = row.get("ip_id");
                let ip: std::net::IpAddr = row.get::<_, String>("ip").parse()?;
                let intel = self.lookup(ip);
                report.scanned += 1;
                last_ip_id = ip_id;

                if !intel.has_persisted_data() {
                    report.unmatched += 1;
                    continue;
                }

                transaction
                    .execute(
                        "UPDATE ips SET \
                         asn = COALESCE($2, asn), isp = COALESCE($3, isp), \
                         as_org = COALESCE($4, as_org), \
                         country_code = COALESCE($5, country_code), \
                         country_name = COALESCE($6, country_name), \
                         region_name = COALESCE($7, region_name), \
                         city_name = COALESCE($8, city_name), \
                         latitude = COALESCE($9, latitude), \
                         longitude = COALESCE($10, longitude), \
                         update_time = (EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) * 1000)::BIGINT \
                         WHERE ip_id = $1;",
                        &[
                            &ip_id,
                            &intel.asn,
                            &intel.isp,
                            &intel.as_org,
                            &intel.country_code,
                            &intel.country_name,
                            &intel.region_name,
                            &intel.city_name,
                            &intel.latitude,
                            &intel.longitude,
                        ],
                    )
                    .await?;
                report.updated += 1;
            }
            transaction.commit().await?;
            reporter.report(ProgressUpdate::count(
                "刷新 IP 情报",
                report.scanned as u64,
                expected_total,
                "条",
                format!("更新 {} 条，无匹配 {} 条", report.updated, report.unmatched),
            ));
        }

        Ok(report)
    }
}

impl IpIntel {
    fn has_persisted_data(&self) -> bool {
        self.asn.is_some()
            || self.as_org.is_some()
            || self.country_code.is_some()
            || self.country_name.is_some()
            || self.region_name.is_some()
            || self.city_name.is_some()
            || self.latitude.is_some()
            || self.longitude.is_some()
    }
}

fn open_database(path: PathBuf) -> Option<Reader<Vec<u8>>> {
    let path_ref = path.as_path();
    match Reader::open_readfile(path_ref) {
        Ok(reader) => Some(reader),
        Err(e) => {
            warn!(
                event = "MaxMindOpenDatabaseError",
                path = %path_ref.display(),
                message = %e
            );
            None
        }
    }
}

fn lookup_asn(reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<geoip2::Asn<'_>> {
    let result = reader.lookup(ip).ok()?;
    match result.decode::<geoip2::Asn>() {
        Ok(record) => record,
        Err(e) => {
            warn!(
                event = "MaxMindDecodeAsnError",
                operation = "decode_maxmind_asn",
                reason = %e,
                error_code = "maxmind_asn_decode_failed",
                outcome = "asn_enrichment_omitted",
                ip = %ip,
            );
            None
        }
    }
}

fn lookup_city(reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<geoip2::City<'_>> {
    let result = reader.lookup(ip).ok()?;
    match result.decode::<geoip2::City>() {
        Ok(record) => record,
        Err(e) => {
            warn!(
                event = "MaxMindDecodeCityError",
                operation = "decode_maxmind_city",
                reason = %e,
                error_code = "maxmind_city_decode_failed",
                outcome = "city_enrichment_omitted",
                ip = %ip,
            );
            None
        }
    }
}

fn lookup_country(reader: &Reader<Vec<u8>>, ip: IpAddr) -> Option<geoip2::Country<'_>> {
    let result = reader.lookup(ip).ok()?;
    match result.decode::<geoip2::Country>() {
        Ok(record) => record,
        Err(e) => {
            warn!(
                event = "MaxMindDecodeCountryError",
                operation = "decode_maxmind_country",
                reason = %e,
                error_code = "maxmind_country_decode_failed",
                outcome = "country_enrichment_omitted",
                ip = %ip,
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::IpIntel;

    #[test]
    fn persisted_data_detection_ignores_unused_geo_fields() {
        let only_time_zone = IpIntel {
            time_zone: Some("Asia/Shanghai".to_owned()),
            ..IpIntel::default()
        };
        let with_country = IpIntel {
            country_code: Some("CN".to_owned()),
            ..IpIntel::default()
        };
        let with_region = IpIntel {
            region_name: Some("Hubei".to_owned()),
            ..IpIntel::default()
        };
        let with_coordinates = IpIntel {
            latitude: Some(30.5928),
            longitude: Some(114.3055),
            ..IpIntel::default()
        };

        assert!(!only_time_zone.has_persisted_data());
        assert!(with_country.has_persisted_data());
        assert!(with_region.has_persisted_data());
        assert!(with_coordinates.has_persisted_data());
    }
}

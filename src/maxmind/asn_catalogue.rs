//! Read-only ASN/name directory, decoded once per immutable MMDB snapshot.
use super::MaxMindState;
use maxminddb::WithinOptions;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};

const MAX_ASNS: usize = 250_000;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_DECODED: usize = 1_000_000;
const MAX_NETWORKS: usize = 8_000_000;
const RECOMMENDED_ASNS: [u32; 8] = [13335, 15169, 8075, 16509, 4134, 4837, 37963, 45090];

struct Name {
    original: String,
    folded: String,
}
struct Entry {
    asn: u32,
    names: Vec<Name>,
}
pub(crate) struct AsnCatalogue {
    entries: Vec<Entry>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AsnOption {
    pub(crate) asn: u32,
    pub(crate) name: String,
}
#[derive(Debug, Serialize)]
pub(crate) struct AsnPage {
    pub(crate) items: Vec<AsnOption>,
    pub(crate) has_more: bool,
}

fn number_query(search: &str) -> Option<&str> {
    let number = search
        .get(..2)
        .filter(|s| s.eq_ignore_ascii_case("as"))
        .map_or(search, |_| &search[2..]);
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed = number.trim_start_matches('0');
    Some(if trimmed.is_empty() { "0" } else { trimmed })
}

impl AsnCatalogue {
    fn from_names(names: BTreeMap<u32, BTreeSet<String>>) -> Self {
        Self {
            entries: names
                .into_iter()
                .map(|(asn, names)| Entry {
                    asn,
                    names: names
                        .into_iter()
                        .map(|original| Name {
                            folded: original.to_lowercase(),
                            original,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
    pub(super) fn bytes(&self) -> usize {
        self.entries.capacity() * std::mem::size_of::<Entry>()
            + self
                .entries
                .iter()
                .map(|entry| {
                    entry.names.capacity() * std::mem::size_of::<Name>()
                        + entry
                            .names
                            .iter()
                            .map(|name| name.original.capacity() + name.folded.capacity())
                            .sum::<usize>()
                })
                .sum::<usize>()
    }
    fn search(&self, search: &str, limit: usize, offset: usize) -> AsnPage {
        let mut page = AsnPage {
            items: Vec::new(),
            has_more: false,
        };
        let search = search.trim();
        if search.is_empty() {
            let mut skip = offset;
            for asn in RECOMMENDED_ASNS {
                let Ok(index) = self.entries.binary_search_by_key(&asn, |entry| entry.asn) else {
                    continue;
                };
                let entry = &self.entries[index];
                if !page.add(entry, entry.names.first(), limit, &mut skip) {
                    break;
                }
            }
            return page;
        }
        let mut skip = offset;
        if let Some(number) = number_query(search) {
            let Some(prefix) = number
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0 && *n <= u32::MAX as u64)
            else {
                return page;
            };
            // A decimal prefix represents at most ten disjoint numeric ranges.
            // Binary searches avoid scanning the entire directory for ASN input.
            let mut factor = 1_u64;
            loop {
                let start = prefix * factor;
                if start > u32::MAX as u64 {
                    break;
                }
                let end = ((prefix + 1) * factor - 1).min(u32::MAX as u64);
                let first = self
                    .entries
                    .partition_point(|entry| (entry.asn as u64) < start);
                let last = self
                    .entries
                    .partition_point(|entry| (entry.asn as u64) <= end);
                for entry in &self.entries[first..last] {
                    if !page.add(entry, entry.names.first(), limit, &mut skip) {
                        return page;
                    }
                }
                factor *= 10;
            }
        } else {
            let folded = search.to_lowercase();
            for entry in &self.entries {
                let Some(name) = entry
                    .names
                    .iter()
                    .find(|name| name.folded.contains(&folded))
                else {
                    continue;
                };
                if !page.add(entry, Some(name), limit, &mut skip) {
                    break;
                }
            }
        }
        page
    }
}

impl AsnPage {
    fn add(&mut self, entry: &Entry, name: Option<&Name>, limit: usize, skip: &mut usize) -> bool {
        if *skip > 0 {
            *skip -= 1;
            return true;
        }
        if self.items.len() == limit {
            self.has_more = true;
            return false;
        }
        self.items.push(AsnOption {
            asn: entry.asn,
            name: name.map(|name| name.original.clone()).unwrap_or_default(),
        });
        true
    }
}

impl MaxMindState {
    pub(crate) fn search_asns(
        &self,
        search: &str,
        limit: usize,
        offset: usize,
    ) -> Result<AsnPage, String> {
        let catalogue = self
            .asn_catalogue
            .get_or_init(|| self.build_asn_catalogue());
        Ok(catalogue
            .as_ref()
            .map_err(Clone::clone)?
            .search(search, limit, offset))
    }

    pub(crate) fn lookup_asn_names(&self, asns: &[u32]) -> std::collections::HashMap<u32, String> {
        let mut names = std::collections::HashMap::new();
        if asns.is_empty() {
            return names;
        }
        let Ok(catalogue) = self
            .asn_catalogue
            .get_or_init(|| self.build_asn_catalogue())
            .as_ref()
        else {
            return names;
        };
        for &asn in asns {
            if let Ok(index) = catalogue.entries.binary_search_by_key(&asn, |e| e.asn)
                && let Some(first) = catalogue.entries[index]
                    .names
                    .iter()
                    .find(|n| !n.original.trim().is_empty())
            {
                names.insert(asn, first.original.clone());
            }
        }
        names
    }
    fn build_asn_catalogue(&self) -> Result<AsnCatalogue, String> {
        let started = std::time::Instant::now();
        let reader = self
            .asn
            .as_ref()
            .ok_or("缺少 ASN 数据库，仍可直接输入 ASN 号码")?;
        let records = reader
            .networks(WithinOptions::default().skip_empty_values())
            .map_err(|_| "ASN 搜索目录读取失败")?;
        let mut decoded = HashSet::new();
        let mut names = BTreeMap::<u32, BTreeSet<String>>::new();
        let mut budget = 0_usize;
        for (index, record) in records.enumerate() {
            if index >= MAX_NETWORKS {
                return Err("ASN 搜索目录超出容量限制".into());
            }
            let record = record.map_err(|_| "ASN 搜索目录读取失败")?;
            if !decoded.insert(record.offset()) {
                continue;
            }
            if decoded.len() > MAX_DECODED {
                return Err("ASN 搜索目录超出容量限制".into());
            }
            let Some(asn) = record
                .decode_path::<u32>(&maxminddb::path!["autonomous_system_number"])
                .map_err(|_| "ASN 搜索目录解码失败")?
            else {
                continue;
            };
            if asn == 0 {
                continue;
            }
            let name = record
                .decode_path::<String>(&maxminddb::path!["autonomous_system_organization"])
                .map_err(|_| "ASN 搜索目录解码失败")?
                .unwrap_or_default();
            if name.len() > 4096 {
                return Err("ASN 搜索目录超出容量限制".into());
            }
            let is_new = !names.contains_key(&asn);
            let aliases = names.entry(asn).or_default();
            if is_new {
                budget += 256;
            }
            let name_bytes = name.len();
            if aliases.insert(name) {
                budget += 128 + name_bytes * 4;
            }
            if names.len() > MAX_ASNS || budget > MAX_BYTES {
                return Err("ASN 搜索目录超出容量限制".into());
            }
        }
        drop(decoded);
        let catalogue = AsnCatalogue::from_names(names);
        if catalogue.bytes() > MAX_BYTES {
            return Err("ASN 搜索目录超出容量限制".into());
        }
        tracing::info!(
            event = "AsnSearchCatalogueBuilt",
            asns = catalogue.entries.len(),
            bytes = catalogue.bytes(),
            elapsed_ms = started.elapsed().as_secs_f64() * 1000.0
        );
        Ok(catalogue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_numbers_aliases_and_paging_return_only_canonical_asns() {
        let catalogue = AsnCatalogue::from_names(
            [
                (13, ["Example operator".into()].into()),
                (
                    13335,
                    ["Cloudflare, Inc.".into(), "CLOUDFLARENET".into()].into(),
                ),
                (133350, ["Other provider".into()].into()),
                (4294967295, ["Largest ASN".into()].into()),
            ]
            .into(),
        );
        for query in ["as0013335", "13335", "AS13335"] {
            let page = catalogue.search(query, 1, 0);
            assert_eq!(page.items[0].asn, 13335);
            assert!(page.has_more);
            assert_eq!(catalogue.search(query, 1, 1).items[0].asn, 133350);
        }
        for query in ["cloudflare", "CLOUDFLARENET", "Cloudflare, Inc."] {
            let page = catalogue.search(query, 20, 0);
            assert_eq!(page.items.len(), 1);
            assert_eq!(page.items[0].asn, 13335);
        }
        assert_eq!(catalogue.search("4294967295", 20, 0).items[0].asn, u32::MAX);
        assert_eq!(
            catalogue
                .search("", 20, 0)
                .items
                .iter()
                .map(|item| item.asn)
                .collect::<Vec<_>>(),
            vec![13335]
        );
        for query in ["not found", "%", "_", "AS4294967296"] {
            assert!(catalogue.search(query, 20, 0).items.is_empty());
        }
        assert!(catalogue.search("cloudflare", 20, 100).items.is_empty());
        for prefix in ["1", "13", "1333", "429", "4294967295"] {
            let expected: Vec<_> = catalogue
                .entries
                .iter()
                .filter(|entry| entry.asn.to_string().starts_with(prefix))
                .map(|entry| entry.asn)
                .collect();
            for offset in 0..=expected.len() {
                let page = catalogue.search(prefix, 1, offset);
                assert_eq!(
                    page.items.iter().map(|item| item.asn).collect::<Vec<_>>(),
                    expected
                        .iter()
                        .skip(offset)
                        .take(1)
                        .copied()
                        .collect::<Vec<_>>()
                );
                assert_eq!(page.has_more, expected.len() > offset + 1);
            }
        }
    }

    #[actix_web::test]
    #[ignore = "local ASN MMDB HTTP check; requires ASN_TEST_MMDB_DIRECTORY"]
    async fn mmdb_http_cold_warm_concurrent_and_refresh() {
        use crate::{admin::UserBaseI, task_generation::GenerationData};
        use actix_web::{App, HttpMessage, dev::Service, test, web};
        use std::time::{Duration, Instant};
        let source = std::path::PathBuf::from(std::env::var("ASN_TEST_MMDB_DIRECTORY").unwrap())
            .join("GeoLite2-ASN.mmdb");
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("GeoLite2-ASN.mmdb");
        std::fs::copy(&source, &target).unwrap();
        let initial = web::Data::new(MaxMindState::from_directory(directory.path()));
        let data = web::Data::new(GenerationData::new(directory.path(), initial.clone()));
        let app = test::init_service(
            App::new()
                .app_data(data.clone())
                .wrap_fn(|req, service| {
                    req.extensions_mut().insert(UserBaseI {
                        id: 2,
                        role: 2,
                        username: "asn-picker-test".into(),
                        email: None,
                        limit_login: false,
                        enable_2fa: false,
                    });
                    service.call(req)
                })
                .configure(crate::config_groups::configure),
        )
        .await;
        let before = resident_kib();
        let started = Instant::now();
        let response = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/config-groups/asn-options?search=Cloudflare&limit=20")
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), 200);
        let body: serde_json::Value = test::read_body_json(response).await;
        assert!(
            body["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["asn"] == 13335)
        );
        let cold_ms = started.elapsed().as_secs_f64() * 1000.0;
        let catalogue = initial.asn_catalogue.get().unwrap().as_ref().unwrap();
        println!(
            "asn_search_benchmark {}",
            serde_json::json!({"phase":"http_cold","elapsed_ms":cold_ms,"asns":catalogue.entries.len(),"cache_bytes":catalogue.bytes(),"rss_delta_kib":before.zip(resident_kib()).map(|(a,b)|b.saturating_sub(a)),"mmdb_bytes":std::fs::metadata(&source).unwrap().len(),"profile":if cfg!(debug_assertions){"debug"}else{"release"},"scope":"in-process Actix route with an injected authenticated user; excludes session authentication and network"})
        );
        let mut samples = Vec::<Duration>::new();
        for index in 0..100 {
            let query = [
                "13335",
                "AS13335",
                "google",
                "cloudflare",
                "not_a_real_provider",
            ][index % 5];
            let started = Instant::now();
            let response = test::call_service(
                &app,
                test::TestRequest::get()
                    .uri(&format!(
                        "/api/config-groups/asn-options?search={query}&limit=20"
                    ))
                    .to_request(),
            )
            .await;
            assert_eq!(response.status(), 200);
            let body: serde_json::Value = test::read_body_json(response).await;
            if index % 5 < 2 {
                assert_eq!(body["data"]["items"][0]["asn"], 13335);
            }
            samples.push(started.elapsed());
        }
        samples.sort_unstable();
        println!(
            "asn_search_benchmark {}",
            serde_json::json!({"phase":"http_warm","samples":samples.len(),"p50_ms":samples[50].as_secs_f64()*1000.0,"p95_ms":samples[94].as_secs_f64()*1000.0,"max_ms":samples[99].as_secs_f64()*1000.0})
        );
        let response = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/config-groups/asn-options")
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), 200);
        let suggestions: serde_json::Value = test::read_body_json(response).await;
        let suggestions = suggestions["data"]["items"].as_array().unwrap();
        assert!(suggestions.len() <= RECOMMENDED_ASNS.len());
        assert_eq!(suggestions[0]["asn"], 13335);
        assert!(
            suggestions
                .iter()
                .all(|item| RECOMMENDED_ASNS.contains(&(item["asn"].as_u64().unwrap() as u32)))
        );
        println!(
            "asn_search_recommendations {}",
            serde_json::json!(suggestions)
        );
        assert!(std::ptr::eq(
            catalogue,
            initial.asn_catalogue.get().unwrap().as_ref().unwrap()
        ));
        std::fs::copy(&source, &target).unwrap();
        assert!(data.refresh().await.unwrap());
        let refreshed = data.get().await;
        assert!(refreshed.asn_catalogue.get().is_none());
        let request = || {
            test::TestRequest::get()
                .uri("/api/config-groups/asn-options?search=cloudflare")
                .to_request()
        };
        let started = Instant::now();
        let responses = tokio::join!(
            test::call_service(&app, request()),
            test::call_service(&app, request()),
            test::call_service(&app, request()),
            test::call_service(&app, request())
        );
        for response in [responses.0, responses.1, responses.2, responses.3] {
            assert_eq!(response.status(), 200);
        }
        assert!(refreshed.asn_catalogue.get().unwrap().is_ok());
        println!(
            "asn_search_benchmark {}",
            serde_json::json!({"phase":"http_refresh_four_concurrent","elapsed_ms":started.elapsed().as_secs_f64()*1000.0,"rss_kib":resident_kib()})
        );
    }
    fn resident_kib() -> Option<u64> {
        std::fs::read_to_string("/proc/self/status")
            .ok()?
            .lines()
            .find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .split_whitespace()
                    .next()?
                    .parse()
                    .ok()
            })
    }
}

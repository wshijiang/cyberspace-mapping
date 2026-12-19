//! Feedback modules: names that already sit in local scan data flow back into
//! the scope as new assets (in-scope) or related roots (outside the scope).
//! `dns_graph` follows DNS references of known assets; `tls_san` reads the
//! certificate names served inside the scope's networks. Both are
//! server-side and never contact a target.
use super::config::ScopeConfig;
use super::related::{Relation, registrable_root, shared_infrastructure};
use super::{
    AssetUpsert, MODULE_DNS_GRAPH, MODULE_INVENTORY_QUERY, MODULE_TLS_SAN, MODULE_WEB_HARVEST,
};
use crate::dns::canonical_scan_domain;
use crate::elasticsearch::ElasticsearchService;
use deadpool_postgres::Pool;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use uuid::Uuid;

const ORIGIN_PAGE: usize = 500;
const MAX_RELATIONS_PER_RUN: usize = 20_000;
const BODY_PAGE: usize = 100;
/// Stored bodies read per run.
const MAX_BODIES_PER_RUN: usize = 20_000;
/// An outside root is only reported when this many distinct endpoints link to it.
const MIN_LINKING_ENDPOINTS: usize = 2;

#[derive(Debug, Default)]
pub(crate) struct Output {
    pub assets: Vec<AssetUpsert>,
    pub relations: Vec<Relation>,
    pub scanned: usize,
    pub truncated: bool,
}

/// One DNS reference from an asset to another name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Reference {
    pub owner: String,
    /// `cname`, `ns`, `mx`, `srv`, `soa`, `https` or `spf`.
    pub kind: &'static str,
    pub target: String,
}

impl Reference {
    /// Direct references say "this name is delegated/aliased to that one";
    /// SPF includes only say "mail may be sent through it".
    fn direct(&self) -> bool {
        self.kind != "spf"
    }
}

fn clean(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name == "." {
        return None;
    }
    // Service labels such as `_spf.` or `_sip._tcp.` are not hosts; keep the host part.
    let host = name
        .split('.')
        .skip_while(|label| label.starts_with('_'))
        .collect::<Vec<_>>()
        .join(".");
    canonical_scan_domain(&host).ok()
}

/// Hostnames an SPF policy delegates to (`include:` and `redirect=`).
pub(crate) fn spf_targets(text: &str) -> Vec<String> {
    let text = text.trim().trim_matches('"');
    if !text.to_ascii_lowercase().starts_with("v=spf1") {
        return Vec::new();
    }
    text.split_whitespace()
        .filter_map(|term| {
            let lower = term.to_ascii_lowercase();
            lower
                .strip_prefix("include:")
                .or_else(|| lower.strip_prefix("redirect="))
                .map(str::to_owned)
        })
        // Macros (`%{d}`) cannot be resolved to a fixed name.
        .filter(|target| !target.contains('%'))
        .filter_map(|target| clean(&target))
        .collect()
}

/// Primary name server of an SOA record (`mname rname serial ...`).
pub(crate) fn soa_mname(value: &str) -> Option<String> {
    clean(value.split_whitespace().next()?)
}

/// Target of an HTTPS/SVCB record (`priority target params`); `.` means "self".
pub(crate) fn svcb_target(value: &str) -> Option<String> {
    let target = value.split_whitespace().nth(1)?;
    (target != ".").then(|| clean(target)).flatten()
}

/// Converts raw record edges to references.
pub(crate) fn references(edges: &[(String, String, Option<String>, String)]) -> Vec<Reference> {
    let mut found = Vec::new();
    for (owner, kind, target, value) in edges {
        let mut push = |kind: &'static str, target: Option<String>| {
            if let Some(target) = target.filter(|target| target != owner) {
                found.push(Reference {
                    owner: owner.clone(),
                    kind,
                    target,
                });
            }
        };
        match kind.as_str() {
            "CNAME" => push("cname", target.as_deref().and_then(clean)),
            "NS" => push("ns", target.as_deref().and_then(clean)),
            "MX" => push("mx", target.as_deref().and_then(clean)),
            "SRV" => push("srv", target.as_deref().and_then(clean)),
            "SOA" => push("soa", soa_mname(value)),
            "HTTPS" | "SVCB" => push("https", svcb_target(value)),
            "TXT" => {
                for target in spf_targets(value) {
                    push("spf", Some(target));
                }
            }
            _ => {}
        }
    }
    found
}

fn view(config: &ScopeConfig) -> String {
    if config.resolver_id.is_empty() {
        "system".to_owned()
    } else {
        config.resolver_id.clone()
    }
}

fn address_authorized(config: &ScopeConfig, ip: IpAddr) -> bool {
    config.ip_authorized(ip) || config.in_networks(ip)
}

/// Splits references into in-scope assets and outside-root relations. `depths`
/// maps origin domains to their depth; `addresses` are the known A/AAAA
/// answers of outside targets (a direct reference to a name that resolves into
/// our networks is a strong relation).
pub(crate) fn classify(
    config: &ScopeConfig,
    module: &str,
    references: &[Reference],
    depths: &BTreeMap<String, u8>,
    addresses: &BTreeMap<String, Vec<IpAddr>>,
    shared: &[String],
) -> (Vec<AssetUpsert>, Vec<Relation>) {
    let mut assets: BTreeMap<String, AssetUpsert> = BTreeMap::new();
    let mut relations = Vec::new();
    for reference in references {
        let depth = depths.get(&reference.owner).copied().unwrap_or(0) + 1;
        if let Some(suffix) = config.matching_suffix(&reference.target) {
            let asset = assets
                .entry(reference.target.clone())
                .or_insert_with(|| AssetUpsert {
                    domain: reference.target.clone(),
                    suffix: suffix.to_owned(),
                    source: module.to_owned(),
                    depth,
                    excluded: config.excluded(&reference.target),
                });
            asset.depth = asset.depth.min(depth);
            continue;
        }
        let Some(root) = registrable_root(&reference.target) else {
            continue;
        };
        if shared_infrastructure(&root, shared) || config.excluded(&root) {
            continue;
        }
        let strong = reference.direct()
            && addresses
                .get(&reference.target)
                .is_some_and(|list| list.iter().any(|ip| address_authorized(config, *ip)));
        relations.push(Relation {
            root,
            module: module.to_owned(),
            relation: reference.kind.to_owned(),
            strong,
            sample: reference.owner.clone(),
            depth,
        });
    }
    (assets.into_values().collect(), relations)
}

pub(crate) async fn dns_graph(
    es: &ElasticsearchService,
    config: &ScopeConfig,
    scope: Uuid,
    limit: usize,
    shared: &[String],
) -> Result<Output, String> {
    let mut output = Output::default();
    let max_depth = config.budget.max_depth;
    if max_depth == 0 {
        return Ok(output);
    }
    let view = view(config);
    let mut after: Option<String> = None;
    let mut assets: BTreeMap<String, AssetUpsert> = BTreeMap::new();
    let mut outside: Vec<Reference> = Vec::new();
    let mut depths: BTreeMap<String, u8> = BTreeMap::new();
    loop {
        let page = es
            .feedback_origins(scope, max_depth, after.as_deref(), ORIGIN_PAGE)
            .await?;
        if page.is_empty() {
            break;
        }
        after = page.last().map(|(domain, _)| domain.clone());
        output.scanned += page.len();
        let names: Vec<String> = page.iter().map(|(domain, _)| domain.clone()).collect();
        depths.extend(page.iter().cloned());
        let edges = es.current_reference_records(&names, &view).await?;
        let refs = references(&edges);
        let (inside, others): (Vec<_>, Vec<_>) = refs
            .into_iter()
            .partition(|reference| config.matching_suffix(&reference.target).is_some());
        let (new_assets, _) = classify(
            config,
            MODULE_DNS_GRAPH,
            &inside,
            &depths,
            &BTreeMap::new(),
            shared,
        );
        for asset in new_assets {
            assets.entry(asset.domain.clone()).or_insert(asset);
        }
        outside.extend(others);
        if outside.len() > MAX_RELATIONS_PER_RUN {
            output.truncated = true;
            break;
        }
        if output.scanned >= limit {
            output.truncated = page.len() == ORIGIN_PAGE;
            break;
        }
        if page.len() < ORIGIN_PAGE {
            break;
        }
    }
    let targets: Vec<String> = outside
        .iter()
        .filter(|reference| reference.direct())
        .map(|reference| reference.target.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let addresses = es.current_name_addresses(&targets, &view).await?;
    let (_, relations) = classify(
        config,
        MODULE_DNS_GRAPH,
        &outside,
        &depths,
        &addresses,
        shared,
    );
    output.assets = assets.into_values().collect();
    output.relations = relations;
    Ok(output)
}

pub(crate) async fn tls_san(
    es: &ElasticsearchService,
    config: &ScopeConfig,
    limit: usize,
    shared: &[String],
) -> Result<Output, String> {
    let mut output = Output::default();
    if config.budget.max_depth == 0 {
        return Ok(output);
    }
    let networks: Vec<String> = config
        .authorized_cidrs
        .iter()
        .chain(config.networks.iter())
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let (names, truncated) = es.certificate_names_in_networks(&networks, limit).await?;
    output.truncated = truncated;
    output.scanned = names.len();
    let mut assets: BTreeMap<String, AssetUpsert> = BTreeMap::new();
    for (raw, sample) in names {
        let trimmed = raw.trim_start_matches("*.");
        if trimmed.parse::<IpAddr>().is_ok() {
            continue;
        }
        let Some(name) = clean(trimmed) else { continue };
        if let Some(suffix) = config.matching_suffix(&name) {
            assets.entry(name.clone()).or_insert_with(|| AssetUpsert {
                suffix: suffix.to_owned(),
                source: MODULE_TLS_SAN.to_owned(),
                depth: 1,
                excluded: config.excluded(&name),
                domain: name,
            });
            continue;
        }
        let Some(root) = registrable_root(&name) else {
            continue;
        };
        if shared_infrastructure(&root, shared) || config.excluded(&root) {
            continue;
        }
        output.relations.push(Relation {
            root,
            module: MODULE_TLS_SAN.to_owned(),
            relation: "san".into(),
            strong: true,
            sample: if sample.is_empty() { name } else { sample },
            depth: 1,
        });
    }
    output.assets = assets.into_values().collect();
    Ok(output)
}

/// Hostnames that a page links to (`http(s)://host`, `//host`), lowercased.
pub(crate) fn body_hostnames(body: &str) -> BTreeSet<String> {
    static URL: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let url = URL.get_or_init(|| {
        regex::Regex::new(
            r"(?i)(?:https?:)?//((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9])",
        )
        .expect("static regex")
    });
    url.captures_iter(body)
        .filter_map(|capture| clean(&capture[1]))
        .collect()
}

/// `web_harvest`: host names that stored pages of endpoints inside the scope's
/// networks link to. In-scope names become assets; outside roots are only
/// weak relations (a link proves nothing about ownership) and need several
/// linking endpoints before they are recorded.
pub(crate) async fn web_harvest(
    es: &ElasticsearchService,
    config: &ScopeConfig,
    shared: &[String],
) -> Result<Output, String> {
    let mut output = Output::default();
    if config.budget.max_depth == 0 {
        return Ok(output);
    }
    let networks: Vec<String> = config
        .authorized_cidrs
        .iter()
        .chain(config.networks.iter())
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut assets: BTreeMap<String, AssetUpsert> = BTreeMap::new();
    let mut linking: BTreeMap<String, (BTreeSet<String>, String)> = BTreeMap::new();
    let mut after: Option<String> = None;
    loop {
        let page = es
            .http_bodies_in_networks(&networks, after.as_deref(), BODY_PAGE)
            .await?;
        let full = page.len() == BODY_PAGE;
        for (key, _, body) in &page {
            output.scanned += 1;
            for name in body_hostnames(body) {
                if let Some(suffix) = config.matching_suffix(&name) {
                    assets.entry(name.clone()).or_insert_with(|| AssetUpsert {
                        suffix: suffix.to_owned(),
                        source: MODULE_WEB_HARVEST.to_owned(),
                        depth: 1,
                        excluded: config.excluded(&name),
                        domain: name,
                    });
                } else if let Some(root) = registrable_root(&name)
                    && !shared_infrastructure(&root, shared)
                    && !config.excluded(&root)
                {
                    let entry = linking
                        .entry(root)
                        .or_insert_with(|| (BTreeSet::new(), name.clone()));
                    entry.0.insert(key.clone());
                }
            }
        }
        after = page.last().map(|(key, _, _)| key.clone());
        if output.scanned >= MAX_BODIES_PER_RUN {
            output.truncated = full;
            break;
        }
        if !full {
            break;
        }
    }
    output.relations = linking
        .into_iter()
        .filter(|(_, (endpoints, _))| endpoints.len() >= MIN_LINKING_ENDPOINTS)
        .take(MAX_RELATIONS_PER_RUN)
        .map(|(root, (_, sample))| Relation {
            root,
            module: MODULE_WEB_HARVEST.to_owned(),
            relation: "link".into(),
            strong: false,
            sample,
            depth: 1,
        })
        .collect();
    output.assets = assets.into_values().collect();
    Ok(output)
}

/// Data scope of the scope owner's searches: administrators see the global
/// view, everyone else only their own assets.
pub(crate) async fn owner_data_scope(
    pool: &Pool,
    owner: i32,
) -> Result<(&'static str, i32), String> {
    let role: Option<i32> = pool
        .get()
        .await
        .map_err(|error| error.to_string())?
        .query_opt("SELECT role FROM users WHERE id=$1", &[&owner])
        .await
        .map_err(|error| error.to_string())?
        .map(|row| row.get(0));
    Ok(match role {
        Some(crate::access::ADMIN) => ("global", 0),
        _ => ("user", owner),
    })
}

/// `inventory_query`: the user's own asset searches vouch for ownership, so the
/// certificate names of the matched endpoints are seeds. In-scope names become
/// assets; other registrable roots are strong relations (admitted per the
/// scope's inclusion policy).
pub(crate) async fn inventory_query(
    es: &ElasticsearchService,
    config: &ScopeConfig,
    data_scope: (&str, i32),
    limit: usize,
    shared: &[String],
) -> Result<Output, String> {
    use crate::handlers::search_dsl::{ElasticsearchCompilation, parse_and_compile_elasticsearch};
    let mut output = Output::default();
    let mut assets: BTreeMap<String, AssetUpsert> = BTreeMap::new();
    let mut roots: BTreeMap<String, Relation> = BTreeMap::new();
    for query in &config.inventory_queries {
        let filter = match parse_and_compile_elasticsearch(query) {
            Ok(ElasticsearchCompilation::Supported(filter))
            | Ok(ElasticsearchCompilation::RequiresElasticsearch(filter)) => filter,
            _ => continue,
        };
        let remaining = limit.saturating_sub(output.scanned);
        if remaining == 0 {
            output.truncated = true;
            break;
        }
        let (names, truncated) = es
            .certificate_names_for_filter(data_scope.0, data_scope.1, filter, remaining)
            .await?;
        output.truncated |= truncated;
        output.scanned += names.len();
        for (raw, sample) in names {
            let trimmed = raw.trim_start_matches("*.");
            if trimmed.parse::<IpAddr>().is_ok() {
                continue;
            }
            let Some(name) = clean(trimmed) else { continue };
            if let Some(suffix) = config.matching_suffix(&name) {
                assets.entry(name.clone()).or_insert_with(|| AssetUpsert {
                    suffix: suffix.to_owned(),
                    source: MODULE_INVENTORY_QUERY.to_owned(),
                    depth: 0,
                    excluded: config.excluded(&name),
                    domain: name,
                });
                continue;
            }
            let Some(root) = registrable_root(&name) else {
                continue;
            };
            if shared_infrastructure(&root, shared) || config.excluded(&root) {
                continue;
            }
            roots.entry(root.clone()).or_insert_with(|| Relation {
                root,
                module: MODULE_INVENTORY_QUERY.to_owned(),
                relation: "query".into(),
                strong: true,
                sample: if sample.is_empty() { name } else { sample },
                depth: 1,
            });
        }
    }
    output.assets = assets.into_values().collect();
    output.relations = roots.into_values().take(MAX_RELATIONS_PER_RUN).collect();
    Ok(output)
}

/// Upgrades pending roots whose own names already resolve into the scope's
/// networks (plan §6.5 "A/AAAA 落在授权网段"). Returns strong relations.
pub(crate) async fn network_relations(
    es: &ElasticsearchService,
    config: &ScopeConfig,
    roots: &[String],
) -> Result<Vec<Relation>, String> {
    let included: Vec<String> = config
        .authorized_cidrs
        .iter()
        .chain(config.networks.iter())
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if included.is_empty() || roots.is_empty() {
        return Ok(Vec::new());
    }
    let view = view(config);
    let mut relations = Vec::new();
    for chunk in roots.chunks(64) {
        let should: Vec<Value> = chunk
            .iter()
            .flat_map(|root| {
                [
                    json!({"term": {"domain": root}}),
                    json!({"wildcard": {"domain": format!("*.{root}")}}),
                ]
            })
            .collect();
        let matcher = crate::cdn::active_matcher();
        let mut must_not: Vec<Value> = config
            .excluded_cidrs
            .iter()
            .map(|net| json!({"term": {"ip": net.to_string()}}))
            .collect();
        for cidr in matcher.dedicated_cidrs_v4() {
            must_not.push(json!({"term": {"ip": cidr.to_string()}}));
        }
        for cidr in matcher.dedicated_cidrs_v6() {
            must_not.push(json!({"term": {"ip": cidr.to_string()}}));
        }
        let query = json!({
            "size": 0, "track_total_hits": false,
            "query": {"bool": {"filter": [
                {"term": {"tenant_id": "default"}}, {"term": {"state": "active"}},
                {"term": {"dns_view_id": view}}, {"terms": {"record_type": ["A", "AAAA"]}},
                {"bool": {"should": included.iter().map(|net| json!({"term": {"ip": net}})).collect::<Vec<_>>(),
                          "minimum_should_match": 1}},
                {"bool": {"should": should, "minimum_should_match": 1}}
            ], "must_not": must_not}},
            "aggs": {"domains": {"composite": {"size": 1000, "sources": [{"name": {"terms": {"field": "domain"}}}]}}}
        });
        let (names, _) = es.record_domains(query, 5_000).await?;
        for name in names {
            if let Some(root) = chunk.iter().find(|root| super::config::within(&name, root)) {
                relations.push(Relation {
                    root: root.clone(),
                    module: MODULE_DNS_GRAPH.to_owned(),
                    relation: "authorized_ip".into(),
                    strong: true,
                    sample: name,
                    depth: 1,
                });
            }
        }
    }
    Ok(relations)
}

/// Runs a feedback module end to end: collect → store assets → record related
/// roots → admit pending ones. Returns the job summary.
#[allow(clippy::too_many_arguments)] // job identity + shared services
pub(crate) async fn run(
    pool: &Pool,
    es: &ElasticsearchService,
    module: &str,
    scope: Uuid,
    owner: i32,
    config: &ScopeConfig,
    limit: usize,
    shared: &[String],
) -> Result<Value, String> {
    let output = match module {
        MODULE_DNS_GRAPH => dns_graph(es, config, scope, limit, shared).await?,
        MODULE_TLS_SAN => tls_san(es, config, limit, shared).await?,
        MODULE_WEB_HARVEST => web_harvest(es, config, shared).await?,
        MODULE_INVENTORY_QUERY => {
            let data_scope = owner_data_scope(pool, owner).await?;
            inventory_query(es, config, data_scope, limit, shared).await?
        }
        _ => return Err(format!("unknown feedback module {module}")),
    };
    let mut relations = output.relations;
    if module == MODULE_DNS_GRAPH {
        let pending: Vec<String> = pool
            .get()
            .await
            .map_err(|error| error.to_string())?
            .query(
                "SELECT root FROM domain_related_root WHERE scope_id=$1 AND status='pending' AND NOT strong
                 ORDER BY updated_at LIMIT 500",
                &[&scope],
            )
            .await
            .map_err(|error| error.to_string())?
            .iter()
            .map(|row| row.get(0))
            .collect();
        relations.extend(network_relations(es, config, &pending).await?);
    }
    relations.truncate(MAX_RELATIONS_PER_RUN);
    let assets = super::modules::drop_globally_excluded(pool, output.assets).await?;
    let outcome = es.upsert_domain_assets(scope, owner, &assets).await?;
    let recorded = super::related::record(pool, config, scope, relations)
        .await
        .map_err(|error| error.code.to_owned())?;
    let (admitted, held) = super::related::admit_pending(pool, es, scope)
        .await
        .map_err(|error| error.code.to_owned())?;
    Ok(json!({
        "scanned": output.scanned, "stored": assets.len(), "new_domains": outcome.created.len(),
        "related_roots": recorded, "auto_included": admitted, "held_by_quota": held,
        "truncated": output.truncated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ScopeConfig {
        ScopeConfig {
            domains: ["example.com".into()].into(),
            authorized_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
            ..Default::default()
        }
        .normalize()
        .unwrap()
    }

    #[test]
    fn page_links_yield_normalized_hostnames() {
        let body = r#"<a href="https://App.Example.com/login">x</a>
            <script src="//cdn.Vendor.net/lib.js"></script> http://203.0.113.9/x
            <img src='http://assets.example.com:8443/a.png'> mailto:a@mail.example.com
            https://localhost/ https://intranet/ https://a..b.com/ //x.y-.com"#;
        assert_eq!(
            body_hostnames(body).into_iter().collect::<Vec<_>>(),
            vec!["app.example.com", "assets.example.com", "cdn.vendor.net"]
        );
        assert!(body_hostnames("no links here, example.com alone").is_empty());
    }

    #[test]
    fn spf_includes_and_redirects_become_targets() {
        let record = "\"v=spf1 ip4:203.0.113.0/24 include:_spf.Vendor.net include:%{d}.x.net redirect=spf.other.org ~all\"";
        assert_eq!(spf_targets(record), vec!["vendor.net", "spf.other.org"]);
        assert!(spf_targets("google-site-verification=abc").is_empty());
    }

    #[test]
    fn soa_and_svcb_values_yield_targets() {
        assert_eq!(
            soa_mname("ns1.example.net. hostmaster.example.com. 1 7200 900 1209600 300").as_deref(),
            Some("ns1.example.net")
        );
        assert_eq!(
            svcb_target("1 cdn.vendor.net. alpn=h2").as_deref(),
            Some("cdn.vendor.net")
        );
        assert_eq!(svcb_target("1 . alpn=h2"), None);
    }

    #[test]
    fn references_skip_self_and_unparseable_records() {
        let edges = vec![
            (
                "www.example.com".into(),
                "CNAME".into(),
                Some("edge.vendor.net".into()),
                "edge.vendor.net".into(),
            ),
            (
                "www.example.com".into(),
                "CNAME".into(),
                Some("www.example.com".into()),
                "www.example.com".into(),
            ),
            (
                "example.com".into(),
                "TXT".into(),
                None,
                "v=spf1 include:spf.vendor.net -all".into(),
            ),
            (
                "example.com".into(),
                "CAA".into(),
                None,
                "0 issue \"ca.test\"".into(),
            ),
        ];
        let found = references(&edges);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].kind, "cname");
        assert_eq!(found[1].kind, "spf");
        assert!(!found[1].direct());
    }

    #[test]
    fn classification_separates_scope_names_weak_and_strong_roots() {
        let config = config();
        let refs = vec![
            Reference {
                owner: "www.example.com".into(),
                kind: "cname",
                target: "origin.example.com".into(),
            },
            Reference {
                owner: "www.example.com".into(),
                kind: "cname",
                target: "app.partner.net".into(),
            },
            Reference {
                owner: "www.example.com".into(),
                kind: "cname",
                target: "cdn.edge.akamai.net".into(),
            },
            Reference {
                owner: "example.com".into(),
                kind: "spf",
                target: "mail.sender.org".into(),
            },
            Reference {
                owner: "example.com".into(),
                kind: "mx",
                target: "mx.remote.org".into(),
            },
            Reference {
                owner: "example.com".into(),
                kind: "cname",
                target: "t.azurewebsites.net".into(),
            },
        ];
        let depths = BTreeMap::from([
            ("www.example.com".to_owned(), 0),
            ("example.com".to_owned(), 1),
        ]);
        let addresses = BTreeMap::from([
            (
                "app.partner.net".to_owned(),
                vec!["203.0.113.9".parse().unwrap()],
            ),
            (
                "mx.remote.org".to_owned(),
                vec!["198.51.100.1".parse().unwrap()],
            ),
            (
                "mail.sender.org".to_owned(),
                vec!["203.0.113.10".parse().unwrap()],
            ),
        ]);
        let (assets, relations) =
            classify(&config, MODULE_DNS_GRAPH, &refs, &depths, &addresses, &[]);
        assert_eq!(assets.len(), 1);
        assert_eq!(
            (assets[0].domain.as_str(), assets[0].depth),
            ("origin.example.com", 1)
        );
        let by_root: BTreeMap<_, _> = relations.iter().map(|r| (r.root.as_str(), r)).collect();
        assert!(
            by_root["partner.net"].strong,
            "CNAME target resolving into our network"
        );
        assert!(
            !by_root["remote.org"].strong,
            "resolves outside our network"
        );
        assert!(!by_root["sender.org"].strong, "SPF is never strong");
        assert_eq!(by_root["sender.org"].depth, 2);
        assert_eq!(
            relations.len(),
            3,
            "shared infrastructure and private suffixes are dropped"
        );
    }
}

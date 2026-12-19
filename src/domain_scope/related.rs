//! Related roots: registrable domains seen outside a scope that are linked to
//! it (plan §6.5). Strong relations are admitted automatically under the
//! scope's policy and guard rails; the rest wait for a human decision.
//! Admission only widens discovery and resolution — port scans stay bound to
//! the authorized networks.
use super::config::{RootInclusion, ScopeConfig, within};
use super::store::Scope;
use super::{AssetUpsert, Error, Result, SOURCE_RELATED_ROOT};
use crate::elasticsearch::ElasticsearchService;
use chrono::{DateTime, Utc};
use deadpool_postgres::{GenericClient, Pool};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use uuid::Uuid;

pub const MAX_REASONS: usize = 20;
/// Roots admitted per scheduler tick, so one scope cannot monopolise a tick.
const ADMIT_PER_TICK: i64 = 500;

/// Hosting, CDN, mail/DNS-hosting and PKI domains that tell nothing about who
/// operates a name. Matched by suffix; the global list is extendable at runtime.
const SHARED_INFRASTRUCTURE: &[&str] = &[
    "akamai.net",
    "akamaiedge.net",
    "akamaihd.net",
    "akamaitechnologies.com",
    "edgekey.net",
    "edgesuite.net",
    "amazonaws.com",
    "awsdns-00.com",
    "awsglobalaccelerator.com",
    "aliyuncs.com",
    "alicdn.com",
    "aliyun.com",
    "azure.com",
    "azure-dns.com",
    "azure-dns.net",
    "azure-dns.org",
    "azureedge.net",
    "azurefd.net",
    "trafficmanager.net",
    "windows.net",
    "microsoft.com",
    "office.com",
    "office365.com",
    "outlook.com",
    "protection.outlook.com",
    "live.com",
    "google.com",
    "googlehosted.com",
    "googlemail.com",
    "googleusercontent.com",
    "gstatic.com",
    "1e100.net",
    "ghs.googlehosted.com",
    "cloudflare.com",
    "cloudflare.net",
    "cloudflaressl.com",
    "fastly.net",
    "fastlylb.net",
    "cdn77.org",
    "stackpathdns.com",
    "incapdns.net",
    "imperva.com",
    "sucuri.net",
    "b-cdn.net",
    "kxcdn.com",
    "cdn.cloudflare.net",
    "digicert.com",
    "digicert-dns.com",
    "letsencrypt.org",
    "sectigo.com",
    "comodoca.com",
    "godaddy.com",
    "domaincontrol.com",
    "secureserver.net",
    "ocsp.int-x3.letsencrypt.org",
    "verisign.com",
    "verisign-grs.com",
    "entrust.net",
    "globalsign.com",
    "globalsign.net",
    "msocsp.com",
    "symcd.com",
    "symcb.com",
    "dnsv1.com",
    "dnspod.net",
    "dnspod.com",
    "dnsv2.com",
    "dnsv3.com",
    "dnsv5.com",
    "myhuaweicloud.com",
    "huaweicloud.com",
    "qcloud.com",
    "myqcloud.com",
    "tencent-cloud.net",
    "cdn.dnsv1.com",
    "ultradns.net",
    "ultradns.com",
    "ultradns.org",
    "nsone.net",
    "dynect.net",
    "dns-parking.com",
    "registrar-servers.com",
    "namecheap.com",
    "name-services.com",
    "hichina.com",
    "alidns.com",
    "mailgun.org",
    "sendgrid.net",
    "mandrillapp.com",
    "mcsv.net",
    "mcdlv.net",
    "amazonses.com",
    "zendesk.com",
    "salesforce.com",
    "force.com",
    "hubspot.com",
    "shopify.com",
    "myshopify.com",
    "wordpress.com",
    "wpengine.com",
    "github.io",
    "githubusercontent.com",
    "herokuapp.com",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "workers.dev",
];

/// Whether `root` is a shared hosting/CDN/PKI domain (built-in plus CDN rules plus `extra`).
pub fn shared_infrastructure(root: &str, extra: &[String]) -> bool {
    let matcher = crate::cdn::active_matcher();
    SHARED_INFRASTRUCTURE
        .iter()
        .copied()
        .chain(
            matcher
                .shared_infrastructure_roots()
                .iter()
                .map(String::as_str),
        )
        .chain(extra.iter().map(String::as_str))
        .any(|entry| within(root, entry))
}

/// The registrable domain (eTLD+1) of `name`, or `None` for suffixes themselves,
/// unknown suffixes and names under *private* public-suffix entries such as
/// `azurewebsites.net` (shared hosting, not an organisation's own root).
pub fn registrable_root(name: &str) -> Option<String> {
    let suffix = psl::suffix(name.as_bytes())?;
    // Unlisted TLDs (typos, internal names) have no type and are not trusted.
    if suffix.typ() != Some(psl_types::Type::Icann) {
        return None;
    }
    psl::domain_str(name).map(str::to_owned)
}

/// Operator-maintained additions to the built-in shared-infrastructure list
/// (`runtime_configuration` namespace `domain_discovery`, key `shared_infrastructure`).
pub(crate) async fn global_shared_extra(pool: &Pool) -> Vec<String> {
    super::runtime::read(pool).await.shared_infrastructure
}

/// One observation linking an outside root to the scope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Relation {
    pub root: String,
    /// Module that observed it (`dns_graph`, `tls_san`, ...).
    pub module: String,
    /// `cname`, `mx`, `ns`, `srv`, `soa`, `spf`, `san` or `authorized_ip`.
    pub relation: String,
    pub strong: bool,
    /// The in-scope (or in-network) name that led to the root.
    pub sample: String,
    /// Depth the root itself would have (origin depth + 1).
    pub depth: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Include { passive_only: bool },
    Hold(&'static str),
}

/// Policy of plan §6.5: strong relation, depth below the limit, and quota left.
pub fn decide(
    inclusion: RootInclusion,
    strong: bool,
    root_depth: u8,
    max_depth: u8,
    quota_left: u32,
) -> Decision {
    if inclusion == RootInclusion::Manual {
        return Decision::Hold("manual");
    }
    if !strong {
        return Decision::Hold("weak_relation");
    }
    if root_depth > max_depth {
        return Decision::Hold("depth_limit");
    }
    if quota_left == 0 {
        return Decision::Hold("daily_quota");
    }
    Decision::Include {
        passive_only: inclusion == RootInclusion::AutoPassive,
    }
}

fn merge_reasons(existing: &Value, incoming: &[Relation]) -> Value {
    let mut reasons: Vec<Value> = existing.as_array().cloned().unwrap_or_default();
    for relation in incoming {
        let reason = json!({
            "module": relation.module, "relation": relation.relation,
            "strong": relation.strong, "sample": relation.sample,
        });
        // Same (module, relation, sample) only refreshes its timestamp.
        reasons.retain(|old| {
            !(old["module"] == reason["module"]
                && old["relation"] == reason["relation"]
                && old["sample"] == reason["sample"])
        });
        let mut reason = reason;
        reason["observed_at"] = json!(Utc::now());
        reasons.push(reason);
    }
    let excess = reasons.len().saturating_sub(MAX_REASONS);
    reasons.drain(..excess);
    json!(reasons)
}

/// Stores relations for roots outside the scope. Existing decisions
/// (included/ignored/revoked) are kept; only evidence is refreshed.
pub(crate) async fn record(
    pool: &Pool,
    config: &ScopeConfig,
    scope: Uuid,
    relations: Vec<Relation>,
) -> Result<usize> {
    let mut by_root: BTreeMap<String, Vec<Relation>> = BTreeMap::new();
    for relation in relations {
        // Names already in scope or explicitly excluded never become related roots.
        if config.matching_suffix(&relation.root).is_some() || config.excluded(&relation.root) {
            continue;
        }
        by_root
            .entry(relation.root.clone())
            .or_default()
            .push(relation);
    }
    if by_root.is_empty() {
        return Ok(0);
    }
    let client = pool.get().await?;
    let mut written = 0;
    let roots: Vec<String> = by_root.keys().cloned().collect();
    for chunk in roots.chunks(500) {
        let existing: BTreeMap<String, (Value, bool, i16)> = client
            .query(
                "SELECT root, reasons, strong, depth FROM domain_related_root
                 WHERE scope_id=$1 AND root = ANY($2)",
                &[&scope, &chunk],
            )
            .await?
            .iter()
            .map(|row| {
                (
                    row.get("root"),
                    (row.get("reasons"), row.get("strong"), row.get("depth")),
                )
            })
            .collect();
        // The global DNS exclusion list also applies to related roots.
        let blocked: Vec<String> = client
            .query(
                "SELECT d FROM unnest($1::TEXT[]) d WHERE dns_domain_excluded(d)",
                &[&chunk],
            )
            .await?
            .iter()
            .map(|row| row.get(0))
            .collect();
        let (mut names, mut stronger, mut depths, mut reasons) = (vec![], vec![], vec![], vec![]);
        for root in chunk.iter().filter(|root| !blocked.contains(root)) {
            let incoming = &by_root[root];
            let (old_reasons, old_strong, old_depth) =
                existing
                    .get(root)
                    .cloned()
                    .unwrap_or((json!([]), false, i16::MAX));
            names.push(root.clone());
            stronger.push(old_strong || incoming.iter().any(|r| r.strong));
            depths.push(
                incoming
                    .iter()
                    .map(|r| i16::from(r.depth))
                    .min()
                    .unwrap_or(1)
                    .min(old_depth),
            );
            reasons.push(merge_reasons(&old_reasons, incoming));
        }
        written += client
            .execute(
                "INSERT INTO domain_related_root (scope_id, root, strong, depth, reasons)
                 SELECT $1, r.root, r.strong, r.depth, r.reasons
                 FROM unnest($2::TEXT[], $3::BOOLEAN[], $4::SMALLINT[], $5::JSONB[]) AS r(root, strong, depth, reasons)
                 ON CONFLICT (scope_id, root) DO UPDATE SET
                     strong = EXCLUDED.strong, depth = EXCLUDED.depth,
                     reasons = EXCLUDED.reasons, updated_at = NOW()",
                &[&scope, &names, &stronger, &depths, &reasons],
            )
            .await? as usize;
    }
    Ok(written)
}

fn related_asset(root: &str, depth: u8) -> AssetUpsert {
    AssetUpsert {
        domain: root.to_owned(),
        suffix: root.to_owned(),
        source: SOURCE_RELATED_ROOT.to_owned(),
        depth,
        excluded: false,
    }
}

/// Admits pending strong roots of one scope under the daily quota. The scope
/// revision is deliberately not bumped: widening the suffix list keeps
/// in-flight tasks valid. Returns (admitted, held_by_quota).
pub(crate) async fn admit_pending(
    pool: &Pool,
    es: &ElasticsearchService,
    scope_id: Uuid,
) -> Result<(usize, usize)> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let Some(row) = tx
        .query_opt(
            "SELECT * FROM domain_scope WHERE id=$1 AND deleted_at IS NULL AND enabled FOR UPDATE",
            &[&scope_id],
        )
        .await?
    else {
        return Ok((0, 0));
    };
    let scope = Scope::from_row(&row)?;
    let config = &scope.config;
    if config.root_inclusion == RootInclusion::Manual || config.mode == super::config::Mode::Paused
    {
        return Ok((0, 0));
    }
    let used: i64 = tx
        .query_one(
            "SELECT COUNT(*) FROM domain_related_root
             WHERE scope_id=$1 AND status='auto_included' AND decided_at > NOW() - INTERVAL '24 hours'",
            &[&scope_id],
        )
        .await?
        .get(0);
    let quota_left = i64::from(config.max_auto_roots_per_day).saturating_sub(used);
    let candidates = tx
        .query(
            "SELECT root, depth FROM domain_related_root
             WHERE scope_id=$1 AND status='pending' AND strong
               AND NOT dns_domain_excluded(root)
             ORDER BY depth, updated_at LIMIT $2",
            &[&scope_id, &(quota_left.clamp(0, ADMIT_PER_TICK) + 1)],
        )
        .await?;
    let mut next = config.clone();
    let mut admitted = Vec::new();
    let mut held = 0;
    for candidate in &candidates {
        let root: String = candidate.get("root");
        let depth = candidate.get::<_, i16>("depth") as u8;
        let left = quota_left.saturating_sub(admitted.len() as i64).max(0) as u32;
        match decide(
            config.root_inclusion,
            true,
            depth,
            config.budget.max_depth,
            left,
        ) {
            Decision::Include { passive_only } => {
                next.included_roots.insert(root.clone());
                admitted.push((root, depth, passive_only));
            }
            Decision::Hold(_) => held += 1,
        }
    }
    if held > 0 {
        tx.execute(
            "UPDATE domain_related_root SET pending_reason='daily_quota'
             WHERE scope_id=$1 AND status='pending' AND strong AND root = ANY($2)",
            &[
                &scope_id,
                &candidates
                    .iter()
                    .skip(admitted.len())
                    .map(|r| r.get::<_, String>("root"))
                    .collect::<Vec<_>>(),
            ],
        )
        .await?;
    }
    if admitted.is_empty() {
        tx.commit().await?;
        return Ok((0, held));
    }
    let next = next.normalize().map_err(Error::invalid)?;
    let assets: Vec<AssetUpsert> = admitted
        .iter()
        .map(|(root, depth, _)| related_asset(root, *depth))
        .collect();
    es.upsert_domain_assets(scope.id, scope.owner_id, &assets)
        .await
        .map_err(|error| {
            tracing::warn!(event = "RelatedRootSeedFailed", %error);
            Error::unavailable()
        })?;
    for (root, _, passive) in &admitted {
        tx.execute(
            "UPDATE domain_related_root SET status='auto_included', passive_only=$3, pending_reason=NULL,
                 decided_at=NOW(), decided_by=NULL, updated_at=NOW() WHERE scope_id=$1 AND root=$2",
            &[&scope_id, root, passive],
        )
        .await?;
    }
    tx.execute(
        "UPDATE domain_scope SET config=$2, updated_at=NOW() WHERE id=$1",
        &[&scope_id, &json!(next)],
    )
    .await?;
    super::scheduler::system_audit(
        &tx,
        "domain_related_root.auto_include",
        &scope_id.to_string(),
        json!({"roots": admitted.iter().map(|(root, ..)| root).take(50).collect::<Vec<_>>(),
               "count": admitted.len(), "held_by_quota": held}),
    )
    .await?;
    tx.commit().await?;
    Ok((admitted.len(), held))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Include,
    Ignore,
    Revoke,
}

impl Action {
    pub fn audit_name(self) -> &'static str {
        match self {
            Self::Include => "domain_related_root.include",
            Self::Ignore => "domain_related_root.ignore",
            Self::Revoke => "domain_related_root.revoke",
        }
    }
}

/// Applies a human decision. Include widens the scope without a revision bump;
/// revoke narrows it and bumps the revision so in-flight work is discarded.
pub(crate) async fn decide_manually(
    client: &mut deadpool_postgres::Client,
    es: &ElasticsearchService,
    scope_id: Uuid,
    root: &str,
    action: Action,
    user_id: i32,
) -> Result<()> {
    let tx = client.transaction().await?;
    let row = tx
        .query_opt(
            "SELECT * FROM domain_scope WHERE id=$1 AND deleted_at IS NULL FOR UPDATE",
            &[&scope_id],
        )
        .await?
        .ok_or_else(Error::missing)?;
    let scope = Scope::from_row(&row)?;
    let current = tx
        .query_opt(
            "SELECT status, depth FROM domain_related_root WHERE scope_id=$1 AND root=$2 FOR UPDATE",
            &[&scope_id, &root],
        )
        .await?
        .ok_or_else(|| Error::status(actix_web::http::StatusCode::NOT_FOUND, "related_root_not_found"))?;
    let status: String = current.get("status");
    let depth = current.get::<_, i16>("depth") as u8;
    let conflict = |code| Error::status(actix_web::http::StatusCode::CONFLICT, code);
    let mut config = scope.config.clone();
    let new_status = match action {
        Action::Include => {
            if matches!(status.as_str(), "auto_included" | "included") {
                return Err(conflict("already_included"));
            }
            if config.excluded(root) {
                return Err(conflict("root_excluded"));
            }
            config.included_roots.insert(root.to_owned());
            "included"
        }
        Action::Ignore => {
            if status != "pending" {
                return Err(conflict("not_pending"));
            }
            "ignored"
        }
        Action::Revoke => {
            if !matches!(status.as_str(), "auto_included" | "included")
                || !config.included_roots.remove(root)
            {
                return Err(conflict("not_included"));
            }
            "revoked"
        }
    };
    tx.execute(
        "UPDATE domain_related_root SET status=$3, decided_by=$4, decided_at=NOW(), pending_reason=NULL,
             passive_only=FALSE, updated_at=NOW() WHERE scope_id=$1 AND root=$2",
        &[&scope_id, &root, &new_status, &user_id],
    )
    .await?;
    if action != Action::Ignore {
        let config = config.normalize().map_err(Error::invalid)?;
        let bump = i64::from(action == Action::Revoke);
        tx.execute(
            "UPDATE domain_scope SET config=$2, revision=revision+$3, updated_at=NOW() WHERE id=$1",
            &[&scope_id, &json!(config), &bump],
        )
        .await?;
    }
    let storage = |error: String| {
        tracing::warn!(event = "RelatedRootAssetUpdateFailed", %error);
        Error::unavailable()
    };
    match action {
        Action::Include => {
            es.upsert_domain_assets(scope.id, scope.owner_id, &[related_asset(root, depth)])
                .await
                .map_err(storage)?;
            es.set_suffix_excluded(scope.id, root, false)
                .await
                .map_err(storage)?;
        }
        Action::Revoke => es
            .set_suffix_excluded(scope.id, root, true)
            .await
            .map_err(storage)?,
        Action::Ignore => {}
    }
    tx.commit().await?;
    Ok(())
}

/// Related roots for the workspace tab, strongest and newest first.
pub(crate) async fn list(
    client: &impl GenericClient,
    scope: Uuid,
    status: Option<&str>,
    inclusion: RootInclusion,
    limit: i64,
    offset: i64,
) -> Result<Value> {
    let rows = client
        .query(
            "SELECT root, status, strong, depth, passive_only, reasons, pending_reason, decided_by,
                    decided_at, created_at, updated_at
             FROM domain_related_root
             WHERE scope_id=$1 AND ($2::TEXT IS NULL OR status=$2)
             ORDER BY (status='pending') DESC, strong DESC, updated_at DESC, root ASC LIMIT $3 OFFSET $4",
            &[&scope, &status, &limit, &offset],
        )
        .await?;
    let counts = client.query_one(
        "SELECT COUNT(*) FILTER (WHERE $2::TEXT IS NULL OR status=$2), COUNT(*) FILTER (WHERE status='pending') FROM domain_related_root WHERE scope_id=$1",
        &[&scope, &status],
    ).await?;
    let total: i64 = counts.get(0);
    let pending: i64 = counts.get(1);
    let quota_used: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM domain_related_root
             WHERE scope_id=$1 AND status='auto_included' AND decided_at > NOW() - INTERVAL '24 hours'",
            &[&scope],
        )
        .await?
        .get(0);
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let state: String = row.get("status");
            let strong: bool = row.get("strong");
            let reason: Option<String> = row.get("pending_reason");
            let reason = (state == "pending").then(|| {
                reason.unwrap_or_else(|| {
                    if inclusion == RootInclusion::Manual {
                        "manual".into()
                    } else if !strong {
                        "weak_relation".into()
                    } else {
                        "awaiting_admission".into()
                    }
                })
            });
            json!({
                "root": row.get::<_, String>("root"), "status": state, "strong": strong,
                "depth": row.get::<_, i16>("depth"), "passive_only": row.get::<_, bool>("passive_only"),
                "reasons": row.get::<_, Value>("reasons"), "pending_reason": reason,
                "automatic": row.get::<_, Option<i32>>("decided_by").is_none()
                    && row.get::<_, Option<DateTime<Utc>>>("decided_at").is_some(),
                "decided_at": row.get::<_, Option<DateTime<Utc>>>("decided_at"),
                "created_at": row.get::<_, DateTime<Utc>>("created_at"),
                "updated_at": row.get::<_, DateTime<Utc>>("updated_at"),
            })
        })
        .collect();
    Ok(json!({"items": items, "quota_used": quota_used, "total": total, "pending": pending}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_roots_follow_the_public_suffix_list() {
        assert_eq!(
            registrable_root("a.b.example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            registrable_root("www.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            registrable_root("mail.example.com.cn").as_deref(),
            Some("example.com.cn")
        );
        assert_eq!(registrable_root("com"), None, "a bare suffix is not a root");
        assert_eq!(
            registrable_root("tenant.azurewebsites.net"),
            None,
            "private suffixes are shared hosting"
        );
        assert_eq!(
            registrable_root("host.internal"),
            None,
            "unlisted suffixes are untrusted"
        );
    }

    #[test]
    fn shared_infrastructure_matches_by_label_boundary() {
        assert!(shared_infrastructure("edge.akamai.net", &[]));
        assert!(shared_infrastructure("akamai.net", &[]));
        assert!(!shared_infrastructure("notakamai.net", &[]));
        assert!(shared_infrastructure(
            "vendor.example",
            &["vendor.example".into()]
        ));
    }

    #[test]
    fn auto_inclusion_needs_strength_depth_and_quota() {
        use RootInclusion::*;
        assert_eq!(
            decide(Auto, true, 1, 2, 5),
            Decision::Include {
                passive_only: false
            }
        );
        assert_eq!(
            decide(AutoPassive, true, 1, 2, 5),
            Decision::Include { passive_only: true }
        );
        assert_eq!(decide(Manual, true, 1, 2, 5), Decision::Hold("manual"));
        assert_eq!(
            decide(Auto, false, 1, 2, 5),
            Decision::Hold("weak_relation")
        );
        assert_eq!(decide(Auto, true, 3, 2, 5), Decision::Hold("depth_limit"));
        assert_eq!(decide(Auto, true, 2, 2, 0), Decision::Hold("daily_quota"));
    }

    #[test]
    fn reasons_are_deduplicated_and_capped() {
        let relation = |sample: &str| Relation {
            root: "other.net".into(),
            module: "dns_graph".into(),
            relation: "cname".into(),
            strong: true,
            sample: sample.into(),
            depth: 1,
        };
        let first = merge_reasons(
            &json!([]),
            &[relation("a.example.com"), relation("a.example.com")],
        );
        assert_eq!(first.as_array().unwrap().len(), 1);
        let many: Vec<Relation> = (0..MAX_REASONS + 5)
            .map(|i| relation(&format!("h{i}.example.com")))
            .collect();
        let capped = merge_reasons(&first, &many);
        let capped = capped.as_array().unwrap();
        assert_eq!(capped.len(), MAX_REASONS);
        assert_eq!(
            capped.last().unwrap()["sample"],
            format!("h{}.example.com", MAX_REASONS + 4)
        );
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_DATABASE_URL and STORAGE_TEST_CONFIG_PATH (isolated schema + ES indices)"]
    async fn live_admission_honours_quota_and_revocation() {
        let mut connection: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let (admin, task) = connection.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move { task.await.unwrap() });
        let schema = format!("related_root_{}", Uuid::new_v4().simple());
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        connection.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(
            connection,
            tokio_postgres::NoTls,
        ))
        .max_size(3)
        .build()
        .unwrap();
        let mut es_config =
            crate::config::Config::from_file(std::env::var("STORAGE_TEST_CONFIG_PATH").unwrap())
                .elasticsearch;
        es_config.dns_record_index = format!("nm-test-dns-records-{}", Uuid::new_v4().simple());
        let es = ElasticsearchService::new(es_config).unwrap();
        let init = concat!(env!("CARGO_MANIFEST_DIR"), "/source/database/init.sql");
        let (pool_task, es_task) = (pool.clone(), es.clone());
        let result = async move {
            let (pool, es) = (pool_task, es_task);
            crate::db::init_database_table(&pool, init).await.unwrap();
            let mut client = pool.get().await.unwrap();
            client
                .batch_execute(
                    "INSERT INTO users(id,username,password,role) VALUES (42,'owner','unused',2)",
                )
                .await
                .unwrap();
            let config = ScopeConfig {
                domains: ["example.com".into()].into(),
                max_auto_roots_per_day: 2,
                ..Default::default()
            }
            .normalize()
            .unwrap();
            let id = Uuid::now_v7();
            client
                .execute(
                    "INSERT INTO domain_scope (id,name,owner_id,config) VALUES ($1,'t',42,$2)",
                    &[&id, &json!(config)],
                )
                .await
                .unwrap();
            let relation = |root: &str, strong: bool| Relation {
                root: root.into(),
                module: "dns_graph".into(),
                relation: "cname".into(),
                strong,
                sample: "www.example.com".into(),
                depth: 1,
            };
            let written = record(
                &pool,
                &config,
                id,
                vec![
                    relation("a-partner.net", true),
                    relation("b-partner.net", true),
                    relation("c-partner.net", true),
                    relation("weak-partner.net", false),
                    relation("sub.example.com", true),
                ],
            )
            .await
            .unwrap();
            assert_eq!(written, 4, "names inside the scope are not related roots");
            // Re-recording is idempotent and never downgrades a strong relation.
            record(&pool, &config, id, vec![relation("a-partner.net", false)])
                .await
                .unwrap();

            assert_eq!(admit_pending(&pool, &es, id).await.unwrap(), (2, 1));
            assert_eq!(
                admit_pending(&pool, &es, id).await.unwrap().0,
                0,
                "quota is per 24h"
            );
            let row = client
                .query_one(
                    "SELECT config, revision FROM domain_scope WHERE id=$1",
                    &[&id],
                )
                .await
                .unwrap();
            let stored: ScopeConfig = serde_json::from_value(row.get("config")).unwrap();
            assert_eq!(stored.included_roots.len(), 2);
            let victim = stored.included_roots.iter().next().unwrap().clone();
            assert!(stored.suffixes.contains(&victim));
            assert_eq!(
                row.get::<_, i64>("revision"),
                1,
                "admission keeps in-flight work valid"
            );
            let listed = list(&client, id, Some("pending"), RootInclusion::Auto, 1000, 0)
                .await
                .unwrap();
            let pending: Vec<&str> = listed["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["root"].as_str().unwrap())
                .collect();
            assert_eq!(pending.len(), 2);
            assert_eq!(pending[1], "weak-partner.net");
            assert!(!stored.included_roots.contains(pending[0]));
            assert_eq!(listed["items"][0]["pending_reason"], "daily_quota");
            assert_eq!(listed["items"][1]["pending_reason"], "weak_relation");

            // Revocation narrows the scope, bumps the revision and excludes its assets.
            decide_manually(&mut client, &es, id, &victim, Action::Revoke, 42)
                .await
                .unwrap();
            let row = client
                .query_one(
                    "SELECT config, revision FROM domain_scope WHERE id=$1",
                    &[&id],
                )
                .await
                .unwrap();
            assert_eq!(row.get::<_, i64>("revision"), 2);
            let stored: ScopeConfig = serde_json::from_value(row.get("config")).unwrap();
            assert!(!stored.suffixes.contains(&victim));
            assert!(
                decide_manually(&mut client, &es, id, &victim, Action::Revoke, 42)
                    .await
                    .is_err()
            );
            decide_manually(&mut client, &es, id, "weak-partner.net", Action::Ignore, 42)
                .await
                .unwrap();
            decide_manually(&mut client, &es, id, &victim, Action::Include, 42)
                .await
                .unwrap();
            let status: String = client
                .query_one(
                    "SELECT status FROM domain_related_root WHERE scope_id=$1 AND root=$2",
                    &[&id, &victim],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(status, "included");
        };
        let outcome = tokio::spawn(result).await;
        es.drop_test_domain_asset_index().await;
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
        outcome.unwrap();
    }
}

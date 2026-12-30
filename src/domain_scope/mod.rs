//! Domain discovery v2: scopes (PG control plane) + domain assets (ES,
//! authoritative). See workspace `DOMAIN_DISCOVERY_PLAN.md`.
pub mod cli;
pub mod config;
pub(crate) mod enumeration;
pub(crate) mod feedback;
#[cfg(test)]
mod guard_tests;
pub(crate) mod modules;
pub(crate) mod notify;
pub(crate) mod query;
pub(crate) mod related;
mod routes;
pub mod runtime;
pub(crate) mod scheduler;
mod store;

use actix_web::{HttpRequest, http::StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use std::net::IpAddr;

pub use config::ScopeConfig;
pub use routes::configure;

pub const MODULE_CT_CRTSH: &str = "ct_crtsh";
pub const MODULE_LOCAL_INVENTORY: &str = "local_inventory";
pub const MODULE_DNS_GRAPH: &str = "dns_graph";
pub const MODULE_TLS_SAN: &str = "tls_san";
pub const MODULE_WEB_HARVEST: &str = "web_harvest";
pub const MODULE_INVENTORY_QUERY: &str = "inventory_query";
pub const MODULE_FEDERATION: &str = "federation";
pub const MODULE_BRUTEFORCE: &str = "bruteforce";
pub const MODULE_PERMUTATION: &str = "permutation";
pub const MODULE_REVERSE_PTR: &str = "reverse_ptr";
pub const MODULES: [&str; 10] = [
    MODULE_CT_CRTSH,
    MODULE_LOCAL_INVENTORY,
    MODULE_DNS_GRAPH,
    MODULE_TLS_SAN,
    MODULE_WEB_HARVEST,
    MODULE_INVENTORY_QUERY,
    MODULE_FEDERATION,
    MODULE_BRUTEFORCE,
    MODULE_PERMUTATION,
    MODULE_REVERSE_PTR,
];
/// Modules that query the targets' DNS through a scanner and so need authorization.
pub const ACTIVE_MODULES: [&str; 3] = [MODULE_BRUTEFORCE, MODULE_PERMUTATION, MODULE_REVERSE_PTR];
/// Server-side modules that read local data instead of fetching a CT snapshot.
pub const FEEDBACK_MODULES: [&str; 4] = [
    MODULE_DNS_GRAPH,
    MODULE_TLS_SAN,
    MODULE_WEB_HARVEST,
    MODULE_INVENTORY_QUERY,
];
pub const SOURCE_RELATED_ROOT: &str = "related_root";
pub const SOURCE_SEED: &str = "seed";
pub const SOURCE_MANUAL: &str = "manual";
pub const TASK_STRATEGY: &str = "domain_scope";

#[derive(Clone, Copy)]
pub(crate) enum PortScanFamily {
    V4,
    V6,
}

impl PortScanFamily {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::V4 => "ipv4",
            Self::V6 => "ipv6",
        }
    }
}

/// Per-source confidence weights (plan §6.4); resolution adds 50 in the ES script.
pub fn source_weights() -> Value {
    json!({
        SOURCE_SEED: 50, SOURCE_MANUAL: 40, MODULE_CT_CRTSH: 40, MODULE_LOCAL_INVENTORY: 30,
        MODULE_FEDERATION: 40, "inventory_query": 50, "dns_graph": 30, "tls_san": 30, SOURCE_RELATED_ROOT: 30, "web_harvest": 30,
        "axfr": 60, "reverse_ptr": 30, "bruteforce": 0, "permutation": 0, "ptr": 0,
    })
}

/// A discovered name destined for the ES asset index.
#[derive(Clone, Debug, PartialEq)]
pub struct AssetUpsert {
    pub domain: String,
    /// Matching in-scope suffix, or empty for network-matched names.
    pub suffix: String,
    pub source: String,
    pub depth: u8,
    pub excluded: bool,
}

/// DNS verification outcome for one asset.
#[derive(Clone, Debug, PartialEq)]
pub struct DnsResolution {
    pub domain: String,
    pub addresses: Vec<IpAddr>,
    pub cname: Option<String>,
    pub authorized: bool,
    pub(crate) cdn: Option<crate::cdn::CdnInference>,
    pub cdn_fronting: String,
}

impl DnsResolution {
    pub fn resolved(&self) -> bool {
        !self.addresses.is_empty() || self.cname.is_some()
    }
}

#[derive(Debug)]
pub struct Error {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: Option<String>,
}

impl Error {
    pub(crate) fn bad(code: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            message: None,
        }
    }
    pub(crate) fn invalid(message: String) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_scope",
            message: Some(message),
        }
    }
    pub(crate) fn status(status: StatusCode, code: &'static str) -> Self {
        Self {
            status,
            code,
            message: None,
        }
    }
    pub(crate) fn missing() -> Self {
        Self::status(StatusCode::NOT_FOUND, "scope_not_found")
    }
    pub(crate) fn forbidden() -> Self {
        Self::status(StatusCode::FORBIDDEN, "scope_forbidden")
    }
    pub(crate) fn unavailable() -> Self {
        Self::status(StatusCode::SERVICE_UNAVAILABLE, "discovery_unavailable")
    }
}

/// ES filter for exporting domain assets: the scopes the user may see
/// (snapshotted at creation) AND the query. `None` when no scope is visible.
pub(crate) async fn export_filter(
    pool: &deadpool_postgres::Pool,
    viewer: &Viewer,
    query: &str,
) -> Result<Option<Value>> {
    let compiled = query::compile(query).map_err(|error| Error {
        status: StatusCode::BAD_REQUEST,
        code: "invalid_query",
        message: Some(error.0),
    })?;
    let ids: Vec<String> = store::visible_scopes(pool, viewer, None)
        .await?
        .into_iter()
        .map(|(id, _)| id.to_string())
        .collect();
    Ok((!ids.is_empty())
        .then(|| json!({"bool": {"filter": [{"terms": {"scope_id": ids}}, compiled]}})))
}

impl From<tokio_postgres::Error> for Error {
    fn from(error: tokio_postgres::Error) -> Self {
        tracing::warn!(event = "DomainScopeDatabaseError", %error);
        Self::unavailable()
    }
}

impl From<deadpool_postgres::PoolError> for Error {
    fn from(_: deadpool_postgres::PoolError) -> Self {
        Self::unavailable()
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// What the requesting user may see or change. Read access to all mapping data
/// is unified under `read_results`; write management stays owner/admin scoped.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Viewer {
    pub user_id: i32,
    pub admin: bool,
    pub search_all: bool,
    pub read_all_assets: bool,
    pub can_manage: bool,
}

impl Viewer {
    pub fn from_request(req: &HttpRequest, user: &crate::admin::UserBaseI) -> Self {
        use crate::access::{ADMIN, Access, Permission};
        let access = Access::from_request(req);
        let admin = user.role == ADMIN;
        let allows = |permission| admin || access.as_ref().is_some_and(|a| a.allows(permission));
        let can_read = allows(Permission::ReadResults);
        Self {
            user_id: user.id,
            admin,
            search_all: can_read,
            read_all_assets: can_read,
            can_manage: admin || access.as_ref().is_some_and(Access::allows_automatic_scan),
        }
    }

    pub fn sees_scope(&self, owner: i32) -> bool {
        self.admin || self.search_all || owner == self.user_id
    }

    pub fn reads_asset_detail(&self, owner: i32) -> bool {
        self.admin || self.read_all_assets || owner == self.user_id
    }

    pub fn manages_scope(&self, owner: i32) -> bool {
        self.admin || (self.can_manage && owner == self.user_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn viewer() -> Viewer {
        Viewer {
            user_id: 7,
            admin: false,
            search_all: false,
            read_all_assets: false,
            can_manage: true,
        }
    }

    #[test]
    fn visibility_follows_existing_permissions() {
        let mut v = viewer();
        assert!(v.sees_scope(7) && !v.sees_scope(8));
        v.search_all = true;
        assert!(v.sees_scope(8));
        assert!(
            !v.reads_asset_detail(8),
            "list visibility does not grant details"
        );
        v.read_all_assets = true;
        assert!(v.reads_asset_detail(8));
        assert!(!v.manages_scope(8), "read permissions never grant edits");
        v.admin = true;
        assert!(v.manages_scope(8));
    }

    #[test]
    fn every_module_has_a_weight() {
        let weights = source_weights();
        for module in MODULES
            .iter()
            .chain([&SOURCE_SEED, &SOURCE_MANUAL, &SOURCE_RELATED_ROOT])
        {
            assert!(weights.get(*module).is_some(), "{module}");
        }
    }
}

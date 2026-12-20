//! CDN, cloud WAF, and edge-proxy identification engine.
pub mod cli;
pub(crate) mod feeds;
pub(crate) mod infer;
pub(crate) mod matcher;
pub(crate) mod model;
pub(crate) mod multi_view;
pub(crate) mod policy;
pub(crate) mod rebuild;
pub(crate) mod routes;
pub(crate) mod settings;
pub(crate) mod store;

pub(crate) use infer::{
    EndpointInput, compute_geo_dispersion, extract_http_headers, extract_tls_default_cert,
    infer_domain, infer_domain_with_dispersion, infer_endpoint,
};
pub(crate) use matcher::CdnMatcher;
pub(crate) use matcher::{parse_asn_number, reversed_cdn_name};
pub(crate) use model::{CdnInference, mapping};
pub(crate) use rebuild::endpoint_input_keys;

use std::sync::{Arc, OnceLock, RwLock};

static ACTIVE_MATCHER: OnceLock<RwLock<Arc<CdnMatcher>>> = OnceLock::new();

fn slot() -> &'static RwLock<Arc<CdnMatcher>> {
    ACTIVE_MATCHER.get_or_init(|| RwLock::new(Arc::new(CdnMatcher::builtin())))
}

/// Clones the immutable matcher so classification can run outside the lock.
pub(crate) fn active_matcher() -> Arc<CdnMatcher> {
    match slot().read() {
        Ok(guard) => Arc::clone(&guard),
        Err(poisoned) => Arc::clone(&poisoned.into_inner()),
    }
}

/// Atomically swaps in a freshly compiled matcher snapshot.
#[allow(dead_code)]
pub(crate) fn install_matcher(matcher: Arc<CdnMatcher>) {
    let mut guard = slot().write().unwrap_or_else(|error| error.into_inner());
    if matcher.rule_revision >= guard.rule_revision {
        *guard = matcher;
    }
}

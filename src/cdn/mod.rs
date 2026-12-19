//! CDN, cloud WAF, and edge-proxy identification engine.
#![allow(dead_code)]
pub mod cli;
pub(crate) mod feeds;
pub(crate) mod infer;
pub(crate) mod matcher;
pub(crate) mod model;
pub(crate) mod rebuild;
pub(crate) mod routes;
pub(crate) mod settings;
pub(crate) mod store;

#[allow(unused_imports)]
pub(crate) use infer::{EndpointInput, extract_tls_default_cert, infer_domain, infer_endpoint};
#[allow(unused_imports)]
pub(crate) use matcher::{CdnMatcher, builtin_providers, builtin_rules};
#[allow(unused_imports)]
pub(crate) use model::{
    BUILTIN_REVISION, CdnEvidence, CdnFronting, CdnInference, CdnKind, CdnSignal, CdnStatus,
    EvidenceStrength, ProviderDef, RuleDef, mapping,
};

use std::sync::{Arc, OnceLock, RwLock};

static ACTIVE_MATCHER: OnceLock<RwLock<Arc<CdnMatcher>>> = OnceLock::new();

fn slot() -> &'static RwLock<Arc<CdnMatcher>> {
    ACTIVE_MATCHER.get_or_init(|| RwLock::new(Arc::new(CdnMatcher::builtin())))
}

/// Returns a lock-free cloned handle to the currently active immutable matcher snapshot.
pub(crate) fn active_matcher() -> Arc<CdnMatcher> {
    match slot().read() {
        Ok(guard) => Arc::clone(&guard),
        Err(poisoned) => Arc::clone(&poisoned.into_inner()),
    }
}

/// Atomically swaps in a freshly compiled matcher snapshot.
#[allow(dead_code)]
pub(crate) fn install_matcher(matcher: Arc<CdnMatcher>) {
    match slot().write() {
        Ok(mut guard) => *guard = matcher,
        Err(poisoned) => *poisoned.into_inner() = matcher,
    }
}

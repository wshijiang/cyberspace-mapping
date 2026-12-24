pub(crate) mod handlers;
pub(crate) mod matcher;
pub(crate) mod storage;

pub(crate) use matcher::{AutoTagTarget, invalidate_cache};
pub(crate) use storage::{apply_for_dns_resolutions, apply_for_observations};

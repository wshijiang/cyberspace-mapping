//! Scanner upload validation and transactional result ingestion.
pub(crate) mod dns;
pub(crate) mod domain_probe;
pub mod model;
pub(crate) mod storage;
pub(crate) mod telemetry;
pub(crate) mod upload_stream;
pub(crate) mod validation;
pub use model::{
    SaveScannerResultsError, ScannerObservation, ScannerResultItem, ScannerResultUpload,
};
pub(crate) use storage::{ResultOrigin, save_results};
pub use storage::{save_scanner_results, save_scanner_results_with_domain_probe};

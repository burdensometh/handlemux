//! Restartable, interruptible migration from v1 receipt TSV to checksummed v2
//! receipt logs.
//!
//! The module is deliberately self-contained: it never writes v1, never
//! mutates the source file, and every emitted line is a standard v2 receipt
//! accepted by [`crate::receipt::Receipt::parse`] and
//! [`crate::verify::verify_receipts`].
//!
//! ```no_run
//! use handlemux::migration::{migrate_files, MigrationOptions, MigrationPaths};
//! use std::path::Path;
//!
//! let paths = MigrationPaths::for_output("var/receipts-v1.v2");
//! let report = migrate_files(
//!     Path::new("fixtures/legacy/receipts-v1.tsv"),
//!     paths,
//!     MigrationOptions::default(),
//! )?;
//! assert!(report.complete);
//! # Ok::<(), handlemux::Error>(())
//! ```
//!
//! For an interruptible run use [`MigrationSession::start`] and
//! [`MigrationSession::run_up_to`] with a record limit; invoking the same
//! command again resumes from the checksummed checkpoint.

pub mod checkpoint;
pub mod consistency;
pub mod engine;
pub mod manifest;
pub mod projection;
pub mod source;

pub use checkpoint::{MigrationCheckpoint, MIGRATION_CHECKPOINT_VERSION};
pub use consistency::{
    check_migration_files, check_plan_prefix, check_prefix, render_owner_table, view_receipts,
    ConsistencyDivergence, ConsistencyReport, ReceiptConnectionView, ReceiptEvent,
};
pub use engine::{
    migrate_files, MigrationOptions, MigrationPaths, MigrationReport, MigrationSession,
};
pub use manifest::render_manifest;
pub use projection::{
    project_records, LeaseFact, LegacyConnectionKey, LegacyConnectionView, LegacyOutcome,
    MigrationPlan, MIGRATION_BOOT_NONCE, UNKNOWN_FIELDS, UNKNOWN_LEASE_EPOCH,
};
pub use source::{parse_legacy_bytes, read_legacy_source, LegacyRecord};

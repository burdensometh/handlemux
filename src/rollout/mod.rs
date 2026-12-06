//! Local mixed-version worker rollout.
//!
//! A candidate worker binary is started and completes a capability handshake
//! before any traffic generation switches to it.  Failures at any stage freeze
//! new dispatch and roll the active generation back to the still-healthy old
//! worker; connections the candidate already claimed are pinned and never
//! reassigned.  Every decision lands in a checksummed, chained journal whose
//! rollback receipts make the rollout independently reviewable.

pub mod capability;
pub mod coordinator;
pub mod journal;
pub mod report;
pub mod runtime;

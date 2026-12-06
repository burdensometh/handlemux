//! Deterministic projection of v1 history into version-2 receipts.
//!
//! # Identity namespacing
//!
//! v1 identified a connection only by `(accept_generation, socket_cookie)`.
//! A socket cookie is only unique *within* a generation (and the kernel may
//! reuse cookie values across boots/generations), so the migration never keys
//! by cookie alone.  Every migrated connection receives a deterministic
//! [`ConnectionId`] in a reserved migration boot-nonce namespace:
//!
//! ```text
//! ConnectionId { boot_nonce: MIGRATION_BOOT_NONCE,
//!                accept_generation: v1.generation,
//!                sequence: <dense per-generation ordinal of distinct (gen,cookie) groups>,
//!                socket_cookie: v1.socket_cookie }
//! ```
//!
//! The `(generation, cookie)` pair is therefore preserved exactly, and the same
//! cookie seen in two different generations produces two different ids.  The
//! assigned `sequence` is a migration ordinal, not the original allocator
//! sequence (which v1 never recorded).
//!
//! # Unknown semantics
//!
//! v1 had no boot nonce, no allocator sequence, no lease epoch and no
//! timestamp/endpoints.  Those facts are **not fabricated**.  The wire v2
//! receipts use the reserved placeholder [`UNKNOWN_LEASE_EPOCH`] for the
//! missing lease epoch (all existing v2 code treats it as a stable concrete
//! tuple component), while every derived view and the manifest carry explicit
//! `unknown` markers.  Timestamps are zero and flagged unknown in the detail
//! tag and manifest.

use super::source::LegacyRecord;
use crate::identity::ConnectionId;
use crate::receipt::{Receipt, ReceiptKind};
use crate::{digest64, Error, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Reserved boot nonce for all migration-assigned identities.
///
/// The bytes spell `HMXV1MIG` (HandleMux v1 migration).  It is a namespace
/// marker, never a claim about the original coordinator boot.
pub const MIGRATION_BOOT_NONCE: u64 = 0x484d_5856_314d_4947;

/// Placeholder lease epoch meaning "v1 recorded no lease epoch".
///
/// `u64::MAX` cannot collide with a real lease epoch, which starts at 1 and
/// increments per offer, and it keeps the v2 receipt schema (which requires a
/// `u64`) well-formed.  Migration-aware readers translate it back to
/// [`LeaseFact::UnknownV1`].
pub const UNKNOWN_LEASE_EPOCH: u64 = u64::MAX;

/// Machine-readable marker list of facts that v1 did not record.
pub const UNKNOWN_FIELDS: &[&str] = &["boot_nonce", "lease_epoch", "unix_nanos", "endpoints"];

/// Marker for the one field the migration assigns deterministically.
pub const ASSIGNED_FIELD: &str = "identity_sequence";

/// The v1 connection grouping key: generation plus cookie, never cookie alone.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LegacyConnectionKey {
    pub generation: u64,
    pub socket_cookie: u64,
}

impl LegacyConnectionKey {
    pub fn new(generation: u64, socket_cookie: u64) -> Self {
        Self {
            generation,
            socket_cookie,
        }
    }

    /// Human-readable stable key used in reports and manifests.
    pub fn display(&self) -> String {
        format!("g{}-cookie-{:016x}", self.generation, self.socket_cookie)
    }
}

/// Lease fact as understood by the unified owner view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseFact {
    /// A real v2 lease epoch was recorded.
    Known(u64),
    /// The source (v1) had no lease epoch; the wire value is a placeholder.
    UnknownV1,
}

impl LeaseFact {
    pub fn from_wire(epoch: u64) -> Self {
        if epoch == UNKNOWN_LEASE_EPOCH {
            Self::UnknownV1
        } else {
            Self::Known(epoch)
        }
    }

    pub fn render(&self) -> String {
        match self {
            Self::Known(epoch) => epoch.to_string(),
            Self::UnknownV1 => "unknown(v1)".into(),
        }
    }
}

/// Classification of a v1 outcome string onto the v2 receipt vocabulary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LegacyOutcome {
    Accepted,
    Queued,
    Offered,
    Claimed,
    Delivered(u64),
    Closed,
    Rejected,
    Revoked,
}

impl LegacyOutcome {
    /// Parse the v1 outcome vocabulary.  The v1 writer emits
    /// `claimed`, `closed` and `delivered:<bytes>`; the other receipt kinds are
    /// accepted for completeness.  Anything else is a hard plan error so an
    /// unknown historical result is never silently relabelled.
    pub fn parse(text: &str, physical_line: usize) -> Result<Self> {
        match text {
            "accepted" => Ok(Self::Accepted),
            "queued" => Ok(Self::Queued),
            "offered" => Ok(Self::Offered),
            "claimed" => Ok(Self::Claimed),
            "closed" => Ok(Self::Closed),
            "rejected" => Ok(Self::Rejected),
            "revoked" => Ok(Self::Revoked),
            _ => {
                if let Some(rest) = text.strip_prefix("delivered:") {
                    let bytes = rest.parse::<u64>().map_err(|_| {
                        Error::Invariant(format!(
                            "invalid delivered byte count {rest:?} at v1 source line {physical_line}"
                        ))
                    })?;
                    Ok(Self::Delivered(bytes))
                } else {
                    Err(Error::Invariant(format!(
                        "unsupported v1 outcome {text:?} at source line {physical_line}; \
                         expected one of accepted/queued/offered/claimed/delivered:N/closed/\
                         rejected/revoked"
                    )))
                }
            }
        }
    }

    pub fn receipt_kind(&self) -> ReceiptKind {
        match self {
            Self::Accepted => ReceiptKind::Accepted,
            Self::Queued => ReceiptKind::Queued,
            Self::Offered => ReceiptKind::Offered,
            Self::Claimed => ReceiptKind::Claimed,
            Self::Delivered(_) => ReceiptKind::Delivered,
            Self::Closed => ReceiptKind::Closed,
            Self::Rejected => ReceiptKind::Rejected,
            Self::Revoked => ReceiptKind::Revoked,
        }
    }

    pub fn delivered_bytes(&self) -> u64 {
        match self {
            Self::Delivered(bytes) => *bytes,
            _ => 0,
        }
    }

    pub fn terminal(&self) -> bool {
        matches!(self, Self::Closed | Self::Rejected)
    }
}

/// Canonical queryable projection of one v1 connection group.
///
/// This is the "old query" answer: derived directly from the untouched v1
/// rows, with no dependence on the migration output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyConnectionView {
    pub key: LegacyConnectionKey,
    /// Deterministic v2 identity assigned by the migration namespace.
    pub identity: ConnectionId,
    /// Dense per-generation ordinal assigned to this distinct group.
    pub assigned_sequence: u64,
    pub first_physical_line: usize,
    pub last_physical_line: usize,
    pub source_sequences: Vec<u64>,
    pub source_lines: Vec<usize>,
    pub workers: BTreeSet<String>,
    /// Worker names from rows whose outcome was `claimed`, in source order.
    pub claim_workers: Vec<String>,
    /// Mapped v2 kinds for the row events, in source order.
    pub event_kinds: Vec<ReceiptKind>,
    /// Raw outcome texts, in source order.
    pub outcomes: Vec<String>,
    /// Worker column of each source row, parallel to `event_kinds`.
    pub row_workers: Vec<String>,
    /// Maximum `delivered:N` watermark seen.
    pub delivered_watermark: u64,
    /// Whether any row is a terminal `closed`/`rejected` outcome.
    pub terminal: bool,
}

impl LegacyConnectionView {
    /// Explicit description of the facts that cannot be recovered from v1.
    pub fn unknown_semantics(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "boot_nonce",
                "v1 recorded no coordinator boot nonce; wire id uses the reserved \
                 MIGRATION_BOOT_NONCE namespace",
            ),
            (
                "identity_sequence",
                "v1 recorded no allocator sequence; the dense per-generation group \
                 ordinal is migration-assigned and deterministic",
            ),
            (
                "lease_epoch",
                "v1 had no lease epoch; migrated receipts carry UNKNOWN_LEASE_EPOCH \
                 placeholder",
            ),
            (
                "unix_nanos",
                "v1 rows carry no timestamp; migrated receipts use zero and flag it",
            ),
            (
                "endpoints",
                "v1 recorded no local/peer endpoints; no fingerprint can be reconstructed",
            ),
        ]
    }
}

/// Fully planned migration: deterministic receipts plus the legacy projection.
#[derive(Clone, Debug)]
pub struct MigrationPlan {
    pub source_path: std::path::PathBuf,
    pub source_len: u64,
    pub source_digest: u64,
    pub namespace: u64,
    pub records: Vec<LegacyRecord>,
    /// One planned v2 receipt per emitted line, sequences `1..=receipts.len()`.
    pub receipts: Vec<Receipt>,
    /// For every planned receipt, the source record index it derives from
    /// (synthetic accepted markers are attributed to the group's first row).
    pub receipt_record: Vec<usize>,
    /// Planned receipt indices emitted for each source record, in order.
    pub record_outputs: Vec<Vec<usize>>,
    /// Canonical legacy views keyed by `(generation, cookie)`.
    pub connections: BTreeMap<LegacyConnectionKey, LegacyConnectionView>,
    /// Group keys in first-appearance order.
    pub group_order: Vec<LegacyConnectionKey>,
}

impl MigrationPlan {
    /// Build the complete deterministic plan from parsed v1 records.
    pub fn build(
        records: Vec<LegacyRecord>,
        source_len: u64,
        source_digest: u64,
        namespace: u64,
        source_path: std::path::PathBuf,
    ) -> Result<Self> {
        if namespace == 0 {
            return Err(Error::InvalidIdentity(
                "migration namespace boot nonce must be non-zero".into(),
            ));
        }
        let mut assigned: BTreeMap<LegacyConnectionKey, u64> = BTreeMap::new();
        let mut generation_counters: BTreeMap<u64, u64> = BTreeMap::new();
        let mut group_order = Vec::new();
        for record in &records {
            let key = LegacyConnectionKey::new(record.generation, record.socket_cookie);
            if !assigned.contains_key(&key) {
                if record.generation == 0 {
                    return Err(Error::InvalidIdentity(format!(
                        "v1 generation is zero at source line {}",
                        record.physical_line
                    )));
                }
                if record.socket_cookie == 0 {
                    return Err(Error::InvalidIdentity(format!(
                        "v1 socket cookie is zero at source line {}; cannot form a v2 identity",
                        record.physical_line
                    )));
                }
                let counter = generation_counters.entry(record.generation).or_insert(0);
                *counter += 1;
                assigned.insert(key, *counter);
                group_order.push(key);
            }
        }

        let mut receipts = Vec::new();
        let mut receipt_record = Vec::new();
        let mut record_outputs: Vec<Vec<usize>> = vec![Vec::new(); records.len()];
        let mut seen: BTreeSet<LegacyConnectionKey> = BTreeSet::new();

        for (index, record) in records.iter().enumerate() {
            let key = LegacyConnectionKey::new(record.generation, record.socket_cookie);
            let sequence = assigned[&key];
            let identity =
                ConnectionId::new(namespace, record.generation, sequence, record.socket_cookie)?;
            if seen.insert(key) {
                // Synthetic accepted marker: every v1 row evidences an accepted
                // socket even though v1 never wrote an `accepted` event.  Shaped
                // exactly like the daemon's real Accepted receipt (epoch 0, no
                // worker) so stock v2 verification accepts the stream.
                let receipt = Receipt {
                    sequence: receipts.len() as u64 + 1,
                    unix_nanos: 0,
                    kind: ReceiptKind::Accepted,
                    connection: identity,
                    lease_epoch: 0,
                    worker: String::new(),
                    delivered_bytes: 0,
                    detail: provenance_detail(record, "projection=accepted-inferred"),
                };
                let idx = receipts.len();
                receipts.push(receipt);
                receipt_record.push(index);
                record_outputs[index].push(idx);
            }
            let outcome = LegacyOutcome::parse(&record.outcome, record.physical_line)?;
            let receipt = Receipt {
                sequence: receipts.len() as u64 + 1,
                unix_nanos: 0,
                kind: outcome.receipt_kind(),
                connection: identity,
                lease_epoch: UNKNOWN_LEASE_EPOCH,
                worker: record.worker.clone(),
                delivered_bytes: outcome.delivered_bytes(),
                detail: provenance_detail(record, "projection=row"),
            };
            let idx = receipts.len();
            receipts.push(receipt);
            receipt_record.push(index);
            record_outputs[index].push(idx);
        }

        let connections = project_views(&records, &assigned, namespace)?;
        Ok(Self {
            source_path,
            source_len,
            source_digest,
            namespace,
            records,
            receipts,
            receipt_record,
            record_outputs,
            connections,
            group_order,
        })
    }

    /// Exact on-disk bytes for the first `sequence` planned receipts.
    pub fn prefix_bytes(&self, sequence: u64) -> Vec<u8> {
        let count = sequence as usize;
        let mut output = Vec::new();
        for receipt in &self.receipts[..count] {
            output.extend_from_slice(receipt.line().as_bytes());
            output.push(b'\n');
        }
        output
    }

    /// Byte length of the prefix for `sequence` receipts.
    pub fn prefix_len(&self, sequence: u64) -> usize {
        self.prefix_bytes(sequence).len()
    }

    /// Number of source records fully covered by the first `sequence` receipts.
    pub fn records_covered(&self, sequence: u64) -> usize {
        self.receipt_record[..sequence as usize]
            .iter()
            .copied()
            .map(|i| i + 1)
            .max()
            .unwrap_or(0)
    }

    /// Digest of the complete planned output bytes.
    pub fn output_digest(&self) -> u64 {
        digest64(&self.prefix_bytes(self.receipts.len() as u64))
    }
}

fn provenance_detail(record: &LegacyRecord, projection: &str) -> String {
    format!(
        "migrated=v1;source_line={};source_sequence={};missing={};assigned={};{}",
        record.physical_line,
        record.sequence,
        UNKNOWN_FIELDS.join(","),
        ASSIGNED_FIELD,
        projection
    )
}

/// Build the canonical legacy views for an arbitrary record slice.  Sequence
/// assignment is first-appearance order within the slice, which is identical
/// to the full-plan assignment for any prefix of the source.
pub fn project_views(
    records: &[LegacyRecord],
    assigned: &BTreeMap<LegacyConnectionKey, u64>,
    namespace: u64,
) -> Result<BTreeMap<LegacyConnectionKey, LegacyConnectionView>> {
    let mut views: BTreeMap<LegacyConnectionKey, LegacyConnectionView> = BTreeMap::new();
    for record in records {
        let key = LegacyConnectionKey::new(record.generation, record.socket_cookie);
        let assigned_sequence = assigned[&key];
        let identity = ConnectionId::new(
            namespace,
            record.generation,
            assigned_sequence,
            record.socket_cookie,
        )?;
        let outcome = LegacyOutcome::parse(&record.outcome, record.physical_line)?;
        let view = views.entry(key).or_insert_with(|| LegacyConnectionView {
            key,
            identity,
            assigned_sequence,
            first_physical_line: record.physical_line,
            last_physical_line: record.physical_line,
            source_sequences: Vec::new(),
            source_lines: Vec::new(),
            workers: BTreeSet::new(),
            claim_workers: Vec::new(),
            event_kinds: Vec::new(),
            outcomes: Vec::new(),
            row_workers: Vec::new(),
            delivered_watermark: 0,
            terminal: false,
        });
        view.last_physical_line = record.physical_line;
        view.source_sequences.push(record.sequence);
        view.source_lines.push(record.physical_line);
        if !record.worker.is_empty() {
            view.workers.insert(record.worker.clone());
        }
        if outcome == LegacyOutcome::Claimed {
            view.claim_workers.push(record.worker.clone());
        }
        view.event_kinds.push(outcome.receipt_kind());
        view.outcomes.push(record.outcome.clone());
        view.row_workers.push(record.worker.clone());
        view.delivered_watermark = view.delivered_watermark.max(outcome.delivered_bytes());
        if outcome.terminal() {
            view.terminal = true;
        }
    }
    Ok(views)
}

/// Project a record slice with freshly allocated deterministic sequences
/// (used by the consistency checker for committed prefixes).
pub fn project_records(
    records: &[LegacyRecord],
    namespace: u64,
) -> Result<BTreeMap<LegacyConnectionKey, LegacyConnectionView>> {
    let mut assigned: BTreeMap<LegacyConnectionKey, u64> = BTreeMap::new();
    let mut counters: BTreeMap<u64, u64> = BTreeMap::new();
    for record in records {
        let key = LegacyConnectionKey::new(record.generation, record.socket_cookie);
        if !assigned.contains_key(&key) {
            let counter = counters.entry(record.generation).or_insert(0);
            *counter += 1;
            assigned.insert(key, *counter);
        }
    }
    project_views(records, &assigned, namespace)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        line: usize,
        seq: u64,
        gen: u64,
        cookie: u64,
        worker: &str,
        outcome: &str,
    ) -> LegacyRecord {
        LegacyRecord {
            physical_line: line,
            sequence: seq,
            generation: gen,
            socket_cookie: cookie,
            worker: worker.into(),
            outcome: outcome.into(),
        }
    }

    fn plan(records: Vec<LegacyRecord>) -> MigrationPlan {
        MigrationPlan::build(records, 1, 1, MIGRATION_BOOT_NONCE, "fixture.tsv".into()).unwrap()
    }

    #[test]
    fn same_cookie_in_different_generations_never_merges() {
        let records = vec![
            record(2, 1, 7, 0xabc, "old", "claimed"),
            record(3, 2, 7, 0xabc, "old", "delivered:12"),
            record(4, 3, 9, 0xabc, "new", "claimed"),
            record(5, 4, 9, 0xabc, "new", "closed"),
            record(6, 5, 8, 0xdef, "next", "closed"),
        ];
        let plan = plan(records);
        assert_eq!(plan.connections.len(), 3);
        let g7 = plan.connections[&LegacyConnectionKey::new(7, 0xabc)].identity;
        let g9 = plan.connections[&LegacyConnectionKey::new(9, 0xabc)].identity;
        let g8 = plan.connections[&LegacyConnectionKey::new(8, 0xdef)].identity;
        assert_ne!(g7, g9);
        assert_ne!(g7, g8);
        // The cookie survives exactly and the generation is part of the id.
        assert_eq!(g7.socket_cookie, 0xabc);
        assert_eq!(g9.socket_cookie, 0xabc);
        assert_eq!(g7.accept_generation, 7);
        assert_eq!(g9.accept_generation, 9);
        // Dense per-generation ordinals restart at 1.
        assert_eq!(g7.sequence, 1);
        assert_eq!(g9.sequence, 1);
        assert_eq!(g8.sequence, 1);
        assert_eq!(g7.boot_nonce, MIGRATION_BOOT_NONCE);
        // All planned lines are valid contiguous v2 receipts.
        for (index, receipt) in plan.receipts.iter().enumerate() {
            assert_eq!(receipt.sequence, index as u64 + 1);
            assert_eq!(Receipt::parse(&receipt.line()).unwrap(), *receipt);
        }
        // 5 rows + 3 synthetic accepted markers.
        assert_eq!(plan.receipts.len(), 8);
    }

    #[test]
    fn repeated_events_of_one_group_share_identity() {
        let records = vec![
            record(2, 1, 7, 0xabc, "w", "claimed"),
            record(3, 2, 7, 0xabc, "w", "delivered:12"),
        ];
        let plan = plan(records);
        let ids: BTreeSet<_> = plan.receipts.iter().map(|r| r.connection).collect();
        assert_eq!(ids.len(), 1);
        let view = &plan.connections[&LegacyConnectionKey::new(7, 0xabc)];
        assert_eq!(view.delivered_watermark, 12);
        assert!(!view.terminal);
        assert_eq!(view.claim_workers, vec!["w"]);
    }

    #[test]
    fn projection_is_deterministic() {
        let records = vec![
            record(2, 1, 7, 0xabc, "old", "claimed"),
            record(3, 2, 8, 0xdef, "next", "closed"),
        ];
        let first = plan(records.clone());
        let second = plan(records);
        assert_eq!(
            first.prefix_bytes(first.receipts.len() as u64),
            second.prefix_bytes(second.receipts.len() as u64)
        );
    }

    #[test]
    fn unknown_lease_epoch_round_trips_as_unknown() {
        assert_eq!(
            LeaseFact::from_wire(UNKNOWN_LEASE_EPOCH),
            LeaseFact::UnknownV1
        );
        assert_eq!(LeaseFact::from_wire(7), LeaseFact::Known(7));
        assert_eq!(LeaseFact::UnknownV1.render(), "unknown(v1)");
    }

    #[test]
    fn unknown_outcome_is_rejected_not_relabelled() {
        assert!(LegacyOutcome::parse("delivered:", 1).is_err());
        assert!(LegacyOutcome::parse("something-weird", 2).is_err());
        assert_eq!(
            LegacyOutcome::parse("delivered:42", 3).unwrap(),
            LegacyOutcome::Delivered(42)
        );
    }

    #[test]
    fn zero_cookie_is_a_plan_error() {
        let records = vec![record(2, 1, 7, 0, "w", "claimed")];
        assert!(MigrationPlan::build(records, 1, 1, MIGRATION_BOOT_NONCE, "x".into()).is_err());
    }
}

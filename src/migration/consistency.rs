//! Consistent read model across the v1 history and the migrated v2 evidence.
//!
//! During a migration the operator has two ways to inspect the same history:
//! the original v1 file through the legacy projection, and the committed v2
//! output through the receipt/owner projection.  This module projects both into
//! one normalized shape and reports any divergence.  For a committed prefix the
//! two projections must agree event-for-event once the migration's synthetic
//! accepted markers and the explicit unknown-lease placeholder are accounted
//! for.

use super::projection::{
    project_records, LeaseFact, LegacyConnectionView, MigrationPlan, UNKNOWN_LEASE_EPOCH,
};
use super::source::LegacyRecord;
use crate::identity::ConnectionId;
use crate::receipt::{Receipt, ReceiptKind};
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// One normalized event in the v2 receipt view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptEvent {
    pub kind: ReceiptKind,
    pub worker: String,
    pub lease: LeaseFact,
    pub delivered_bytes: u64,
    /// True for the migration's inferred `accepted` marker (not a v1 row).
    pub synthetic_accept: bool,
}

/// Per-connection owner/state projection built from v2 receipts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptConnectionView {
    pub id: ConnectionId,
    pub events: Vec<ReceiptEvent>,
    pub workers: BTreeSet<String>,
    /// `(worker, lease fact)` for every claimed receipt, in order.
    pub claims: Vec<(String, LeaseFact)>,
    pub delivered_watermark: u64,
    pub terminal: Option<ReceiptKind>,
}

impl ReceiptConnectionView {
    /// Current attributed owner when claim evidence exists.
    pub fn owner(&self) -> Option<(&str, LeaseFact)> {
        self.claims
            .last()
            .map(|(worker, lease)| (worker.as_str(), *lease))
    }
}

/// Project a slice of validated v2 receipts into per-connection views.
pub fn view_receipts(receipts: &[Receipt]) -> BTreeMap<ConnectionId, ReceiptConnectionView> {
    let mut views: BTreeMap<ConnectionId, ReceiptConnectionView> = BTreeMap::new();
    for receipt in receipts {
        let view = views
            .entry(receipt.connection)
            .or_insert_with(|| ReceiptConnectionView {
                id: receipt.connection,
                events: Vec::new(),
                workers: BTreeSet::new(),
                claims: Vec::new(),
                delivered_watermark: 0,
                terminal: None,
            });
        let synthetic_accept = receipt.kind == ReceiptKind::Accepted
            && receipt.lease_epoch == 0
            && receipt.worker.is_empty()
            && receipt.detail.contains("projection=accepted-inferred");
        let lease = LeaseFact::from_wire(receipt.lease_epoch);
        view.events.push(ReceiptEvent {
            kind: receipt.kind,
            worker: receipt.worker.clone(),
            lease,
            delivered_bytes: receipt.delivered_bytes,
            synthetic_accept,
        });
        if !receipt.worker.is_empty() {
            view.workers.insert(receipt.worker.clone());
        }
        if receipt.kind == ReceiptKind::Claimed {
            view.claims.push((receipt.worker.clone(), lease));
        }
        if receipt.kind == ReceiptKind::Delivered {
            view.delivered_watermark = view.delivered_watermark.max(receipt.delivered_bytes);
        }
        if matches!(receipt.kind, ReceiptKind::Closed | ReceiptKind::Rejected) {
            view.terminal = Some(receipt.kind);
        }
    }
    views
}

/// One concrete divergence between the old and new projections.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsistencyDivergence {
    pub connection: Option<ConnectionId>,
    pub code: &'static str,
    pub detail: String,
}

/// Result of comparing the v1 legacy projection with the v2 receipt view.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ConsistencyReport {
    pub compared_records: usize,
    pub compared_connections: usize,
    pub divergences: Vec<ConsistencyDivergence>,
}

impl ConsistencyReport {
    pub fn is_consistent(&self) -> bool {
        self.divergences.is_empty()
    }

    pub fn summary(&self) -> String {
        format!(
            "records={} connections={} divergences={}",
            self.compared_records,
            self.compared_connections,
            self.divergences.len()
        )
    }
}

/// Compare a prefix of parsed v1 records against the corresponding committed
/// v2 receipts.  `namespace` must be the migration namespace used for the
/// output identities.
pub fn check_prefix(
    records_prefix: &[LegacyRecord],
    receipts: &[Receipt],
    namespace: u64,
) -> Result<ConsistencyReport> {
    let legacy = project_records(records_prefix, namespace)?;
    let actual = view_receipts(receipts);
    let mut report = ConsistencyReport {
        compared_records: records_prefix.len(),
        compared_connections: legacy.len(),
        ..ConsistencyReport::default()
    };

    let mut ids: BTreeSet<ConnectionId> = actual.keys().copied().collect();
    for view in legacy.values() {
        ids.insert(view.identity);
    }
    for id in ids {
        let legacy_view = legacy.values().find(|view| view.identity == id);
        let actual_view = actual.get(&id);
        match (legacy_view, actual_view) {
            (Some(legacy), Some(actual)) => compare_connection(legacy, actual, &mut report),
            (Some(legacy), None) => report.divergences.push(ConsistencyDivergence {
                connection: Some(id),
                code: "missing_in_v2",
                detail: format!(
                    "{} present in v1 projection but absent from v2 receipts",
                    legacy.key.display()
                ),
            }),
            (None, Some(actual)) => report.divergences.push(ConsistencyDivergence {
                connection: Some(id),
                code: "unexpected_in_v2",
                detail: format!("v2 connection has no v1 source group: {actual:?}"),
            }),
            (None, None) => unreachable!("id came from one of the maps"),
        }
    }
    Ok(report)
}

fn compare_connection(
    legacy: &LegacyConnectionView,
    actual: &ReceiptConnectionView,
    report: &mut ConsistencyReport,
) {
    let row_events: Vec<&ReceiptEvent> = actual
        .events
        .iter()
        .filter(|e| !e.synthetic_accept)
        .collect();
    if row_events.len() != legacy.event_kinds.len() {
        report.divergences.push(ConsistencyDivergence {
            connection: Some(legacy.identity),
            code: "event_count_mismatch",
            detail: format!(
                "{} has {} v1 rows but {} non-synthetic v2 events",
                legacy.key.display(),
                legacy.event_kinds.len(),
                row_events.len()
            ),
        });
    }
    for (index, (kind, event)) in legacy.event_kinds.iter().zip(row_events.iter()).enumerate() {
        if *kind != event.kind {
            report.divergences.push(ConsistencyDivergence {
                connection: Some(legacy.identity),
                code: "event_kind_mismatch",
                detail: format!(
                    "{} row {}: v1 outcome maps to {kind}, v2 receipt is {}",
                    legacy.key.display(),
                    index + 1,
                    event.kind
                ),
            });
        }
        let expected_worker = legacy.row_workers.get(index).map(String::as_str);
        if let Some(expected_worker) = expected_worker {
            if expected_worker != event.worker {
                report.divergences.push(ConsistencyDivergence {
                    connection: Some(legacy.identity),
                    code: "worker_mismatch",
                    detail: format!(
                        "{} row {}: v1 worker {expected_worker:?} vs v2 worker {:?}",
                        legacy.key.display(),
                        index + 1,
                        event.worker
                    ),
                });
            }
        }
        if event.lease != LeaseFact::UnknownV1 {
            report.divergences.push(ConsistencyDivergence {
                connection: Some(legacy.identity),
                code: "unknown_lease_not_preserved",
                detail: format!(
                    "{} row {}: migrated lease epoch {:?} must remain explicit unknown(v1) placeholder {}",
                    legacy.key.display(), index + 1, event.lease, UNKNOWN_LEASE_EPOCH
                ),
            });
        }
    }
    if legacy.delivered_watermark != actual.delivered_watermark {
        report.divergences.push(ConsistencyDivergence {
            connection: Some(legacy.identity),
            code: "watermark_mismatch",
            detail: format!(
                "{}: v1 watermark {} vs v2 watermark {}",
                legacy.key.display(),
                legacy.delivered_watermark,
                actual.delivered_watermark
            ),
        });
    }
    let legacy_terminal = legacy.terminal;
    let actual_terminal = actual.terminal.is_some();
    if legacy_terminal != actual_terminal {
        report.divergences.push(ConsistencyDivergence {
            connection: Some(legacy.identity),
            code: "terminal_mismatch",
            detail: format!(
                "{}: v1 terminal={legacy_terminal} vs v2 terminal={actual_terminal}",
                legacy.key.display()
            ),
        });
    }
    for worker in &legacy.workers {
        if !actual.workers.contains(worker) {
            report.divergences.push(ConsistencyDivergence {
                connection: Some(legacy.identity),
                code: "worker_missing_in_v2",
                detail: format!(
                    "{}: worker {worker:?} absent from v2 projection",
                    legacy.key.display()
                ),
            });
        }
    }
}

/// Stronger check driven directly by a [`MigrationPlan`] and the durable
/// receipt prefix: compares every planned row receipt against the source row
/// that produced it (including the exact worker and byte count).
pub fn check_plan_prefix(
    plan: &MigrationPlan,
    processed_records: usize,
    committed_receipts: &[Receipt],
) -> Result<ConsistencyReport> {
    let mut report = ConsistencyReport {
        compared_records: processed_records,
        compared_connections: 0,
        ..ConsistencyReport::default()
    };
    let prefix_records = &plan.records[..processed_records.min(plan.records.len())];
    let legacy = project_records(prefix_records, plan.namespace)?;
    let actual = view_receipts(committed_receipts);
    report.compared_connections = legacy.len();

    // Align planned receipts for processed records with the committed slice.
    let expected_count = plan
        .record_outputs
        .iter()
        .take(processed_records)
        .map(|indices| indices.len())
        .sum::<usize>();
    if committed_receipts.len() != expected_count {
        report.divergences.push(ConsistencyDivergence {
            connection: None,
            code: "prefix_length_mismatch",
            detail: format!(
                "committed receipts {} do not cover {} planned receipts for {processed_records} records",
                committed_receipts.len(), expected_count
            ),
        });
    }
    for (position, receipt) in committed_receipts.iter().enumerate() {
        if let Some(planned) = plan.receipts.get(position) {
            if receipt != planned {
                report.divergences.push(ConsistencyDivergence {
                    connection: Some(receipt.connection),
                    code: "receipt_drift",
                    detail: format!(
                        "committed receipt at output sequence {} differs from deterministic plan",
                        position + 1
                    ),
                });
            }
        }
    }
    for view in legacy.values() {
        if let Some(actual_view) = actual.get(&view.identity) {
            compare_connection(view, actual_view, &mut report);
        } else {
            report.divergences.push(ConsistencyDivergence {
                connection: Some(view.identity),
                code: "missing_in_v2",
                detail: format!("{} not present in committed v2 prefix", view.key.display()),
            });
        }
    }
    Ok(report)
}

/// Load a migration target and compare the checkpoint-committed prefix with
/// the untouched v1 source.  Used by `handlemuxctl check-migration`.
pub fn check_migration_files(
    source_path: &Path,
    out_path: &Path,
    checkpoint_path: Option<&Path>,
) -> Result<ConsistencyReport> {
    let (bytes, records) = super::source::read_legacy_source(source_path)?;
    let receipts = crate::receipt::ReceiptLog::open(out_path)?.read()?;
    let processed = match checkpoint_path.and_then(|path| super::checkpoint::load(path).transpose())
    {
        Some(Ok(ckpt)) => {
            if ckpt.source_digest != crate::digest64(&bytes)
                || ckpt.source_len != bytes.len() as u64
            {
                return Err(Error::Invariant(
                    "checkpoint source does not match the v1 file (digest/length)".into(),
                ));
            }
            ckpt.processed_records as usize
        }
        Some(Err(error)) => return Err(error),
        None => records.len(),
    };
    let namespace = checkpoint_path
        .and_then(|path| super::checkpoint::load(path).ok().flatten())
        .map(|ckpt| ckpt.namespace)
        .unwrap_or(super::projection::MIGRATION_BOOT_NONCE);
    check_prefix(
        &records[..processed.min(records.len())],
        &receipts,
        namespace,
    )
}

/// Render a compact owner table for CLI output.
pub fn render_owner_table(receipts: &[Receipt]) -> String {
    let views = view_receipts(receipts);
    let mut lines = Vec::new();
    for (id, view) in &views {
        let owner = view
            .owner()
            .map(|(worker, lease)| format!("{worker}@{}", lease.render()))
            .unwrap_or_else(|| "-".into());
        let state = match view.terminal {
            Some(ReceiptKind::Closed) => "closed",
            Some(ReceiptKind::Rejected) => "rejected",
            None => "active",
            Some(other) => {
                // terminal is only ever set for Closed/Rejected.
                let _ = other;
                "active"
            }
        };
        let workers = view.workers.iter().cloned().collect::<Vec<_>>().join(",");
        lines.push(format!(
            "{id}\towner={owner}\tworkers={workers}\tdelivered={}\tstate={}\tevents={}",
            view.delivered_watermark,
            state,
            view.events.len()
        ));
    }
    lines.join("\n")
}

/// Re-exported for callers that only need the placeholder constant.
pub const UNKNOWN_EPOCH: u64 = UNKNOWN_LEASE_EPOCH;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::source::LegacyRecord;
    use std::fs;

    fn rec(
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

    #[test]
    fn prefix_consistency_matches_plan_output() {
        let records = vec![
            rec(2, 1, 7, 0xabc, "old", "claimed"),
            rec(3, 2, 7, 0xabc, "old", "delivered:12"),
            rec(4, 3, 8, 0xdef, "next", "closed"),
        ];
        let plan = MigrationPlan::build(
            records.clone(),
            30,
            1,
            super::super::projection::MIGRATION_BOOT_NONCE,
            "x.tsv".into(),
        )
        .unwrap();
        // Commit the first two records (the abc group).
        let committed: Vec<_> = plan
            .record_outputs
            .iter()
            .take(2)
            .flat_map(|indices| indices.iter().map(|i| plan.receipts[*i].clone()))
            .collect();
        let report = check_plan_prefix(&plan, 2, &committed).unwrap();
        assert!(report.is_consistent(), "{report:?}");
        let report = check_prefix(&records[..2], &committed, plan.namespace).unwrap();
        assert!(report.is_consistent(), "{report:?}");
    }

    #[test]
    fn divergence_is_detected_when_worker_changes() {
        let records = vec![rec(2, 1, 7, 0xabc, "old", "claimed")];
        let plan = MigrationPlan::build(
            records,
            10,
            1,
            super::super::projection::MIGRATION_BOOT_NONCE,
            "x.tsv".into(),
        )
        .unwrap();
        let mut tampered = plan.receipts.clone();
        tampered[1].worker = "intruder".into(); // row receipt is index 1 (accepted is 0)
        let report = check_plan_prefix(&plan, 1, &tampered).unwrap();
        assert!(!report.is_consistent());
        assert!(report.divergences.iter().any(|d| d.code == "receipt_drift"));
    }

    #[test]
    fn file_level_check_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "handlemux-consistency-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let source = dir.join("v1.tsv");
        fs::write(
            &source,
            "# comment\n1\t1\t7\t0000000000000abc\tworker-old\tclaimed\n",
        )
        .unwrap();
        let plan = MigrationPlan::build(
            super::super::source::parse_legacy_bytes(&fs::read(&source).unwrap()).unwrap(),
            fs::metadata(&source).unwrap().len(),
            crate::digest64(&fs::read(&source).unwrap()),
            super::super::projection::MIGRATION_BOOT_NONCE,
            source.clone(),
        )
        .unwrap();
        let out = dir.join("v2.log");
        fs::write(&out, plan.prefix_bytes(plan.receipts.len() as u64)).unwrap();
        let report = check_migration_files(&source, &out, None).unwrap();
        assert!(report.is_consistent(), "{:?}", report.divergences);
        fs::remove_dir_all(&dir).ok();
    }
}

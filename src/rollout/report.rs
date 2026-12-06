//! Reviewable rollout report rendering.
//!
//! The report is produced only from durable evidence (the rollout journal)
//! plus the live owner index, so an auditor can regenerate it offline with
//! `handlemuxctl rollout`.

use super::journal::{
    parse_rollback_detail_public, rollback_receipts, RollbackReceipt, RolloutEvent,
    RolloutEventKind,
};
use crate::identity::ConnectionId;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerationView {
    pub generation: u64,
    pub worker: String,
    pub status: &'static str,
    pub owned_connections: Vec<ConnectionId>,
}

#[derive(Clone, Debug)]
pub struct RolloutReport {
    pub generations: Vec<GenerationView>,
    pub rollback_receipts: Vec<RollbackReceipt>,
    pub journal_events: usize,
    pub chain_digest: u64,
}

impl RolloutReport {
    /// Build a report from journal events and a live owner projection
    /// (`worker -> connections it still owns`).
    pub fn build(
        events: &[RolloutEvent],
        owners: &BTreeMap<String, Vec<ConnectionId>>,
    ) -> crate::Result<Self> {
        // Latest known worker per generation, from cutover/startup evidence.
        let mut worker_by_generation: BTreeMap<u64, String> = BTreeMap::new();
        let mut rolled_back: BTreeMap<u64, ()> = BTreeMap::new();
        let mut active_generation = 0u64;
        for event in events {
            match event.kind {
                RolloutEventKind::Startup => {
                    worker_by_generation.insert(event.generation, event.worker.clone());
                    active_generation = event.generation;
                }
                RolloutEventKind::Cutover => {
                    worker_by_generation.insert(event.generation, event.worker.clone());
                    active_generation = event.generation;
                }
                RolloutEventKind::Rollback => {
                    rolled_back.insert(event.generation, ());
                    let (restored, _) = parse_rollback_detail_public(&event.detail)?;
                    active_generation = restored;
                }
                _ => {}
            }
        }
        let mut generations = Vec::new();
        for (generation, worker) in &worker_by_generation {
            let status = if rolled_back.contains_key(generation) {
                "rolled-back"
            } else if *generation == active_generation {
                "active"
            } else {
                "draining"
            };
            let mut owned_connections = owners.get(worker).cloned().unwrap_or_default();
            owned_connections.sort_unstable();
            generations.push(GenerationView {
                generation: *generation,
                worker: worker.clone(),
                status,
                owned_connections,
            });
        }
        let rollback_receipts = rollback_receipts(events)?;
        let chain_digest = events.last().map(RolloutEvent::digest).unwrap_or(0);
        Ok(Self {
            generations,
            rollback_receipts,
            journal_events: events.len(),
            chain_digest,
        })
    }

    /// Stable, machine-grep-friendly text representation.
    pub fn render(&self) -> String {
        let mut output = String::new();
        output.push_str("ROLLOUT REPORT\n");
        output.push_str(&format!("journal_events={}\n", self.journal_events));
        output.push_str(&format!("chain_digest={:016x}\n", self.chain_digest));
        output.push_str("generations:\n");
        for view in &self.generations {
            output.push_str(&format!(
                "  generation={} worker={} status={} owned={}\n",
                view.generation,
                view.worker,
                view.status,
                view.owned_connections.len()
            ));
            for connection in &view.owned_connections {
                output.push_str(&format!("    owner {} -> {connection}\n", view.worker));
            }
        }
        if self.rollback_receipts.is_empty() {
            output.push_str("rollback_receipts=0\n");
        } else {
            output.push_str(&format!(
                "rollback_receipts={}\n",
                self.rollback_receipts.len()
            ));
            for receipt in &self.rollback_receipts {
                output.push_str(&format!(
                    "  receipt seq={} rolled_back_generation={} candidate={} restored_generation={} restored_worker={} reason={} pinned={} digest={:016x}\n",
                    receipt.event_sequence,
                    receipt.rolled_back_generation,
                    receipt.candidate_worker,
                    receipt.restored_generation,
                    receipt.restored_worker,
                    receipt.reason,
                    receipt.pinned_connections.len(),
                    receipt.chain_digest,
                ));
                for connection in &receipt.pinned_connections {
                    output.push_str(&format!("    pinned {connection}\n"));
                }
            }
        }
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rollout::journal::{encode_rollback_detail, RolloutEventKind};

    fn event(
        sequence: u64,
        kind: RolloutEventKind,
        generation: u64,
        worker: &str,
        detail: String,
    ) -> RolloutEvent {
        RolloutEvent {
            sequence,
            unix_nanos: sequence as u128,
            kind,
            generation,
            worker: worker.into(),
            connection: None,
            detail,
            prev_digest: 0,
        }
    }

    #[test]
    fn report_reflects_rollback_and_restored_generation() {
        let events = vec![
            event(1, RolloutEventKind::Startup, 1, "worker-1", String::new()),
            event(2, RolloutEventKind::Cutover, 2, "worker-2", String::new()),
            event(
                3,
                RolloutEventKind::Rollback,
                2,
                "worker-2",
                encode_rollback_detail("candidate_exited", 1, "worker-1"),
            ),
        ];
        let owners = BTreeMap::new();
        let report = RolloutReport::build(&events, &owners).unwrap();
        assert_eq!(report.generations.len(), 2);
        assert_eq!(report.generations[0].status, "active");
        assert_eq!(report.generations[1].status, "rolled-back");
        assert_eq!(report.rollback_receipts.len(), 1);
        let rendered = report.render();
        assert!(rendered.contains("generation=1 worker=worker-1 status=active"));
        assert!(rendered.contains("generation=2 worker=worker-2 status=rolled-back"));
        assert!(rendered.contains("restored_worker=worker-1"));
    }
}

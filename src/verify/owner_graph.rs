//! Independent bipartite owner/connection projection.

use crate::identity::ConnectionId;
use crate::receipt::{Receipt, ReceiptKind};
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OwnerGraph {
    by_worker: BTreeMap<String, BTreeSet<ConnectionId>>,
    by_connection: BTreeMap<ConnectionId, (String, u64)>,
    terminal: BTreeSet<ConnectionId>,
}

impl OwnerGraph {
    pub fn from_receipts(receipts: &[Receipt]) -> Result<Self> {
        let mut graph = Self::default();
        for receipt in receipts {
            graph.apply(receipt)?;
        }
        Ok(graph)
    }

    pub fn apply(&mut self, receipt: &Receipt) -> Result<()> {
        if self.terminal.contains(&receipt.connection) {
            return Err(Error::Invariant(format!(
                "owner graph saw {} after terminal {}",
                receipt.kind, receipt.connection
            )));
        }
        match receipt.kind {
            ReceiptKind::Claimed => self.claim(
                receipt.connection,
                receipt.worker.clone(),
                receipt.lease_epoch,
            )?,
            ReceiptKind::Closed => self.close(receipt.connection)?,
            ReceiptKind::Rejected => {
                // A pinned owner may be terminated by a post-rollback rejected
                // receipt; close it through the normal path so its owner edge
                // is retired rather than rejected as an illegal transition.
                if self.by_connection.contains_key(&receipt.connection) {
                    self.close(receipt.connection)?;
                } else {
                    self.terminal.insert(receipt.connection);
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn claim(
        &mut self,
        connection: ConnectionId,
        worker: String,
        lease_epoch: u64,
    ) -> Result<()> {
        if worker.is_empty() || lease_epoch == 0 {
            return Err(Error::Invariant("owner graph claim lacks identity".into()));
        }
        if let Some(existing) = self.by_connection.get(&connection) {
            if existing.0 == worker && existing.1 == lease_epoch {
                return Ok(());
            }
            return Err(Error::DuplicateConnection(connection.to_string()));
        }
        self.by_connection
            .insert(connection, (worker.clone(), lease_epoch));
        self.by_worker.entry(worker).or_default().insert(connection);
        Ok(())
    }

    pub fn close(&mut self, connection: ConnectionId) -> Result<()> {
        let (worker, _) = self
            .by_connection
            .remove(&connection)
            .ok_or_else(|| Error::UnknownConnection(connection.to_string()))?;
        let connections = self
            .by_worker
            .get_mut(&worker)
            .ok_or_else(|| Error::Invariant("worker reverse index missing".into()))?;
        connections.remove(&connection);
        if connections.is_empty() {
            self.by_worker.remove(&worker);
        }
        self.terminal.insert(connection);
        Ok(())
    }

    pub fn owner(&self, connection: ConnectionId) -> Option<(&str, u64)> {
        self.by_connection
            .get(&connection)
            .map(|(worker, epoch)| (worker.as_str(), *epoch))
    }

    pub fn connections(&self, worker: &str) -> Vec<ConnectionId> {
        self.by_worker
            .get(worker)
            .map(|items| items.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn workers(&self) -> impl Iterator<Item = (&str, usize)> {
        self.by_worker
            .iter()
            .map(|(worker, connections)| (worker.as_str(), connections.len()))
    }

    pub fn active_count(&self) -> usize {
        self.by_connection.len()
    }

    pub fn terminal_count(&self) -> usize {
        self.terminal.len()
    }

    pub fn check_invariants(&self) -> Result<()> {
        let reverse_count: usize = self.by_worker.values().map(BTreeSet::len).sum();
        if reverse_count != self.by_connection.len() {
            return Err(Error::Invariant("owner graph index size differs".into()));
        }
        for (connection, (worker, _)) in &self.by_connection {
            if self.terminal.contains(connection) {
                return Err(Error::Invariant("terminal connection still owned".into()));
            }
            if !self
                .by_worker
                .get(worker)
                .is_some_and(|connections| connections.contains(connection))
            {
                return Err(Error::Invariant("owner graph reverse edge missing".into()));
            }
        }
        Ok(())
    }

    pub fn compare_live(&self, expected: &BTreeMap<ConnectionId, (String, u64)>) -> OwnerGraphDiff {
        let missing = expected
            .iter()
            .filter_map(|(connection, owner)| {
                (self.by_connection.get(connection) != Some(owner)).then_some(*connection)
            })
            .collect();
        let unexpected = self
            .by_connection
            .keys()
            .filter(|connection| !expected.contains_key(connection))
            .copied()
            .collect();
        OwnerGraphDiff { missing, unexpected }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OwnerGraphDiff {
    pub missing: Vec<ConnectionId>,
    pub unexpected: Vec<ConnectionId>,
}

impl OwnerGraphDiff {
    pub fn is_empty(&self) -> bool {
        self.missing.is_empty() && self.unexpected.is_empty()
    }
}

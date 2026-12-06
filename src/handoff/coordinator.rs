//! Ownership coordinator for offers, retransmission and late ACK isolation.

use super::{HandoffEnvelope, LeaseBook, LeaseState};
use crate::identity::ConnectionId;
use crate::{Error, Result};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AckDisposition {
    Committed,
    Duplicate,
    LateIsolated {
        current_epoch: u64,
        current_worker: String,
    },
}

#[derive(Clone, Debug)]
pub struct OwnershipProof {
    pub connection: ConnectionId,
    pub worker: String,
    pub lease_epoch: u64,
    pub ack_token: u64,
    pub committed_at: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsolatedAck {
    pub connection: ConnectionId,
    pub offered_epoch: u64,
    pub worker: String,
    pub token: u64,
    pub observed_current_epoch: u64,
}

#[derive(Debug, Default)]
pub struct ClaimCoordinator {
    leases: LeaseBook,
    ownership: HashMap<ConnectionId, OwnershipProof>,
    isolated: Vec<IsolatedAck>,
    worker_counts: BTreeMap<String, usize>,
}

impl ClaimCoordinator {
    pub fn offer(
        &mut self,
        connection: ConnectionId,
        worker: impl Into<String>,
        delivered_watermark: u64,
        timeout: Duration,
        nonce: u64,
    ) -> Result<HandoffEnvelope> {
        if self.ownership.contains_key(&connection) {
            return Err(Error::DuplicateConnection(connection.to_string()));
        }
        self.leases.offer(
            connection,
            worker,
            delivered_watermark,
            timeout,
            nonce,
        )
    }

    pub fn acknowledge(
        &mut self,
        connection: ConnectionId,
        offered_epoch: u64,
        worker: &str,
        token: u64,
        now: Instant,
    ) -> Result<AckDisposition> {
        if let Some(owner) = self.ownership.get(&connection) {
            if owner.worker == worker
                && owner.lease_epoch == offered_epoch
                && owner.ack_token == token
            {
                return Ok(AckDisposition::Duplicate);
            }
            self.isolated.push(IsolatedAck {
                connection,
                offered_epoch,
                worker: worker.to_owned(),
                token,
                observed_current_epoch: owner.lease_epoch,
            });
            return Ok(AckDisposition::LateIsolated {
                current_epoch: owner.lease_epoch,
                current_worker: owner.worker.clone(),
            });
        }
        let (current_epoch, current_worker) = {
            let current = self
                .leases
                .lease(connection)
                .ok_or_else(|| Error::UnknownConnection(connection.to_string()))?;
            (current.envelope.lease_epoch, current.envelope.worker.clone())
        };
        let stale = {
            let current = self.leases.lease(connection).expect("lease checked above");
            current.envelope.lease_epoch != offered_epoch
                || current.envelope.worker != worker
                || current.envelope.ack_token() != token
                || current.state == LeaseState::Revoked
        };
        // A matching ACK that arrives after the offer deadline may only
        // commit if this same worker proved a pre-deadline FD receipt
        // (`claim_at` enforces that); otherwise it is isolated like a stale
        // epoch so it can never be promoted to ownership.
        let isolation = if stale {
            Some((current_epoch, current_worker))
        } else {
            match self
                .leases
                .claim_at(connection, offered_epoch, worker, token, now)
            {
                Ok(_) => None,
                Err(Error::LateAcknowledgement { .. }) => Some((current_epoch, current_worker)),
                Err(error) => return Err(error),
            }
        };
        if let Some((current_epoch, current_worker)) = isolation {
            self.isolated.push(IsolatedAck {
                connection,
                offered_epoch,
                worker: worker.to_owned(),
                token,
                observed_current_epoch: current_epoch,
            });
            return Ok(AckDisposition::LateIsolated {
                current_epoch,
                current_worker,
            });
        }
        self.ownership.insert(
            connection,
            OwnershipProof {
                connection,
                worker: worker.to_owned(),
                lease_epoch: offered_epoch,
                ack_token: token,
                committed_at: now,
            },
        );
        *self.worker_counts.entry(worker.to_owned()).or_insert(0) += 1;
        Ok(AckDisposition::Committed)
    }

    pub fn expire(&mut self, now: Instant) -> Vec<HandoffEnvelope> {
        self.leases.revoke_expired(now)
    }

    /// Record the same worker's proof that it received the descriptor.  A
    /// receipt after the offer deadline revokes the unclaimed lease, so a
    /// later ACK can never promote it.
    pub fn acknowledge_receipt(
        &mut self,
        connection: ConnectionId,
        lease_epoch: u64,
        worker: &str,
        received_at: Instant,
    ) -> Result<bool> {
        self.leases
            .record_received(connection, lease_epoch, worker, received_at)
    }

    pub fn owner(&self, connection: ConnectionId) -> Option<&OwnershipProof> {
        self.ownership.get(&connection)
    }

    /// Forced retirement isolates outstanding leases that were never
    /// committed, without touching the ownership proof of any committed
    /// connection.  Callers keep the returned connections' descriptors
    /// quarantined rather than promoting them.
    pub fn retire_pending(&mut self, worker: &str) -> Vec<HandoffEnvelope> {
        let mut isolated = Vec::new();
        let pending: Vec<_> = self
            .leases
            .iter_offered()
            .filter(|lease| lease.envelope.worker == worker)
            .map(|lease| lease.envelope.clone())
            .collect();
        for envelope in pending {
            self.leases
                .revoke(envelope.connection, envelope.lease_epoch);
            isolated.push(envelope);
        }
        isolated
    }

    pub fn isolated_acks(&self) -> &[IsolatedAck] {
        &self.isolated
    }

    pub fn worker_connection_count(&self, worker: &str) -> usize {
        self.worker_counts.get(worker).copied().unwrap_or(0)
    }

    pub fn finish(&mut self, connection: ConnectionId) -> Result<OwnershipProof> {
        let proof = self
            .ownership
            .remove(&connection)
            .ok_or_else(|| Error::UnknownConnection(connection.to_string()))?;
        if let Some(count) = self.worker_counts.get_mut(&proof.worker) {
            *count -= 1;
            if *count == 0 {
                self.worker_counts.remove(&proof.worker);
            }
        }
        self.leases.finish(connection);
        Ok(proof)
    }

    pub fn check_invariants(&self) -> Result<()> {
        let counted: usize = self.worker_counts.values().sum();
        if counted != self.ownership.len() {
            return Err(Error::Invariant(format!(
                "worker count {counted} differs from owners {}",
                self.ownership.len()
            )));
        }
        for (connection, owner) in &self.ownership {
            let lease = self
                .leases
                .lease(*connection)
                .ok_or_else(|| Error::Invariant("owner without lease".into()))?;
            if lease.state != LeaseState::Claimed
                || lease.envelope.worker != owner.worker
                || lease.envelope.lease_epoch != owner.lease_epoch
            {
                return Err(Error::Invariant("owner and claimed lease disagree".into()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_offer_ack_is_isolated() {
        let id = ConnectionId::new(1, 1, 1, 4).unwrap();
        let mut coordinator = ClaimCoordinator::default();
        let first = coordinator
            .offer(id, "old", 0, Duration::from_millis(1), 1)
            .unwrap();
        coordinator.expire(Instant::now() + Duration::from_secs(1));
        let second = coordinator
            .offer(id, "new", 0, Duration::from_secs(1), 2)
            .unwrap();
        assert!(matches!(
            coordinator
                .acknowledge(id, first.lease_epoch, "old", first.ack_token(), Instant::now())
                .unwrap(),
            AckDisposition::LateIsolated { .. }
        ));
        assert_eq!(
            coordinator
                .acknowledge(id, second.lease_epoch, "new", second.ack_token(), Instant::now())
                .unwrap(),
            AckDisposition::Committed
        );
        coordinator.check_invariants().unwrap();
    }

    /// ACK delivered after the deadline without a proven pre-deadline receipt
    /// must never commit, while the same ACK backed by a receipt does.
    #[test]
    fn late_ack_commits_only_with_pre_deadline_receipt() {
        let id = ConnectionId::new(1, 1, 1, 5).unwrap();
        let mut coordinator = ClaimCoordinator::default();
        // Offer with a 0 ms timeout so the deadline is already behind us.
        let envelope = coordinator
            .offer(id, "old", 0, Duration::from_millis(1), 1)
            .unwrap();
        let late = Instant::now() + Duration::from_secs(1);

        assert!(matches!(
            coordinator
                .acknowledge(id, envelope.lease_epoch, "old", envelope.ack_token(), late)
                .unwrap(),
            AckDisposition::LateIsolated { .. }
        ));
        assert!(coordinator.isolated_acks().len() == 1);

        // A fresh offer plus a receipt recorded before its deadline allows
        // a late ACK to commit.
        let id2 = ConnectionId::new(1, 1, 1, 6).unwrap();
        let second = coordinator
            .offer(id2, "old", 0, Duration::from_millis(1), 2)
            .unwrap();
        let receipt = Instant::now();
        coordinator
            .acknowledge_receipt(id2, second.lease_epoch, "old", receipt)
            .unwrap();
        // The receipt predates the deadline, but the ACK still arrives later.
        let late = late + Duration::from_millis(1);
        assert_eq!(
            coordinator
                .acknowledge(id2, second.lease_epoch, "old", second.ack_token(), late)
                .unwrap(),
            AckDisposition::Committed
        );
        coordinator.check_invariants().unwrap();
    }

    /// Forced retirement isolates outstanding offers without interrupting an
    /// already committed owner.
    #[test]
    fn retire_pending_preserves_committed_owner() {
        let owner_id = ConnectionId::new(1, 1, 1, 7).unwrap();
        let pending_id = ConnectionId::new(1, 1, 1, 8).unwrap();
        let mut coordinator = ClaimCoordinator::default();
        let owner = coordinator
            .offer(owner_id, "old", 0, Duration::from_secs(10), 1)
            .unwrap();
        let pending = coordinator
            .offer(pending_id, "old", 0, Duration::from_secs(10), 2)
            .unwrap();
        coordinator
            .acknowledge(owner_id, owner.lease_epoch, "old", owner.ack_token(), Instant::now())
            .unwrap();
        let isolated = coordinator.retire_pending("old");
        assert_eq!(isolated.len(), 1);
        assert_eq!(isolated[0].connection, pending_id);
        assert!(coordinator.owner(owner_id).is_some());
        assert!(coordinator.owner(pending_id).is_none());
        assert!(matches!(
            coordinator
                .acknowledge(pending_id, pending.lease_epoch, "old", pending.ack_token(), Instant::now())
                .unwrap(),
            AckDisposition::LateIsolated { .. }
        ));
        coordinate_owner_still_active(&coordinator, owner_id);
    }

    fn coordinate_owner_still_active(coordinator: &ClaimCoordinator, id: ConnectionId) {
        assert!(coordinator.owner(id).is_some());
        assert_eq!(coordinator.worker_connection_count("old"), 1);
    }
}

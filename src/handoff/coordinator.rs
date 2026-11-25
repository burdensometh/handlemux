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
        let current = self
            .leases
            .lease(connection)
            .ok_or_else(|| Error::UnknownConnection(connection.to_string()))?;
        if current.envelope.lease_epoch != offered_epoch
            || current.envelope.worker != worker
            || current.envelope.ack_token() != token
            || current.state == LeaseState::Revoked
        {
            let current_epoch = current.envelope.lease_epoch;
            let current_worker = current.envelope.worker.clone();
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
        self.leases
            .claim(connection, offered_epoch, worker, token)?;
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

    pub fn owner(&self, connection: ConnectionId) -> Option<&OwnershipProof> {
        self.ownership.get(&connection)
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
}

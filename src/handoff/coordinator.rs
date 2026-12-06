//! Ownership coordinator for offers, retransmission and late ACK isolation.

use super::{HandoffEnvelope, LeaseBook, LeaseState};
use crate::identity::ConnectionId;
use crate::journal::{PublishState, RecoveryReport};
use crate::proof::ClaimProof;
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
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

impl OwnershipProof {
    /// The claim proof for this owner.  `delivered_watermark` is the byte
    /// watermark observed when the owner was committed.
    pub fn claim_proof(&self, delivered_watermark: u64) -> Result<ClaimProof> {
        ClaimProof::new(
            self.connection,
            self.worker.clone(),
            self.lease_epoch,
            self.ack_token,
            delivered_watermark,
        )
    }
}

/// An offer paired with the proof that remote workers must acknowledge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedClaim {
    pub envelope: HandoffEnvelope,
    pub proof: ClaimProof,
}

/// A connection reopened after a crash, with either a published owner or an
/// unresolved intent that forbids a new offer.
#[derive(Clone, Debug)]
pub enum RecoveredOwner {
    Published(ClaimProof),
    IntentOnly(ClaimProof),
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
    /// Connections whose durable intent has not been resolved into an owner.
    /// A new offer is refused while one of these is present.
    unresolved: BTreeMap<ConnectionId, ClaimProof>,
    published_without_receipt: BTreeMap<ConnectionId, ClaimProof>,
    /// Owners rebuilt from recovery rather than a live lease.  Their receipt
    /// has since been written, so they no longer appear in
    /// `published_without_receipt` but remain owners until closed.
    recovered_owners: BTreeSet<ConnectionId>,
    /// Connections whose intent is fully settled in the receipt log.  They
    /// already have a durable owner, so a new offer for the same identity is
    /// refused even though no live lease remains.
    retired: BTreeSet<ConnectionId>,
}

impl ClaimCoordinator {
    /// Rebuild coordinator state from a crash-recovery report.
    ///
    /// * `ReceiptMissing` entries become live owners whose `claimed` receipt
    ///   still has to be appended.  They are real owners, so they are counted
    ///   and may not be re-offered.
    /// * `Pending` entries stay unresolved: the worker may hold the
    ///   descriptor, so a new offer is refused until the proof is claimed.
    /// * `Settled` entries need no live state; the receipt log is authoritative.
    pub fn recover_from(report: &RecoveryReport) -> Result<Self> {
        let mut coordinator = Self::default();
        for entry in report.entries.values() {
            let proof = entry.intent.proof.clone();
            match entry.state {
                PublishState::Pending => {
                    coordinator.unresolved.insert(proof.connection, proof);
                }
                PublishState::ReceiptMissing => {
                    coordinator.ownership.insert(
                        proof.connection,
                        OwnershipProof {
                            connection: proof.connection,
                            worker: proof.worker.clone(),
                            lease_epoch: proof.lease_epoch,
                            ack_token: proof.ack_token,
                            committed_at: Instant::now(),
                        },
                    );
                    *coordinator
                        .worker_counts
                        .entry(proof.worker.clone())
                        .or_insert(0) += 1;
                    coordinator
                        .recovered_owners
                        .insert(proof.connection);
                    coordinator
                        .published_without_receipt
                        .insert(proof.connection, proof);
                }
                PublishState::Settled => {
                    coordinator.retired.insert(proof.connection);
                }
            }
        }
        coordinator.check_invariants()?;
        Ok(coordinator)
    }

    /// Offer a connection through the plain lease path.  This is used by the
    /// deterministic lease tests and callers that journal their own intents;
    /// it does not open a durable unresolved intent.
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

    /// Offer a connection and return the envelope together with the claim
    /// proof that must be journalled before the descriptor is sent.
    ///
    /// A connection with an unresolved intent is refused outright: the
    /// worker for that intent may already hold the descriptor, so a fresh
    /// offer would create a second owner.  A published owner whose `claimed`
    /// receipt has not yet been written is likewise refused until recovery
    /// appends the receipt.
    pub fn prepare_offer(
        &mut self,
        connection: ConnectionId,
        worker: impl Into<String>,
        delivered_watermark: u64,
        timeout: Duration,
        nonce: u64,
    ) -> Result<PreparedClaim> {
        if self.ownership.contains_key(&connection) || self.retired.contains(&connection) {
            return Err(Error::DuplicateConnection(connection.to_string()));
        }
        if let Some(proof) = self.unresolved.get(&connection) {
            return Err(Error::Invariant(format!(
                "{} has an unresolved intent at epoch {}; refusing a new offer",
                connection, proof.lease_epoch
            )));
        }
        let envelope = self.leases.offer(
            connection,
            worker,
            delivered_watermark,
            timeout,
            nonce,
        )?;
        let proof = ClaimProof::for_envelope(&envelope)?;
        self.unresolved.insert(connection, proof.clone());
        Ok(PreparedClaim { envelope, proof })
    }

    /// Update the watermark carried by an unresolved intent to the exact
    /// bytes the coordinator observed before sending the descriptor.  Only
    /// the watermark may change; identity, worker, epoch and token are fixed.
    pub fn recover_intent(
        &mut self,
        connection: ConnectionId,
        delivered_watermark: u64,
    ) -> Result<ClaimProof> {
        if self.ownership.contains_key(&connection) {
            return Err(Error::DuplicateConnection(connection.to_string()));
        }
        let proof = self.unresolved.get_mut(&connection).ok_or_else(|| {
            Error::Invariant(format!("{connection} has no unresolved intent"))
        })?;
        if proof.delivered_watermark != delivered_watermark {
            proof.delivered_watermark = delivered_watermark;
        }
        Ok(proof.clone())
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
        self.unresolved.remove(&connection);
        *self.worker_counts.entry(worker.to_owned()).or_insert(0) += 1;
        Ok(AckDisposition::Committed)
    }

    pub fn expire(&mut self, now: Instant) -> Vec<HandoffEnvelope> {
        self.leases.revoke_expired(now)
    }

    pub fn owner(&self, connection: ConnectionId) -> Option<&OwnershipProof> {
        self.ownership.get(&connection)
    }

    /// Proofs whose `claimed` receipt still has to be written after recovery.
    /// The coordinator is the owner; the caller appends the receipt and then
    /// calls [`mark_receipt_written`](Self::mark_receipt_written).
    pub fn published_without_receipt(&self) -> impl Iterator<Item = &ClaimProof> {
        self.published_without_receipt.values()
    }

    /// Clear a recovered receipt-pending entry once its receipt is on disk.
    /// The connection remains a real owner until it is finished.
    pub fn mark_receipt_written(&mut self, connection: ConnectionId) -> Result<ClaimProof> {
        let proof = self
            .published_without_receipt
            .remove(&connection)
            .ok_or_else(|| Error::Invariant(format!("{connection} has no pending receipt")))?;
        self.recovered_owners.insert(connection);
        Ok(proof)
    }

    pub fn unresolved_intent(&self, connection: ConnectionId) -> Option<&ClaimProof> {
        self.unresolved.get(&connection)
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
        self.recovered_owners.remove(&connection);
        self.published_without_receipt.remove(&connection);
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
        if self.published_without_receipt.len()
            > self.ownership.len()
        {
            return Err(Error::Invariant(
                "more pending receipts than live owners".into(),
            ));
        }
        for (connection, proof) in &self.published_without_receipt {
            if !self.ownership.contains_key(connection) {
                return Err(Error::Invariant(format!(
                    "{connection} has a pending receipt without an owner"
                )));
            }
            if self.ownership[connection].worker != proof.worker
                || self.ownership[connection].lease_epoch != proof.lease_epoch
            {
                return Err(Error::Invariant(format!(
                    "{connection} pending receipt disagrees with its owner"
                )));
            }
        }
        for (connection, owner) in &self.ownership {
            if self.published_without_receipt.contains_key(connection)
                || self.recovered_owners.contains(connection)
            {
                // Recovered owner; its lease was never rebuilt.
                continue;
            }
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
        for connection in self.unresolved.keys() {
            if self.ownership.contains_key(connection) {
                return Err(Error::Invariant(format!(
                    "{connection} is both unresolved and owned"
                )));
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

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use crate::journal::{IntentRecord, PublishJournal, RecoveryReport};
    use crate::proof::ClaimProof;
    use crate::receipt::{Receipt, ReceiptKind};
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!("handlemux-coord-{name}-{stamp}"));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn intent(&self) -> PathBuf {
            self.0.join("intents.v1.tsv")
        }
        fn claim(&self) -> PathBuf {
            self.0.join("claims.v1.tsv")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn id(cookie: u64) -> ConnectionId {
        ConnectionId::new(1, 1, cookie, cookie + 100).unwrap()
    }

    fn claimed_receipt(sequence: u64, proof: &ClaimProof) -> Receipt {
        Receipt {
            sequence,
            unix_nanos: sequence as u128,
            kind: ReceiptKind::Claimed,
            connection: proof.connection,
            lease_epoch: proof.lease_epoch,
            worker: proof.worker.clone(),
            delivered_bytes: proof.delivered_watermark,
            detail: proof.detail(),
        }
    }

    fn report_with(state: PublishState, proof: ClaimProof) -> RecoveryReport {
        RecoveryReport {
            entries: BTreeMap::from([(
                proof.connection,
                crate::journal::RecoveryEntry {
                    intent: IntentRecord::new(proof.connection.socket_cookie, proof).unwrap(),
                    state,
                },
            )]),
            repaired_prefix: false,
        }
    }

    #[test]
    fn prepared_offer_journals_the_exact_proof_before_any_receipt() {
        let connection = id(1);
        let mut coordinator = ClaimCoordinator::default();
        let prepared = coordinator
            .prepare_offer(connection, "worker-1", 0, Duration::from_secs(5), 9)
            .unwrap();
        assert!(prepared.proof.binds(&prepared.envelope));
        assert_eq!(
            coordinator.unresolved_intent(connection),
            Some(&prepared.proof)
        );
        // A second offer is refused until the intent is claimed.
        assert!(coordinator
            .prepare_offer(connection, "worker-1", 0, Duration::from_secs(5), 10)
            .is_err());
    }

    #[test]
    fn unresolved_intent_blocks_reoffer_after_recovery() {
        let connection = id(2);
        let proof = ClaimProof::new(connection, "worker-1", 1, 0x5151, 4).unwrap();
        let mut coordinator =
            ClaimCoordinator::recover_from(&report_with(PublishState::Pending, proof))
                .unwrap();
        assert!(coordinator
            .prepare_offer(connection, "worker-1", 0, Duration::from_secs(5), 11)
            .is_err());
        assert!(coordinator
            .prepare_offer(connection, "worker-2", 0, Duration::from_secs(5), 12)
            .is_err());
    }

    #[test]
    fn published_without_receipt_is_a_real_owner_and_cannot_be_reoffered() {
        let connection = id(3);
        let proof = ClaimProof::new(connection, "worker-1", 1, 0x6161, 4).unwrap();
        let mut coordinator =
            ClaimCoordinator::recover_from(&report_with(PublishState::ReceiptMissing, proof.clone()))
                .unwrap();
        assert_eq!(coordinator.owner(connection).unwrap().worker, "worker-1");
        assert!(coordinator
            .prepare_offer(connection, "worker-1", 0, Duration::from_secs(5), 13)
            .is_err());
        assert_eq!(
            coordinator.published_without_receipt().next().cloned(),
            Some(proof.clone())
        );
        coordinator.mark_receipt_written(connection).unwrap();
        coordinator.check_invariants().unwrap();
    }

    #[test]
    fn settled_connection_cannot_be_reoffered() {
        // A committed claim already in the receipt log must not be reoffered.
        let connection = id(4);
        let proof = ClaimProof::new(connection, "worker-1", 1, 0x7171, 4).unwrap();
        let mut coordinator =
            ClaimCoordinator::recover_from(&report_with(PublishState::Settled, proof)).unwrap();
        assert!(coordinator
            .prepare_offer(connection, "worker-1", 0, Duration::from_secs(5), 14)
            .is_err());
        coordinator.check_invariants().unwrap();
    }

    #[test]
    fn crash_between_receipt_and_claim_marker_resumes_the_receipt() {
        let dir = TempDir::new("resume");
        let connection = id(5);
        let mut initial = ClaimCoordinator::default();
        let prepared = initial
            .prepare_offer(connection, "worker-1", 0, Duration::from_secs(5), 21)
            .unwrap();
        let envelope = prepared.envelope.clone();
        let proof = prepared.proof.clone();
        {
            let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
            journal
                .record_intent(&IntentRecord::new(connection.socket_cookie, proof.clone()).unwrap())
                .unwrap();
        }
        initial
            .acknowledge(
                connection,
                envelope.lease_epoch,
                "worker-1",
                envelope.ack_token(),
                Instant::now(),
            )
            .unwrap();
        // Crash before appending the claimed receipt or the claim marker.
        let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
        let receipts: Vec<Receipt> = vec![];
        let report = journal.recover(&receipts).unwrap().clone();
        assert_eq!(report.state(connection), Some(PublishState::Pending));
        let mut recovered = ClaimCoordinator::recover_from(&report).unwrap();
        // The intent is unresolved: no silent re-claim, no new offer.
        assert!(recovered.owner(connection).is_none());
        assert!(recovered
            .prepare_offer(connection, "worker-1", 0, Duration::from_secs(5), 22)
            .is_err());
    }

    #[test]
    fn committed_owner_resumes_after_crash_before_receipt() {
        let dir = TempDir::new("committed-resume");
        let connection = id(6);
        let mut coordinator = ClaimCoordinator::default();
        let prepared = coordinator
            .prepare_offer(connection, "worker-1", 0, Duration::from_secs(5), 31)
            .unwrap();
        let envelope = prepared.envelope.clone();
        let proof = prepared.proof.clone();
        let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
        journal
            .record_intent(&IntentRecord::new(connection.socket_cookie, proof.clone()).unwrap())
            .unwrap();
        coordinator
            .acknowledge(
                connection,
                envelope.lease_epoch,
                "worker-1",
                envelope.ack_token(),
                Instant::now(),
            )
            .unwrap();
        // The ACK validated: the commit marker is durable, the receipt is not.
        journal.record_claim(&proof).unwrap();
        let report = journal.recover(&[]).unwrap().clone();
        assert_eq!(report.state(connection), Some(PublishState::ReceiptMissing));
        let mut recovered = ClaimCoordinator::recover_from(&report).unwrap();
        assert_eq!(recovered.owner(connection).unwrap().worker, "worker-1");
        assert!(recovered
            .prepare_offer(connection, "worker-1", 0, Duration::from_secs(5), 32)
            .is_err());
        // Resume writes the receipt exactly once and settles the intent.
        let receipts = [claimed_receipt(1, &proof)];
        let report = journal.recover(&receipts).unwrap().clone();
        assert_eq!(report.state(connection), Some(PublishState::Settled));
        recovered.mark_receipt_written(connection).unwrap();
        recovered.check_invariants().unwrap();
    }
}

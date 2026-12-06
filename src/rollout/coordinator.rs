//! Deterministic mixed-generation rollout state machine.
//!
//! The coordinator owns *decisions*, not processes or sockets.  The daemon
//! drives it with observed events (candidate spawned, handshake result,
//! cutover, claim, handoff failure) and the coordinator decides whether new
//! connections may dispatch to the candidate, when a generation is cut over,
//! and when a rollback must restore the still-healthy old generation.
//!
//! Safety invariants enforced here:
//!
//! * a candidate cannot receive a descriptor before its capability handshake
//!   is accepted;
//! * dispatch is frozen to a candidate from the first failure until rollback
//!   completes;
//! * a connection once claimed by a candidate is *pinned*: rollback never
//!   reassignes it, and re-dispatch attempts are refused;
//! * exactly one generation is active at a time, and rollback restores the
//!   previous generation rather than inventing a new one.

use super::journal::encode_rollback_detail;
use crate::identity::ConnectionId;
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RolloutPhase {
    /// Only the initial generation exists and serves all traffic.
    Steady,
    /// Candidate process is up but the capability handshake is incomplete.
    CandidateWarming,
    /// Handshake accepted; the candidate waits for an explicit cutover.
    CandidateReady,
    /// Candidate generation is active and receives new connections.
    CutOver,
    /// A failure froze dispatch; rollback is in progress.
    RollingBack,
    /// Rollback finished; the old generation is active again.
    RolledBack,
}

#[derive(Clone, Debug)]
pub struct GenerationInfo {
    pub generation: u64,
    pub worker: String,
    pub activated_at: Instant,
}

#[derive(Clone, Debug)]
pub struct CandidateInfo {
    pub generation: u64,
    pub worker: String,
    pub warmed_at: Instant,
    pub contract_summary: String,
}

/// A failure observed while the candidate was involved with a connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandoffFailure {
    /// Worker generation the failing offer targeted (the dispatch active
    /// generation at offer time).  This is authoritative: the connection
    /// identity generation may differ after a rollback.
    pub target_generation: u64,
    pub connection: Option<ConnectionId>,
    pub lease_epoch: u64,
    pub claimed: bool,
    pub reason: String,
}

/// The decision emitted after applying a failure event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FailureDecision {
    /// Unclaimed connection: the daemon may offer it again to the restored
    /// generation under a fresh lease epoch.
    ReofferToRestored { connection: ConnectionId },
    /// Candidate had already claimed this connection; it stays pinned and
    /// must be closed rather than reassigned.
    PinnedClose { connection: ConnectionId },
    /// Failure happened before any connection existed (e.g. startup exit);
    /// only the generation-level rollback applies.
    GenerationOnly,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RollbackDecision {
    pub rolled_back_generation: u64,
    pub candidate_worker: String,
    pub restored_generation: u64,
    pub restored_worker: String,
    pub reason: String,
    pub detail: String,
    pub pinned_connections: BTreeSet<ConnectionId>,
    pub connection_decisions: Vec<FailureDecision>,
}

#[derive(Debug)]
pub struct RolloutCoordinator {
    phase: RolloutPhase,
    generations: BTreeMap<u64, GenerationInfo>,
    active_generation: u64,
    candidate: Option<CandidateInfo>,
    /// Whether the candidate has already been promoted by a cutover.  The
    /// candidate context is retained after cutover so a post-cutover failure
    /// can still drive a rollback.
    cut_over: bool,
    /// Generation that was active immediately before the current candidate.
    previous_generation: Option<u64>,
    /// Connections claimed by the candidate, never reassigned on rollback.
    pinned: BTreeMap<u64, BTreeSet<ConnectionId>>,
    /// Every generation that has ever been rolled back.
    rolled_back: BTreeSet<u64>,
    now: Instant,
}

impl RolloutCoordinator {
    pub fn new(initial_generation: u64, worker: impl Into<String>) -> Result<Self> {
        if initial_generation == 0 {
            return Err(Error::Invariant("generation must be non-zero".into()));
        }
        let worker = worker.into();
        if worker.trim().is_empty() {
            return Err(Error::Invariant("worker name must be non-empty".into()));
        }
        let now = Instant::now();
        Ok(Self {
            phase: RolloutPhase::Steady,
            generations: BTreeMap::from([(
                initial_generation,
                GenerationInfo {
                    generation: initial_generation,
                    worker,
                    activated_at: now,
                },
            )]),
            active_generation: initial_generation,
            candidate: None,
            cut_over: false,
            previous_generation: None,
            pinned: BTreeMap::new(),
            rolled_back: BTreeSet::new(),
            now,
        })
    }

    pub fn phase(&self) -> RolloutPhase {
        self.phase
    }

    pub fn active_generation(&self) -> u64 {
        self.active_generation
    }

    pub fn active_worker(&self) -> &str {
        &self.generations[&self.active_generation].worker
    }

    pub fn candidate(&self) -> Option<&CandidateInfo> {
        self.candidate.as_ref()
    }

    /// Dispatch is frozen only while a candidate is still warming (it has not
    /// passed the handshake) or a rollback is in flight.  A completed rollback
    /// leaves the restored old generation active and dispatch resumes.
    pub fn is_dispatch_frozen(&self) -> bool {
        matches!(
            self.phase,
            RolloutPhase::RollingBack | RolloutPhase::CandidateWarming
        )
    }

    /// Worker that must own every newly dispatched connection right now.
    pub fn dispatch_target(&self) -> &str {
        self.active_worker()
    }

    pub fn pinned_connections(&self, generation: u64) -> BTreeSet<ConnectionId> {
        self.pinned.get(&generation).cloned().unwrap_or_default()
    }

    pub fn rolled_back_generations(&self) -> &BTreeSet<u64> {
        &self.rolled_back
    }

    /// Record that the candidate process exists.  No descriptor may be sent
    /// until [`Self::handshake_accepted`].
    pub fn candidate_spawned(
        &mut self,
        generation: u64,
        worker: impl Into<String>,
    ) -> Result<()> {
        if self.phase != RolloutPhase::Steady && self.phase != RolloutPhase::RolledBack {
            return Err(Error::Invariant(format!(
                "cannot warm candidate in phase {:?}",
                self.phase
            )));
        }
        if generation <= self.active_generation {
            return Err(Error::Invariant(format!(
                "candidate generation {generation} must exceed active {}",
                self.active_generation
            )));
        }
        if self.generations.contains_key(&generation) {
            return Err(Error::Invariant(format!(
                "generation {generation} already exists"
            )));
        }
        let worker = worker.into();
        if worker.trim().is_empty() {
            return Err(Error::Invariant("worker name must be non-empty".into()));
        }
        self.candidate = Some(CandidateInfo {
            generation,
            worker,
            warmed_at: self.now,
            contract_summary: String::new(),
        });
        self.cut_over = false;
        self.phase = RolloutPhase::CandidateWarming;
        Ok(())
    }

    /// Capability handshake completed; records the negotiated contract.
    pub fn handshake_accepted(&mut self, contract_summary: impl Into<String>) -> Result<()> {
        let candidate = self
            .candidate
            .as_mut()
            .ok_or_else(|| Error::Invariant("handshake without spawned candidate".into()))?;
        if self.phase != RolloutPhase::CandidateWarming {
            return Err(Error::Invariant(format!(
                "handshake accepted in unexpected phase {:?}",
                self.phase
            )));
        }
        candidate.contract_summary = contract_summary.into();
        self.phase = RolloutPhase::CandidateReady;
        Ok(())
    }

    /// Handshake failed (envelope/protocol rejection).  Emits a rollback
    /// decision without ever cutting over; the old generation stays active.
    pub fn handshake_rejected(&mut self, reason: impl Into<String>) -> Result<RollbackDecision> {
        if self.phase != RolloutPhase::CandidateWarming {
            return Err(Error::Invariant(format!(
                "handshake rejection in unexpected phase {:?}",
                self.phase
            )));
        }
        let candidate = self
            .candidate
            .take()
            .expect("warming phase has candidate");
        self.rollback_internal(
            candidate,
            reason.into(),
            Vec::new(),
        )
    }

    /// Switch the active generation to the warmed candidate.  Returns the
    /// previous generation so the daemon can mark it draining.
    pub fn cutover(&mut self, drain_timeout: Duration) -> Result<u64> {
        if drain_timeout.is_zero() {
            return Err(Error::Invariant("drain timeout must be positive".into()));
        }
        let candidate = self
            .candidate
            .clone()
            .ok_or_else(|| Error::Invariant("cutover without candidate".into()))?;
        if self.phase != RolloutPhase::CandidateReady {
            return Err(Error::Invariant(format!(
                "cutover in unexpected phase {:?}",
                self.phase
            )));
        }
        let previous = self.active_generation;
        self.previous_generation = Some(previous);
        self.generations.insert(
            candidate.generation,
            GenerationInfo {
                generation: candidate.generation,
                worker: candidate.worker.clone(),
                activated_at: self.now,
            },
        );
        self.active_generation = candidate.generation;
        self.cut_over = true;
        self.phase = RolloutPhase::CutOver;
        Ok(previous)
    }

    /// A worker acknowledged ownership of a descriptor.  Claims against the
    /// active candidate generation pin the connection for the lifetime of the
    /// rollout attempt.
    pub fn record_claim(
        &mut self,
        generation: u64,
        worker: &str,
        connection: ConnectionId,
    ) -> Result<()> {
        let info = self
            .generations
            .get(&generation)
            .ok_or_else(|| Error::GenerationClosed(generation))?;
        if info.worker != worker {
            return Err(Error::WrongWorker {
                expected: info.worker.clone(),
                actual: worker.to_owned(),
            });
        }
        // A claim against a generation that already rolled back is evidence of
        // a late ACK; it must not resurrect or reassign ownership.
        if self.rolled_back.contains(&generation) {
            return Err(Error::GenerationClosed(generation));
        }
        if let Some(candidate) = &self.candidate {
            if candidate.generation == generation {
                self.pinned
                    .entry(generation)
                    .or_default()
                    .insert(connection);
            }
        }
        Ok(())
    }

    /// True when `connection` was already claimed by a candidate and may not
    /// be offered to any other worker.
    pub fn is_pinned(&self, connection: ConnectionId) -> bool {
        self.pinned
            .values()
            .any(|connections| connections.contains(&connection))
    }

    /// Refuse to re-dispatch a pinned connection.
    pub fn ensure_reassignable(&self, connection: ConnectionId) -> Result<()> {
        if self.is_pinned(connection) {
            return Err(Error::Invariant(format!(
                "{connection} is pinned to its claiming worker and cannot be reassigned"
            )));
        }
        Ok(())
    }

    /// Apply a handoff failure.  When the failing offer targeted the candidate
    /// generation the coordinator freezes dispatch and produces a rollback.
    /// Connection identity generations are independent of worker rollout
    /// generations, so eligibility is decided solely by the target generation
    /// recorded when the offer was made.
    pub fn handoff_failed(&mut self, failure: HandoffFailure) -> Result<RollbackDecision> {
        let candidate = self
            .candidate
            .clone()
            .ok_or_else(|| Error::Invariant("handoff failure without active rollout".into()))?;
        if self.phase != RolloutPhase::CutOver && self.phase != RolloutPhase::CandidateWarming {
            return Err(Error::Invariant(format!(
                "handoff failure in unexpected phase {:?}",
                self.phase
            )));
        }
        if failure.target_generation != candidate.generation {
            return Err(Error::Invariant(format!(
                "failure targets generation {} not candidate {}",
                failure.target_generation, candidate.generation
            )));
        }
        if let Some(connection) = failure.connection {
            if !failure.claimed {
                // An unclaimed connection must never have been pinned by an
                // earlier claim; a pinned one stays with the candidate forever.
                self.ensure_reassignable(connection)?;
            }
        }
        let mut decisions = Vec::new();
        if let Some(connection) = failure.connection {
            if failure.claimed {
                self.pinned
                    .entry(candidate.generation)
                    .or_default()
                    .insert(connection);
                decisions.push(FailureDecision::PinnedClose { connection });
            } else {
                decisions.push(FailureDecision::ReofferToRestored { connection });
            }
        } else {
            decisions.push(FailureDecision::GenerationOnly);
        }
        self.rollback_internal(candidate, failure.reason, decisions)
    }

    fn rollback_internal(
        &mut self,
        candidate: CandidateInfo,
        reason: String,
        connection_decisions: Vec<FailureDecision>,
    ) -> Result<RollbackDecision> {
        self.phase = RolloutPhase::RollingBack;
        let (restored_generation, restored_worker) = match self.previous_generation {
            Some(previous) => (
                previous,
                self.generations[&previous].worker.clone(),
            ),
            None => {
                // Pre-cutover rollback: the initial/steady generation is still
                // recorded and active.
                let active = self.active_generation;
                (active, self.generations[&active].worker.clone())
            }
        };
        if restored_generation == candidate.generation {
            return Err(Error::Invariant(
                "rollback would restore the candidate generation".into(),
            ));
        }
        let pinned = self
            .pinned
            .get(&candidate.generation)
            .cloned()
            .unwrap_or_default();
        let detail = encode_rollback_detail(&reason, restored_generation, &restored_worker);
        let decision = RollbackDecision {
            rolled_back_generation: candidate.generation,
            candidate_worker: candidate.worker.clone(),
            restored_generation,
            restored_worker: restored_worker.clone(),
            reason: reason.clone(),
            detail,
            pinned_connections: pinned,
            connection_decisions,
        };
        // Commit the rollback.
        self.active_generation = restored_generation;
        self.rolled_back.insert(candidate.generation);
        self.candidate = None;
        self.cut_over = false;
        self.previous_generation = None;
        self.phase = RolloutPhase::RolledBack;
        Ok(decision)
    }

    /// After a completed rollback the daemon may warm another candidate, whose
    /// generation must still advance beyond every generation seen so far.
    pub fn next_available_generation(&self) -> u64 {
        self.generations.keys().next_back().copied().unwrap_or(self.active_generation) + 1
    }

    pub fn check_invariants(&self) -> Result<()> {
        if !self.generations.contains_key(&self.active_generation) {
            return Err(Error::Invariant(
                "active generation has no recorded worker".into(),
            ));
        }
        let active_worker = self.active_worker();
        if active_worker.trim().is_empty() {
            return Err(Error::Invariant("active worker is empty".into()));
        }
        if let Some(candidate) = &self.candidate {
            if self.phase == RolloutPhase::Steady || self.phase == RolloutPhase::RolledBack {
                return Err(Error::Invariant(
                    "candidate present in a non-rollout phase".into(),
                ));
            }
            // After cutover the candidate generation is registered; before
            // cutover it must only exist as a warmed, unregistered candidate.
            let registered = self.generations.contains_key(&candidate.generation);
            if registered != self.cut_over {
                return Err(Error::Invariant(
                    "candidate registration disagrees with cutover state".into(),
                ));
            }
        }
        for generation in &self.rolled_back {
            if *generation == self.active_generation {
                return Err(Error::Invariant(
                    "rolled-back generation is still active".into(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(generation: u64, sequence: u64) -> ConnectionId {
        ConnectionId::new(9, generation, sequence, sequence + 50).unwrap()
    }

    #[test]
    fn happy_path_cutover_and_dispatch() {
        let mut coordinator = RolloutCoordinator::new(1, "worker-1").unwrap();
        assert!(!coordinator.is_dispatch_frozen());
        coordinator.candidate_spawned(2, "worker-2").unwrap();
        assert!(coordinator.is_dispatch_frozen());
        assert!(coordinator
            .record_claim(2, "worker-2", connection(2, 1))
            .is_err());
        coordinator.handshake_accepted("proto=1 envelope=2").unwrap();
        assert_eq!(coordinator.cutover(Duration::from_secs(5)).unwrap(), 1);
        assert_eq!(coordinator.active_generation(), 2);
        assert_eq!(coordinator.dispatch_target(), "worker-2");
        coordinator
            .record_claim(2, "worker-2", connection(2, 1))
            .unwrap();
        assert!(coordinator.is_pinned(connection(2, 1)));
        coordinator.check_invariants().unwrap();
    }

    #[test]
    fn rejected_handshake_rolls_back_without_cutover() {
        let mut coordinator = RolloutCoordinator::new(1, "worker-1").unwrap();
        coordinator.candidate_spawned(2, "worker-2").unwrap();
        let decision = coordinator
            .handshake_rejected("no_common_envelope")
            .unwrap();
        assert_eq!(decision.rolled_back_generation, 2);
        assert_eq!(decision.restored_generation, 1);
        assert_eq!(decision.restored_worker, "worker-1");
        assert_eq!(coordinator.active_generation(), 1);
        assert_eq!(coordinator.dispatch_target(), "worker-1");
        assert!(coordinator.rolled_back_generations().contains(&2));
        assert!(decision.pinned_connections.is_empty());
        coordinator.check_invariants().unwrap();
    }

    #[test]
    fn post_cutover_claim_is_pinned_and_never_reassigned() {
        let mut coordinator = RolloutCoordinator::new(1, "worker-1").unwrap();
        coordinator.candidate_spawned(2, "worker-2").unwrap();
        coordinator.handshake_accepted("ok").unwrap();
        coordinator.cutover(Duration::from_secs(5)).unwrap();
        let claimed = connection(2, 1);
        coordinator.record_claim(2, "worker-2", claimed).unwrap();
        let decision = coordinator
            .handoff_failed(HandoffFailure {
                target_generation: 2,
                connection: Some(claimed),
                lease_epoch: 3,
                claimed: true,
                reason: "candidate_exited".into(),
            })
            .unwrap();
        assert_eq!(
            decision.connection_decisions,
            vec![FailureDecision::PinnedClose {
                connection: claimed
            }]
        );
        assert!(decision.pinned_connections.contains(&claimed));
        assert!(coordinator
            .ensure_reassignable(claimed)
            .unwrap_err()
            .to_string()
            .contains("pinned"));
        assert_eq!(coordinator.active_generation(), 1);
        coordinator.check_invariants().unwrap();
    }

    #[test]
    fn unclaimed_failure_is_reoffered_to_restored_generation() {
        let mut coordinator = RolloutCoordinator::new(1, "worker-1").unwrap();
        coordinator.candidate_spawned(2, "worker-2").unwrap();
        coordinator.handshake_accepted("ok").unwrap();
        coordinator.cutover(Duration::from_secs(5)).unwrap();
        let pending = connection(2, 2);
        let decision = coordinator
            .handoff_failed(HandoffFailure {
                target_generation: 2,
                connection: Some(pending),
                lease_epoch: 1,
                claimed: false,
                reason: "envelope_rejected".into(),
            })
            .unwrap();
        assert_eq!(
            decision.connection_decisions,
            vec![FailureDecision::ReofferToRestored {
                connection: pending
            }]
        );
        // Never claimed, so it remains reassignable.
        coordinator.ensure_reassignable(pending).unwrap();
        assert!(!coordinator.is_pinned(pending));
        assert_eq!(coordinator.dispatch_target(), "worker-1");
        coordinator.check_invariants().unwrap();
    }

    #[test]
    fn old_generation_failure_does_not_roll_back() {
        let mut coordinator = RolloutCoordinator::new(1, "worker-1").unwrap();
        coordinator.candidate_spawned(2, "worker-2").unwrap();
        coordinator.handshake_accepted("ok").unwrap();
        coordinator.cutover(Duration::from_secs(5)).unwrap();
        let old = connection(1, 7);
        let error = coordinator
            .handoff_failed(HandoffFailure {
                target_generation: 1,
                connection: Some(old),
                lease_epoch: 1,
                claimed: false,
                reason: "old worker hiccup".into(),
            })
            .unwrap_err();
        assert!(error.to_string().contains("not candidate"));
        assert_eq!(coordinator.phase(), RolloutPhase::CutOver);
    }

    #[test]
    fn rolled_back_generation_rejects_late_claim() {
        let mut coordinator = RolloutCoordinator::new(1, "worker-1").unwrap();
        coordinator.candidate_spawned(2, "worker-2").unwrap();
        coordinator.handshake_accepted("ok").unwrap();
        coordinator.cutover(Duration::from_secs(5)).unwrap();
        coordinator
            .handoff_failed(HandoffFailure {
                target_generation: 2,
                connection: None,
                lease_epoch: 0,
                claimed: false,
                reason: "startup_exit".into(),
            })
            .unwrap();
        let error = coordinator
            .record_claim(2, "worker-2", connection(2, 9))
            .unwrap_err();
        assert!(matches!(error, Error::GenerationClosed(2)));
    }
}

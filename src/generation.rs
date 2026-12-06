//! Worker and accept-generation lifecycle.

pub mod snapshot;

use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GenerationPhase {
    Active,
    Draining,
    Retired,
}

/// Why a lease or ACK was not allowed to become a new claim.  The variants
/// mirror the independent gates (generation, worker, offer time, FD receipt
/// time and the drain cutoff) so a caller can distinguish a stale ACK from
/// an actually expired offer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimRefusal {
    UnknownGeneration,
    WrongWorker,
    RetiredGeneration,
    OfferAfterDeadline,
    AckAfterDeadlineWithoutReceivedFd,
}

#[derive(Clone, Debug)]
pub struct GenerationState {
    pub generation: u64,
    pub worker: String,
    pub phase: GenerationPhase,
    pub activated_at: Instant,
    pub drain_deadline: Option<Instant>,
    /// Connections whose claim was committed.  These stay owned until the
    /// worker reports completion, even after the drain deadline.
    pub claimed: BTreeSet<String>,
    /// Connections for which this same worker proved it received the
    /// descriptor, with the instant of that proof.  A late ACK can only
    /// claim an entry that is present here with a pre-deadline instant.
    pub received_fds: BTreeMap<String, Instant>,
    /// Received descriptors whose handoff was never committed.  Retirement
    /// isolates these; they must never become claims afterwards.
    pub pending_fds: BTreeSet<String>,
}

#[derive(Debug)]
pub struct GenerationManager {
    active: u64,
    states: BTreeMap<u64, GenerationState>,
}

impl GenerationManager {
    pub fn new(initial_generation: u64, worker: impl Into<String>) -> Result<Self> {
        if initial_generation == 0 {
            return Err(Error::Invariant("generation must be non-zero".into()));
        }
        let worker = worker.into();
        if worker.trim().is_empty() {
            return Err(Error::Invariant("worker name must be non-empty".into()));
        }
        let state = GenerationState {
            generation: initial_generation,
            worker,
            phase: GenerationPhase::Active,
            activated_at: Instant::now(),
            drain_deadline: None,
            claimed: BTreeSet::new(),
            received_fds: BTreeMap::new(),
            pending_fds: BTreeSet::new(),
        };
        Ok(Self {
            active: initial_generation,
            states: BTreeMap::from([(initial_generation, state)]),
        })
    }

    pub fn active_generation(&self) -> u64 {
        self.active
    }

    pub fn active_worker(&self) -> &str {
        &self.states[&self.active].worker
    }

    pub fn state(&self, generation: u64) -> Option<&GenerationState> {
        self.states.get(&generation)
    }

    pub fn activate(
        &mut self,
        generation: u64,
        worker: impl Into<String>,
        drain_timeout: Duration,
    ) -> Result<u64> {
        if generation <= self.active || self.states.contains_key(&generation) {
            return Err(Error::Invariant(format!(
                "generation {generation} does not advance active {}",
                self.active
            )));
        }
        if drain_timeout.is_zero() {
            return Err(Error::Invariant("drain timeout must be positive".into()));
        }
        let worker = worker.into();
        if worker.trim().is_empty() {
            return Err(Error::Invariant("worker name must be non-empty".into()));
        }
        let now = Instant::now();
        let previous = self.active;
        let old = self.states.get_mut(&previous).expect("active generation exists");
        old.phase = GenerationPhase::Draining;
        old.drain_deadline = Some(now + drain_timeout);
        self.states.insert(
            generation,
            GenerationState {
                generation,
                worker,
                phase: GenerationPhase::Active,
                activated_at: now,
                drain_deadline: None,
                claimed: BTreeSet::new(),
                received_fds: BTreeMap::new(),
                pending_fds: BTreeSet::new(),
            },
        );
        self.active = generation;
        Ok(previous)
    }

    /// Offer-side lease-eligibility verdict: a claim needs a recorded accept
    /// generation, the exact worker, and an offer made strictly before the
    /// drain deadline (or no deadline while active).  The ACK-time gate is
    /// separate: see `claim_refusal_at_ack` and `record_claim_validated`.
    pub fn claim_refusal(
        &self,
        generation: u64,
        worker: &str,
        offered_at: Instant,
    ) -> Option<ClaimRefusal> {
        let Some(state) = self.states.get(&generation) else {
            return Some(ClaimRefusal::UnknownGeneration);
        };
        if state.worker != worker {
            return Some(ClaimRefusal::WrongWorker);
        }
        if state.phase == GenerationPhase::Retired {
            return Some(ClaimRefusal::RetiredGeneration);
        }
        if let Some(deadline) = state.drain_deadline {
            if offered_at >= deadline {
                return Some(ClaimRefusal::OfferAfterDeadline);
            }
        }
        None
    }

    /// ACK-time gate for a draining or retired generation.  At or after the
    /// cutoff a claim is only possible with a receipt proof this same worker
    /// recorded before the cutoff; without one the ACK is refused.
    pub fn claim_refusal_at_ack(
        &self,
        generation: u64,
        connection: &str,
        now: Instant,
    ) -> Option<ClaimRefusal> {
        let state = self.states.get(&generation)?;
        let deadline = state.drain_deadline?;
        let late = now >= deadline || state.phase == GenerationPhase::Retired;
        if late
            && !state
                .received_fds
                .get(connection)
                .is_some_and(|at| *at < deadline)
        {
            return Some(ClaimRefusal::AckAfterDeadlineWithoutReceivedFd);
        }
        None
    }

    pub fn eligible_for_new_claim(&self, generation: u64, worker: &str, now: Instant) -> bool {
        // Conservative offer-only view: a caller that has not recorded an
        // offer instant is treated as offering now.
        self.claim_refusal(generation, worker, now).is_none()
    }

    /// Record a claim resolved against the accept generation, the worker,
    /// the offer instant and the ACK instant.  `received_at` is an optional
    /// receipt proof supplied alongside the ACK; it is trusted only when this
    /// worker recorded no earlier proof and the generation has not been
    /// forced into retirement.  A late ACK therefore relies solely on the
    /// stored `received_fds` entry instead of a value handed in at ACK time.
    pub fn record_claim_validated(
        &mut self,
        generation: u64,
        worker: &str,
        connection: impl Into<String>,
        offered_at: Instant,
        received_at: Option<Instant>,
        now: Instant,
    ) -> Result<()> {
        let connection = connection.into();
        let Some(state) = self.states.get(&generation) else {
            return Err(Error::GenerationClosed(generation));
        };
        if state.worker != worker {
            return Err(Error::WrongWorker {
                expected: state.worker.clone(),
                actual: worker.to_owned(),
            });
        }
        if let Some(deadline) = state.drain_deadline {
            if offered_at >= deadline {
                return Err(Error::GenerationClosed(generation));
            }
        }
        let state = self.states.get_mut(&generation).expect("generation checked");
        let retired = state.phase == GenerationPhase::Retired;
        if let Some(deadline) = state.drain_deadline {
            if let Some(received) = received_at {
                let already_proven = state.received_fds.contains_key(&connection);
                if !retired && !already_proven && received < deadline {
                    state.received_fds.insert(connection.clone(), received);
                }
            }
            if self
                .claim_refusal_at_ack(generation, &connection, now)
                .is_some()
            {
                return Err(Error::LateAcknowledgement {
                    connection,
                    generation,
                });
            }
        } else if retired {
            return Err(Error::GenerationClosed(generation));
        }
        let state = self.states.get_mut(&generation).expect("generation checked");
        state.claimed.insert(connection.clone());
        state.pending_fds.remove(&connection);
        Ok(())
    }

    pub fn record_claim(
        &mut self,
        generation: u64,
        worker: &str,
        connection: impl Into<String>,
        now: Instant,
    ) -> Result<()> {
        self.record_claim_validated(generation, worker, connection, now, None, now)
    }

    /// Record that this worker received the descriptor at `received_at`.
    /// A descriptor received after the cutoff (or into an already retired
    /// generation) is quarantined in `pending_fds` and can never seed a
    /// claim; a timely receipt is retained as proof for an ACK that has not
    /// arrived yet.
    pub fn record_fd_received(
        &mut self,
        generation: u64,
        worker: &str,
        connection: impl Into<String>,
        received_at: Instant,
        deadline: Option<Instant>,
    ) -> Result<bool> {
        let connection = connection.into();
        let state = self
            .states
            .get_mut(&generation)
            .ok_or(Error::GenerationClosed(generation))?;
        if state.worker != worker {
            return Err(Error::WrongWorker {
                expected: state.worker.clone(),
                actual: worker.to_owned(),
            });
        }
        let cutoff = deadline.or(state.drain_deadline);
        if state.phase == GenerationPhase::Retired
            || cutoff.is_some_and(|deadline| received_at >= deadline)
        {
            // Isolate but never store a receipt proof for it.
            state.received_fds.remove(&connection);
            state.pending_fds.insert(connection);
            return Ok(false);
        }
        state.received_fds.insert(connection.clone(), received_at);
        state.pending_fds.insert(connection);
        Ok(true)
    }

    pub fn has_timely_receipt(&self, generation: u64, connection: &str, deadline: Instant) -> bool {
        self.states
            .get(&generation)
            .and_then(|state| state.received_fds.get(connection))
            .is_some_and(|at| *at < deadline)
    }

    pub fn record_close(&mut self, generation: u64, connection: &str) -> Result<()> {
        let state = self
            .states
            .get_mut(&generation)
            .ok_or(Error::GenerationClosed(generation))?;
        state.claimed.remove(connection);
        state.received_fds.remove(connection);
        state.pending_fds.remove(connection);
        if state.phase == GenerationPhase::Draining && state.claimed.is_empty() {
            state.phase = GenerationPhase::Retired;
        }
        Ok(())
    }

    /// Retire drains whose deadline passed.  Already claimed connections are
    /// left untouched: their committed byte stream must run to completion.
    /// Only unclaimed handoffs are isolated, so no descriptor that arrived
    /// after the cutoff can later be promoted to an owner.
    /// Retire drains whose deadline passed.  Already claimed connections are
    /// left untouched: their committed byte stream must run to completion.
    /// Only unclaimed handoffs are isolated.  A handoff with a proven,
    /// pre-deadline receipt is kept until its ACK resolves under
    /// `claim_refusal_at_ack`; without that proof it is quarantined now so
    /// no descriptor that arrived (or arrives) after the cutoff is promoted.
    pub fn expire_drains(&mut self, now: Instant) -> Vec<u64> {
        let mut expired = Vec::new();
        for state in self.states.values_mut() {
            if state.phase != GenerationPhase::Draining
                || !state.drain_deadline.is_some_and(|deadline| now >= deadline)
            {
                continue;
            }
            state.phase = GenerationPhase::Retired;
            let deadline = state.drain_deadline.expect("deadline checked");
            let unproven: Vec<String> = state
                .pending_fds
                .iter()
                .filter(|connection: &&String| {
                    !state
                        .received_fds
                        .get(connection.as_str())
                        .is_some_and(|at| *at < deadline)
                })
                .cloned()
                .collect();
            for connection in unproven {
                state.pending_fds.remove(&connection);
                state.received_fds.remove(&connection);
            }
            expired.push(state.generation);
        }
        expired
    }

    /// Force retirement of a draining generation.  Committed owners keep
    /// their claims (and therefore their byte streams) while every unclaimed
    /// handoff is isolated.
    pub fn retire(&mut self, generation: u64, now: Instant) -> Result<Vec<String>> {
        let state = self
            .states
            .get_mut(&generation)
            .ok_or(Error::GenerationClosed(generation))?;
        if state.phase == GenerationPhase::Active {
            return Err(Error::Invariant(
                "cannot retire the active generation".into(),
            ));
        }
        state.phase = GenerationPhase::Retired;
        if state.drain_deadline.is_none() {
            state.drain_deadline = Some(now);
        }
        let isolated: Vec<String> = state.pending_fds.iter().cloned().collect();
        state.pending_fds.clear();
        state.received_fds.clear();
        Ok(isolated)
    }

    pub fn pending_handoffs(&self, generation: u64) -> Vec<String> {
        self.states
            .get(&generation)
            .map(|state| state.pending_fds.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn check_invariants(&self) -> Result<()> {
        let active: Vec<_> = self
            .states
            .values()
            .filter(|state| state.phase == GenerationPhase::Active)
            .collect();
        if active.len() != 1 || active[0].generation != self.active {
            return Err(Error::Invariant(
                "exactly one recorded active generation is required".into(),
            ));
        }
        for state in self.states.values() {
            // A committed connection is no longer merely a pending handoff.
            if state
                .pending_fds
                .iter()
                .any(|connection| state.claimed.contains(connection))
            {
                return Err(Error::Invariant(format!(
                    "generation {} has a committed connection still pending",
                    state.generation
                )));
            }
            // A receipt proof must belong to an outstanding handoff or claim.
            for connection in state.received_fds.keys() {
                if !state.claimed.contains(connection) && !state.pending_fds.contains(connection) {
                    return Err(Error::Invariant(format!(
                        "generation {} has a receipt for untracked {connection}",
                        state.generation
                    )));
                }
            }
            // A retired generation can never promote a fresh claim.
            if state.phase == GenerationPhase::Retired
                && (!state.pending_fds.is_empty() || !state.received_fds.is_empty())
            {
                return Err(Error::Invariant(format!(
                    "retired generation {} still holds handoff state",
                    state.generation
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
    fn old_generation_drains_existing_claim() {
        let mut generations = GenerationManager::new(1, "a").unwrap();
        let now = Instant::now();
        generations.record_claim(1, "a", "c1", now).unwrap();
        generations
            .activate(2, "b", Duration::from_secs(3))
            .unwrap();
        assert_eq!(generations.state(1).unwrap().phase, GenerationPhase::Draining);
        generations.record_close(1, "c1").unwrap();
        assert_eq!(generations.state(1).unwrap().phase, GenerationPhase::Retired);
        assert!(generations.eligible_for_new_claim(2, "b", Instant::now()));
        generations.check_invariants().unwrap();
    }

    /// A draining worker may still take a claim whose offer happened before
    /// the cutoff; the same offer is refused once the cutoff has passed.
    #[test]
    fn draining_worker_claim_is_bounded_by_offer_and_deadline() {
        let mut generations = GenerationManager::new(1, "a").unwrap();
        let start = Instant::now();
        generations.activate(2, "b", Duration::from_secs(5)).unwrap();
        let deadline = generations.state(1).unwrap().drain_deadline.unwrap();

        let before = start + Duration::from_secs(1);
        let after = deadline + Duration::from_secs(1);
        assert_eq!(generations.claim_refusal(1, "a", before), None);
        assert_eq!(
            generations.claim_refusal(1, "a", after),
            Some(ClaimRefusal::OfferAfterDeadline)
        );
        // Wrong worker and unknown generation are distinct refusals.
        assert_eq!(
            generations.claim_refusal(1, "b", before),
            Some(ClaimRefusal::WrongWorker)
        );
        assert_eq!(
            generations.claim_refusal(9, "a", before),
            Some(ClaimRefusal::UnknownGeneration)
        );
    }

    /// An ACK sent before the cutoff but delivered afterwards cannot claim
    /// unless the same worker proves it received the FD before the cutoff.
    #[test]
    fn late_ack_requires_pre_deadline_receipt_by_same_worker() {
        let mut generations = GenerationManager::new(1, "a").unwrap();
        let start = Instant::now();
        generations.activate(2, "b", Duration::from_secs(5)).unwrap();
        let deadline = generations.state(1).unwrap().drain_deadline.unwrap();

        let offered = start + Duration::from_secs(1);
        let received = start + Duration::from_secs(2);
        generations
            .record_fd_received(1, "a", "c1", received, None)
            .unwrap();
        // ACK arrives after the cutoff but the FD receipt is timely.
        let late = deadline + Duration::from_secs(1);
        generations
            .record_claim_validated(1, "a", "c1", offered, Some(received), late)
            .unwrap();
        assert!(generations.state(1).unwrap().claimed.contains("c1"));

        // A different worker cannot even register the receipt.
        assert!(matches!(
            generations.record_fd_received(1, "b", "c2", received, None),
            Err(Error::WrongWorker { .. })
        ));
        // An untimely receipt cannot back a late ACK either.
        generations
            .record_fd_received(1, "a", "c3", late, None)
            .unwrap();
        assert!(matches!(
            generations.record_claim_validated(1, "a", "c3", offered, Some(late), late),
            Err(Error::LateAcknowledgement { .. })
        ));
    }

    #[test]
    fn late_ack_without_receipt_is_refused() {
        let mut generations = GenerationManager::new(1, "a").unwrap();
        let start = Instant::now();
        generations.activate(2, "b", Duration::from_secs(5)).unwrap();
        let deadline = generations.state(1).unwrap().drain_deadline.unwrap();
        let offered = start + Duration::from_secs(1);
        let late = deadline + Duration::from_secs(1);
        assert!(matches!(
            generations.record_claim_validated(1, "a", "c1", offered, None, late),
            Err(Error::LateAcknowledgement { .. })
        ));
        // An FD that arrives after the cutoff is isolated, not promotable.
        assert_eq!(
            generations
                .record_fd_received(1, "a", "c1", late, None)
                .unwrap(),
            false
        );
        assert!(generations.pending_handoffs(1).contains(&"c1".to_owned()));
    }

    /// Forced retirement isolates unclaimed handoffs but preserves the
    /// committed owner stream.
    #[test]
    fn forced_retirement_preserves_owner_and_isolates_pending() {
        let mut generations = GenerationManager::new(1, "a").unwrap();
        let start = Instant::now();
        generations.record_claim(1, "a", "owner", start).unwrap();
        generations.activate(2, "b", Duration::from_secs(30)).unwrap();
        generations
            .record_fd_received(1, "a", "pending", start + Duration::from_secs(1), None)
            .unwrap();
        // A report arrives for the pending descriptor but no ACK committed.
        let isolated = generations.retire(1, Instant::now()).unwrap();
        assert_eq!(isolated, vec!["pending".to_owned()]);
        let state = generations.state(1).unwrap();
        assert_eq!(state.phase, GenerationPhase::Retired);
        assert!(state.claimed.contains("owner"));
        assert!(state.pending_fds.is_empty());
        // The owner stream still completes and closes cleanly.
        generations.record_close(1, "owner").unwrap();
        assert_eq!(generations.state(1).unwrap().phase, GenerationPhase::Retired);
        // No further claim can be promoted from the retired generation.
        assert_eq!(
            generations.claim_refusal(1, "a", start),
            Some(ClaimRefusal::RetiredGeneration)
        );
        // Even a caller claiming a pre-deadline receipt cannot import one
        // after forced retirement isolated the handoff.
        let deadline = generations.state(1).unwrap().drain_deadline.unwrap();
        assert!(matches!(
            generations.record_claim_validated(
                1,
                "a",
                "pending",
                start,
                Some(start + Duration::from_secs(1)),
                deadline + Duration::from_secs(1),
            ),
            Err(Error::LateAcknowledgement { .. })
        ));
    }

    #[test]
    fn deadline_expiry_retires_without_touching_claimed_owner() {
        let mut generations = GenerationManager::new(1, "a").unwrap();
        let start = Instant::now();
        generations.record_claim(1, "a", "owner", start).unwrap();
        generations.activate(2, "b", Duration::from_secs(1)).unwrap();
        let deadline = generations.state(1).unwrap().drain_deadline.unwrap();
        assert_eq!(generations.expire_drains(deadline), vec![1]);
        assert!(generations.state(1).unwrap().claimed.contains("owner"));
        generations.record_close(1, "owner").unwrap();
        generations.check_invariants().unwrap();
    }

    /// At the deadline, a handoff with a pre-deadline receipt is retained so
    /// its in-flight ACK can still commit; an unproven handoff is isolated.
    #[test]
    fn deadline_expiry_keeps_proven_receipt_for_late_ack() {
        let mut generations = GenerationManager::new(1, "a").unwrap();
        let start = Instant::now();
        generations.activate(2, "b", Duration::from_secs(5)).unwrap();
        let deadline = generations.state(1).unwrap().drain_deadline.unwrap();

        // Timely receipt, ACK still outstanding.
        generations
            .record_fd_received(1, "a", "proven", start + Duration::from_secs(2), None)
            .unwrap();
        // No receipt proof: a descriptor whose reported receipt missed the
        // cutoff is quarantined without a proof.
        generations
            .record_fd_received(
                1,
                "a",
                "unproven",
                deadline + Duration::from_secs(1),
                None,
            )
            .unwrap();

        assert_eq!(generations.expire_drains(deadline), vec![1]);
        let state = generations.state(1).unwrap();
        assert_eq!(state.phase, GenerationPhase::Retired);
        assert!(state.pending_fds.contains("proven"));
        assert!(!state.pending_fds.contains("unproven"));
        assert!(state.received_fds.contains_key("proven"));

        // The in-flight ACK for the proven handoff commits after the cutoff.
        generations
            .record_claim_validated(
                1,
                "a",
                "proven",
                start + Duration::from_secs(1),
                None,
                deadline + Duration::from_secs(1),
            )
            .unwrap();
        generations.record_close(1, "proven").unwrap();
        generations.check_invariants().unwrap();
    }

    #[test]
    fn forced_retirement_leaves_consistent_state() {
        let mut generations = GenerationManager::new(1, "a").unwrap();
        let start = Instant::now();
        generations.activate(2, "b", Duration::from_secs(5)).unwrap();
        generations
            .record_fd_received(1, "a", "c1", start, None)
            .unwrap();
        generations.retire(1, Instant::now()).unwrap();
        generations.check_invariants().unwrap();
    }
}

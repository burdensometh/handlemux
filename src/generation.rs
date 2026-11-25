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

#[derive(Clone, Debug)]
pub struct GenerationState {
    pub generation: u64,
    pub worker: String,
    pub phase: GenerationPhase,
    pub activated_at: Instant,
    pub drain_deadline: Option<Instant>,
    pub claimed: BTreeSet<String>,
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
            },
        );
        self.active = generation;
        Ok(previous)
    }

    pub fn eligible_for_new_claim(&self, generation: u64, worker: &str, now: Instant) -> bool {
        let Some(state) = self.states.get(&generation) else {
            return false;
        };
        if state.worker != worker {
            return false;
        }
        match state.phase {
            GenerationPhase::Active => true,
            GenerationPhase::Draining => state.drain_deadline.is_some_and(|deadline| now < deadline),
            GenerationPhase::Retired => false,
        }
    }

    pub fn record_claim(
        &mut self,
        generation: u64,
        worker: &str,
        connection: impl Into<String>,
        now: Instant,
    ) -> Result<()> {
        if !self.eligible_for_new_claim(generation, worker, now) {
            return Err(Error::GenerationClosed(generation));
        }
        self.states
            .get_mut(&generation)
            .expect("eligibility checked")
            .claimed
            .insert(connection.into());
        Ok(())
    }

    pub fn record_close(&mut self, generation: u64, connection: &str) -> Result<()> {
        let state = self
            .states
            .get_mut(&generation)
            .ok_or(Error::GenerationClosed(generation))?;
        state.claimed.remove(connection);
        if state.phase == GenerationPhase::Draining && state.claimed.is_empty() {
            state.phase = GenerationPhase::Retired;
        }
        Ok(())
    }

    pub fn expire_drains(&mut self, now: Instant) -> Vec<u64> {
        let mut expired = Vec::new();
        for state in self.states.values_mut() {
            if state.phase == GenerationPhase::Draining
                && state.drain_deadline.is_some_and(|deadline| now >= deadline)
            {
                state.phase = GenerationPhase::Retired;
                expired.push(state.generation);
            }
        }
        expired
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
}

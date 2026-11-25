//! Bounded nonblocking accept batches.

use super::{AcceptedConnection, LoopbackListener};
use crate::{Error, Result};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BatchPolicy {
    pub maximum: usize,
    pub time_budget: Duration,
}

impl BatchPolicy {
    pub fn validate(self) -> Result<Self> {
        if self.maximum == 0 || self.time_budget.is_zero() {
            return Err(Error::Invariant("invalid accept batch policy".into()));
        }
        Ok(self)
    }
}

#[derive(Debug)]
pub struct AcceptBatch {
    pub generation: u64,
    pub started_at: Instant,
    pub finished_at: Instant,
    pub connections: Vec<AcceptedConnection>,
    pub exhausted_budget: bool,
}

impl AcceptBatch {
    pub fn elapsed(&self) -> Duration {
        self.finished_at.saturating_duration_since(self.started_at)
    }
}

pub fn collect(listener: &mut LoopbackListener, policy: BatchPolicy) -> Result<AcceptBatch> {
    let policy = policy.validate()?;
    let started_at = Instant::now();
    let generation = listener.generation();
    let mut connections = Vec::with_capacity(policy.maximum.min(64));
    listener.set_nonblocking(true)?;
    let result = (|| {
        while connections.len() < policy.maximum {
            if started_at.elapsed() >= policy.time_budget {
                break;
            }
            match listener.try_accept()? {
                Some(connection) => connections.push(connection),
                None => break,
            }
        }
        Ok::<_, Error>(())
    })();
    let restore = listener.set_nonblocking(false);
    result?;
    restore?;
    let finished_at = Instant::now();
    Ok(AcceptBatch {
        generation,
        started_at,
        finished_at,
        exhausted_budget: connections.len() == policy.maximum
            || finished_at.saturating_duration_since(started_at) >= policy.time_budget,
        connections,
    })
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BatchMetrics {
    pub batches: u64,
    pub accepted: u64,
    pub full_batches: u64,
    pub maximum_observed: usize,
    pub total_nanos: u128,
}

impl BatchMetrics {
    pub fn record(&mut self, batch: &AcceptBatch, policy: BatchPolicy) {
        self.batches += 1;
        self.accepted += batch.connections.len() as u64;
        self.full_batches += u64::from(batch.connections.len() == policy.maximum);
        self.maximum_observed = self.maximum_observed.max(batch.connections.len());
        self.total_nanos = self.total_nanos.saturating_add(batch.elapsed().as_nanos());
    }

    pub fn average_batch_size(&self) -> f64 {
        if self.batches == 0 {
            0.0
        } else {
            self.accepted as f64 / self.batches as f64
        }
    }
}

//! Pure scheduling reference used beside the mutable queue.

use super::{PendingConnection, Priority};
use crate::identity::ConnectionId;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenerationQuota {
    pub generation: u64,
    pub maximum_in_flight: usize,
    pub in_flight: usize,
    pub draining: bool,
}

impl GenerationQuota {
    pub fn available(self) -> usize {
        self.maximum_in_flight.saturating_sub(self.in_flight)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduleChoice {
    pub connection: ConnectionId,
    pub rank: usize,
    pub reason: &'static str,
}

fn priority_rank(priority: Priority) -> u8 {
    match priority {
        Priority::Bulk => 0,
        Priority::Normal => 1,
        Priority::Urgent => 2,
    }
}

/// Select a connection without mutating the queue.  This is intentionally a
/// slow, obvious reference for tests and author-side workload comparisons.
pub fn reference_select(
    pending: &[PendingConnection],
    quotas: &[GenerationQuota],
    now: Instant,
) -> Option<ScheduleChoice> {
    let quota: BTreeMap<_, _> = quotas
        .iter()
        .map(|item| (item.generation, *item))
        .collect();
    let mut candidates: Vec<_> = pending
        .iter()
        .filter(|item| item.expires_at > now)
        .filter(|item| {
            quota
                .get(&item.id.accept_generation)
                .is_some_and(|quota| quota.available() > 0)
        })
        .collect();
    candidates.sort_by(|left, right| compare(left, right, &quota));
    candidates.first().map(|item| ScheduleChoice {
        connection: item.id,
        rank: 0,
        reason: if item.priority == Priority::Urgent {
            "urgent"
        } else if quota[&item.id.accept_generation].draining {
            "draining-generation"
        } else {
            "arrival-order"
        },
    })
}

fn compare(
    left: &PendingConnection,
    right: &PendingConnection,
    quota: &BTreeMap<u64, GenerationQuota>,
) -> Ordering {
    priority_rank(right.priority)
        .cmp(&priority_rank(left.priority))
        .then_with(|| {
            let left_draining = quota[&left.id.accept_generation].draining;
            let right_draining = quota[&right.id.accept_generation].draining;
            right_draining.cmp(&left_draining)
        })
        .then_with(|| left.enqueued_at.cmp(&right.enqueued_at))
        .then_with(|| left.id.cmp(&right.id))
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FairnessLedger {
    dispatches: BTreeMap<u64, u64>,
}

impl FairnessLedger {
    pub fn record(&mut self, generation: u64) {
        *self.dispatches.entry(generation).or_insert(0) += 1;
    }

    pub fn count(&self, generation: u64) -> u64 {
        self.dispatches.get(&generation).copied().unwrap_or(0)
    }

    pub fn spread(&self) -> u64 {
        let Some(minimum) = self.dispatches.values().min() else {
            return 0;
        };
        let maximum = self.dispatches.values().max().expect("minimum existed");
        maximum - minimum
    }
}

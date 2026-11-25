//! Indexed expiry schedule for large mostly-live queues.

use crate::identity::ConnectionId;
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub struct ExpiryIndex {
    by_deadline: BTreeMap<Instant, BTreeSet<ConnectionId>>,
    deadline_by_id: HashMap<ConnectionId, Instant>,
}

impl ExpiryIndex {
    pub fn insert(&mut self, id: ConnectionId, deadline: Instant) -> Result<()> {
        if self.deadline_by_id.contains_key(&id) {
            return Err(Error::DuplicateConnection(id.to_string()));
        }
        self.deadline_by_id.insert(id, deadline);
        self.by_deadline.entry(deadline).or_default().insert(id);
        Ok(())
    }

    pub fn reschedule(&mut self, id: ConnectionId, deadline: Instant) -> Result<()> {
        self.remove(id)
            .ok_or_else(|| Error::UnknownConnection(id.to_string()))?;
        self.insert(id, deadline)
    }

    pub fn remove(&mut self, id: ConnectionId) -> Option<Instant> {
        let deadline = self.deadline_by_id.remove(&id)?;
        let bucket = self.by_deadline.get_mut(&deadline).expect("reverse index exists");
        bucket.remove(&id);
        if bucket.is_empty() {
            self.by_deadline.remove(&deadline);
        }
        Some(deadline)
    }

    pub fn pop_expired(&mut self, now: Instant, limit: usize) -> Vec<ConnectionId> {
        if limit == 0 {
            return Vec::new();
        }
        let deadlines: Vec<_> = self.by_deadline.range(..=now).map(|(time, _)| *time).collect();
        let mut output = Vec::new();
        for deadline in deadlines {
            let ids: Vec<_> = self.by_deadline[&deadline].iter().copied().collect();
            for id in ids {
                if output.len() == limit {
                    return output;
                }
                self.remove(id);
                output.push(id);
            }
        }
        output
    }

    pub fn next_delay(&self, now: Instant) -> Option<Duration> {
        self.by_deadline
            .keys()
            .next()
            .map(|deadline| deadline.saturating_duration_since(now))
    }

    pub fn len(&self) -> usize {
        self.deadline_by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.deadline_by_id.is_empty()
    }

    pub fn check_invariants(&self) -> Result<()> {
        let forward: usize = self.by_deadline.values().map(BTreeSet::len).sum();
        if forward != self.deadline_by_id.len() {
            return Err(Error::Invariant("expiry indexes differ in cardinality".into()));
        }
        for (id, deadline) in &self.deadline_by_id {
            if !self
                .by_deadline
                .get(deadline)
                .is_some_and(|bucket| bucket.contains(id))
            {
                return Err(Error::Invariant("expiry reverse entry missing".into()));
            }
        }
        Ok(())
    }
}

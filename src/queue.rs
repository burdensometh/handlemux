//! Capacity-aware pending connection queue.

pub mod scheduler;
pub mod expiry;

use crate::identity::{ConnectionId, EndpointFingerprint};
use crate::{Error, Result};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Priority {
    Bulk,
    Normal,
    Urgent,
}

impl Priority {
    fn rank(self) -> u8 {
        match self {
            Priority::Bulk => 0,
            Priority::Normal => 1,
            Priority::Urgent => 2,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PendingConnection {
    pub id: ConnectionId,
    pub endpoints: EndpointFingerprint,
    pub priority: Priority,
    pub enqueued_at: Instant,
    pub expires_at: Instant,
    pub retry_count: u32,
}

impl PendingConnection {
    pub fn new(
        id: ConnectionId,
        endpoints: EndpointFingerprint,
        priority: Priority,
        ttl: Duration,
    ) -> Result<Self> {
        if ttl.is_zero() {
            return Err(Error::Invariant("pending TTL must be positive".into()));
        }
        let now = Instant::now();
        Ok(Self {
            id,
            endpoints,
            priority,
            enqueued_at: now,
            expires_at: now + ttl,
            retry_count: 0,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionDecision {
    Accepted,
    RejectedFull,
    Replaced(ConnectionId),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct QueueStats {
    pub accepted: u64,
    pub rejected: u64,
    pub replaced: u64,
    pub expired: u64,
    pub cancelled: u64,
    pub dispatched: u64,
}

/// A deterministic, bounded queue.  Internally it keeps arrival order per
/// priority and a generation count used by overload and drain views.
#[derive(Debug)]
pub struct PendingQueue {
    capacity: usize,
    items: HashMap<ConnectionId, PendingConnection>,
    lanes: [VecDeque<ConnectionId>; 3],
    per_generation: BTreeMap<u64, usize>,
    stats: QueueStats,
}

impl PendingQueue {
    pub fn new(capacity: usize) -> Result<Self> {
        if capacity == 0 {
            return Err(Error::Invariant("queue capacity must be positive".into()));
        }
        Ok(Self {
            capacity,
            items: HashMap::new(),
            lanes: std::array::from_fn(|_| VecDeque::new()),
            per_generation: BTreeMap::new(),
            stats: QueueStats::default(),
        })
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn stats(&self) -> &QueueStats {
        &self.stats
    }

    pub fn generation_depth(&self, generation: u64) -> usize {
        self.per_generation.get(&generation).copied().unwrap_or(0)
    }

    pub fn contains(&self, id: &ConnectionId) -> bool {
        self.items.contains_key(id)
    }

    pub fn admit(&mut self, item: PendingConnection) -> Result<AdmissionDecision> {
        if self.items.contains_key(&item.id) {
            return Err(Error::DuplicateConnection(item.id.to_string()));
        }
        if self.len() < self.capacity {
            self.insert(item);
            self.stats.accepted += 1;
            return Ok(AdmissionDecision::Accepted);
        }

        let candidate = self.lowest_evictable(item.priority);
        match candidate {
            Some(id) => {
                self.remove_internal(&id);
                self.insert(item);
                self.stats.accepted += 1;
                self.stats.replaced += 1;
                Ok(AdmissionDecision::Replaced(id))
            }
            None => {
                self.stats.rejected += 1;
                Ok(AdmissionDecision::RejectedFull)
            }
        }
    }

    fn insert(&mut self, item: PendingConnection) {
        let id = item.id;
        self.lanes[item.priority.rank() as usize].push_back(id);
        *self
            .per_generation
            .entry(id.accept_generation)
            .or_insert(0) += 1;
        self.items.insert(id, item);
    }

    fn lowest_evictable(&mut self, incoming: Priority) -> Option<ConnectionId> {
        for rank in 0..incoming.rank() {
            self.clean_lane(rank as usize);
            if let Some(id) = self.lanes[rank as usize].front() {
                return Some(*id);
            }
        }
        None
    }

    fn clean_lane(&mut self, rank: usize) {
        while self.lanes[rank]
            .front()
            .is_some_and(|id| !self.items.contains_key(id))
        {
            self.lanes[rank].pop_front();
        }
    }

    pub fn next(&mut self, now: Instant, eligible_generation: impl Fn(u64) -> bool) -> Option<PendingConnection> {
        self.expire(now);
        for rank in (0..self.lanes.len()).rev() {
            let scan = self.lanes[rank].len();
            for _ in 0..scan {
                let Some(id) = self.lanes[rank].pop_front() else {
                    break;
                };
                let Some(item) = self.items.get(&id) else {
                    continue;
                };
                if !eligible_generation(item.id.accept_generation) {
                    self.lanes[rank].push_back(id);
                    continue;
                }
                let removed = self.remove_internal(&id)?;
                self.stats.dispatched += 1;
                return Some(removed);
            }
        }
        None
    }

    pub fn requeue(&mut self, mut item: PendingConnection) -> Result<()> {
        item.retry_count = item.retry_count.saturating_add(1);
        if item.expires_at <= Instant::now() {
            self.stats.expired += 1;
            return Ok(());
        }
        if self.len() >= self.capacity {
            return Err(Error::QueueFull {
                capacity: self.capacity,
            });
        }
        self.insert(item);
        Ok(())
    }

    pub fn cancel(&mut self, id: &ConnectionId) -> Option<PendingConnection> {
        let removed = self.remove_internal(id);
        if removed.is_some() {
            self.stats.cancelled += 1;
        }
        removed
    }

    pub fn expire(&mut self, now: Instant) -> Vec<PendingConnection> {
        let ids: Vec<_> = self
            .items
            .iter()
            .filter_map(|(id, item)| (item.expires_at <= now).then_some(*id))
            .collect();
        let mut expired = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(item) = self.remove_internal(&id) {
                self.stats.expired += 1;
                expired.push(item);
            }
        }
        expired
    }

    fn remove_internal(&mut self, id: &ConnectionId) -> Option<PendingConnection> {
        let item = self.items.remove(id)?;
        let generation = item.id.accept_generation;
        if let Some(depth) = self.per_generation.get_mut(&generation) {
            *depth -= 1;
            if *depth == 0 {
                self.per_generation.remove(&generation);
            }
        }
        Some(item)
    }

    pub fn snapshot(&self) -> Vec<PendingConnection> {
        let mut items: Vec<_> = self.items.values().cloned().collect();
        items.sort_by_key(|item| {
            (
                std::cmp::Reverse(item.priority.rank()),
                item.enqueued_at,
                item.id,
            )
        });
        items
    }

    pub fn check_invariants(&self) -> Result<()> {
        if self.items.len() > self.capacity {
            return Err(Error::Invariant("queue exceeds capacity".into()));
        }
        let total: usize = self.per_generation.values().sum();
        if total != self.items.len() {
            return Err(Error::Invariant(format!(
                "generation depth {total} differs from item count {}",
                self.items.len()
            )));
        }
        for item in self.items.values() {
            if self.generation_depth(item.id.accept_generation) == 0 {
                return Err(Error::Invariant("missing generation count".into()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::EndpointFingerprint;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn item(sequence: u64, priority: Priority) -> PendingConnection {
        let id = ConnectionId::new(1, 1, sequence, sequence + 10).unwrap();
        let endpoints = EndpointFingerprint::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2000 + sequence as u16),
        )
        .unwrap();
        PendingConnection::new(id, endpoints, priority, Duration::from_secs(10)).unwrap()
    }

    #[test]
    fn urgent_replaces_oldest_bulk() {
        let mut queue = PendingQueue::new(2).unwrap();
        queue.admit(item(1, Priority::Bulk)).unwrap();
        queue.admit(item(2, Priority::Normal)).unwrap();
        let result = queue.admit(item(3, Priority::Urgent)).unwrap();
        assert!(matches!(result, AdmissionDecision::Replaced(id) if id.sequence == 1));
        assert_eq!(queue.next(Instant::now(), |_| true).unwrap().id.sequence, 3);
        queue.check_invariants().unwrap();
    }

    #[test]
    fn same_priority_does_not_displace() {
        let mut queue = PendingQueue::new(1).unwrap();
        queue.admit(item(1, Priority::Normal)).unwrap();
        assert_eq!(
            queue.admit(item(2, Priority::Normal)).unwrap(),
            AdmissionDecision::RejectedFull
        );
    }
}

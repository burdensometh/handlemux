//! Reproducible admission and expiry workloads with a simple oracle.

use crate::identity::ConnectionId;
use crate::queue::Priority;
use crate::{digest64, Error, Result};
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkloadItem {
    pub id: ConnectionId,
    pub priority: Priority,
    pub arrival_tick: u64,
    pub expiry_tick: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Workload {
    pub seed: u64,
    pub generations: u64,
    pub items: Vec<WorkloadItem>,
}

impl Workload {
    pub fn generate(seed: u64, count: usize, generations: u64) -> Result<Self> {
        if seed == 0 || generations == 0 {
            return Err(Error::Invariant(
                "workload seed and generation count must be non-zero".into(),
            ));
        }
        let mut random = XorShift64(seed);
        let mut items = Vec::with_capacity(count);
        for index in 0..count {
            let generation = 1 + random.next() % generations;
            let priority = match random.next() % 10 {
                0 => Priority::Urgent,
                1..=3 => Priority::Bulk,
                _ => Priority::Normal,
            };
            let arrival_tick = index as u64 / 4;
            let ttl = 1 + random.next() % 500;
            let payload_len = 1 + (random.next() % 256) as usize;
            let mut payload = vec![0u8; payload_len];
            for chunk in payload.chunks_mut(8) {
                let bytes = random.next().to_be_bytes();
                let length = chunk.len();
                chunk.copy_from_slice(&bytes[..length]);
            }
            items.push(WorkloadItem {
                id: ConnectionId::new(
                    seed,
                    generation,
                    index as u64 + 1,
                    random.next().max(1),
                )?,
                priority,
                arrival_tick,
                expiry_tick: arrival_tick + ttl,
                payload,
            });
        }
        Ok(Self {
            seed,
            generations,
            items,
        })
    }

    pub fn digest(&self) -> u64 {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.seed.to_be_bytes());
        bytes.extend_from_slice(&self.generations.to_be_bytes());
        for item in &self.items {
            bytes.extend_from_slice(&item.id.encode());
            bytes.extend_from_slice(&item.arrival_tick.to_be_bytes());
            bytes.extend_from_slice(&item.expiry_tick.to_be_bytes());
            bytes.extend_from_slice(&digest64(&item.payload).to_be_bytes());
        }
        digest64(&bytes)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OracleResult {
    pub admitted: Vec<ConnectionId>,
    pub rejected: Vec<ConnectionId>,
    pub expired: Vec<ConnectionId>,
    pub dispatched: Vec<ConnectionId>,
    pub payload_digest: u64,
}

/// Deliberately straightforward O(n log n) reference.  Production
/// optimizations must match this outcome for the same workload and capacity.
pub fn run_oracle(workload: &Workload, capacity: usize) -> Result<OracleResult> {
    if capacity == 0 {
        return Err(Error::Invariant("oracle capacity must be positive".into()));
    }
    let mut result = OracleResult::default();
    let mut pending: BTreeMap<(u8, u64, ConnectionId), &WorkloadItem> = BTreeMap::new();
    let mut arrivals: VecDeque<_> = workload.items.iter().collect();
    let final_tick = workload
        .items
        .iter()
        .map(|item| item.expiry_tick)
        .max()
        .unwrap_or(0)
        + 1;
    let mut payload = Vec::new();
    for tick in 0..=final_tick {
        while arrivals
            .front()
            .is_some_and(|item| item.arrival_tick <= tick)
        {
            let item = arrivals.pop_front().expect("front existed");
            if pending.len() == capacity {
                result.rejected.push(item.id);
            } else {
                pending.insert((reverse_priority(item.priority), item.arrival_tick, item.id), item);
                result.admitted.push(item.id);
            }
        }
        let expired: Vec<_> = pending
            .iter()
            .filter_map(|(key, item)| (item.expiry_tick <= tick).then_some(*key))
            .collect();
        for key in expired {
            if let Some(item) = pending.remove(&key) {
                result.expired.push(item.id);
            }
        }
        if let Some(key) = pending.keys().next().copied() {
            let item = pending.remove(&key).expect("selected item existed");
            result.dispatched.push(item.id);
            payload.extend_from_slice(&item.payload);
        }
    }
    result.payload_digest = digest64(&payload);
    Ok(result)
}

fn reverse_priority(priority: Priority) -> u8 {
    match priority {
        Priority::Urgent => 0,
        Priority::Normal => 1,
        Priority::Bulk => 2,
    }
}

#[derive(Clone, Copy, Debug)]
struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workload_is_repeatable() {
        let left = Workload::generate(7, 100, 3).unwrap();
        let right = Workload::generate(7, 100, 3).unwrap();
        assert_eq!(left.digest(), right.digest());
        assert_eq!(run_oracle(&left, 10).unwrap(), run_oracle(&right, 10).unwrap());
    }
}

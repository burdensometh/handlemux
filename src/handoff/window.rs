//! Deadline window for offered, unacknowledged leases.

use crate::identity::ConnectionId;
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OfferKey {
    pub connection: ConnectionId,
    pub lease_epoch: u64,
}

#[derive(Clone, Debug)]
pub struct OfferDeadline {
    pub key: OfferKey,
    pub worker: String,
    pub offered_at: Instant,
    pub deadline: Instant,
    pub attempt: u32,
}

#[derive(Debug, Default)]
pub struct OfferWindow {
    offers: HashMap<OfferKey, OfferDeadline>,
    by_deadline: BTreeMap<Instant, BTreeSet<OfferKey>>,
}

impl OfferWindow {
    pub fn insert(
        &mut self,
        key: OfferKey,
        worker: impl Into<String>,
        timeout: Duration,
        attempt: u32,
        now: Instant,
    ) -> Result<()> {
        if key.lease_epoch == 0 || timeout.is_zero() || attempt == 0 {
            return Err(Error::Invariant("invalid offer deadline".into()));
        }
        if self.offers.contains_key(&key) {
            return Err(Error::DuplicateConnection(format!(
                "{}:{}",
                key.connection, key.lease_epoch
            )));
        }
        let deadline = now + timeout;
        let offer = OfferDeadline {
            key,
            worker: worker.into(),
            offered_at: now,
            deadline,
            attempt,
        };
        self.offers.insert(key, offer);
        self.by_deadline.entry(deadline).or_default().insert(key);
        Ok(())
    }

    pub fn acknowledge(&mut self, key: OfferKey) -> Option<OfferDeadline> {
        self.remove(key)
    }

    pub fn expire(&mut self, now: Instant, maximum: usize) -> Vec<OfferDeadline> {
        if maximum == 0 {
            return Vec::new();
        }
        let deadlines: Vec<_> = self.by_deadline.range(..=now).map(|(time, _)| *time).collect();
        let mut expired = Vec::new();
        for deadline in deadlines {
            let keys: Vec<_> = self.by_deadline[&deadline].iter().copied().collect();
            for key in keys {
                if expired.len() == maximum {
                    return expired;
                }
                if let Some(offer) = self.remove(key) {
                    expired.push(offer);
                }
            }
        }
        expired
    }

    fn remove(&mut self, key: OfferKey) -> Option<OfferDeadline> {
        let offer = self.offers.remove(&key)?;
        let bucket = self
            .by_deadline
            .get_mut(&offer.deadline)
            .expect("deadline index exists");
        bucket.remove(&key);
        if bucket.is_empty() {
            self.by_deadline.remove(&offer.deadline);
        }
        Some(offer)
    }

    pub fn pending_for_connection(&self, connection: ConnectionId) -> Vec<&OfferDeadline> {
        let mut offers: Vec<_> = self
            .offers
            .values()
            .filter(|offer| offer.key.connection == connection)
            .collect();
        offers.sort_by_key(|offer| offer.key.lease_epoch);
        offers
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.by_deadline.keys().next().copied()
    }

    pub fn len(&self) -> usize {
        self.offers.len()
    }

    pub fn check_invariants(&self) -> Result<()> {
        let indexed: usize = self.by_deadline.values().map(BTreeSet::len).sum();
        if indexed != self.offers.len() {
            return Err(Error::Invariant("offer deadline index size differs".into()));
        }
        for (key, offer) in &self.offers {
            if !self
                .by_deadline
                .get(&offer.deadline)
                .is_some_and(|bucket| bucket.contains(key))
            {
                return Err(Error::Invariant("offer missing deadline index".into()));
            }
        }
        Ok(())
    }
}

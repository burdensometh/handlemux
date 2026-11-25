//! Cross-module connection ownership state machine.
//!
//! The controller never owns a descriptor directly.  It records the legal
//! transitions shared by the listener, queue, handoff transport and worker so
//! none of those modules can infer ownership from the numeric FD alone.

use crate::identity::{ConnectionId, EndpointFingerprint};
use crate::{Error, Result};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionPhase {
    Accepted,
    Pending,
    Offered,
    Claimed,
    Closing,
    Closed,
    Rejected,
}

impl ConnectionPhase {
    pub fn terminal(self) -> bool {
        matches!(self, Self::Closed | Self::Rejected)
    }
}

impl fmt::Display for ConnectionPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Accepted => "accepted",
            Self::Pending => "pending",
            Self::Offered => "offered",
            Self::Claimed => "claimed",
            Self::Closing => "closing",
            Self::Closed => "closed",
            Self::Rejected => "rejected",
        };
        f.write_str(text)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Owner {
    pub worker: String,
    pub lease_epoch: u64,
    pub ack_token: u64,
}

#[derive(Clone, Debug)]
pub struct ConnectionRecord {
    pub id: ConnectionId,
    pub endpoints: EndpointFingerprint,
    pub phase: ConnectionPhase,
    pub accepted_at: Instant,
    pub changed_at: Instant,
    pub owner: Option<Owner>,
    pub candidate_worker: Option<String>,
    pub lease_epoch: u64,
    pub delivered_watermark: u64,
    pub retry_count: u32,
    pub terminal_detail: Option<String>,
}

impl ConnectionRecord {
    fn new(id: ConnectionId, endpoints: EndpointFingerprint, now: Instant) -> Self {
        Self {
            id,
            endpoints,
            phase: ConnectionPhase::Accepted,
            accepted_at: now,
            changed_at: now,
            owner: None,
            candidate_worker: None,
            lease_epoch: 0,
            delivered_watermark: 0,
            retry_count: 0,
            terminal_detail: None,
        }
    }

    pub fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.accepted_at)
    }

    pub fn idle_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.changed_at)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BookCounters {
    pub accepted: u64,
    pub offered: u64,
    pub claimed: u64,
    pub redelivered: u64,
    pub closed: u64,
    pub rejected: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhaseTransition {
    pub ordinal: u64,
    pub connection: ConnectionId,
    pub from: ConnectionPhase,
    pub to: ConnectionPhase,
    pub detail: String,
}

/// Authoritative ownership state indexed by the stable connection identity.
#[derive(Debug, Default)]
pub struct ConnectionBook {
    records: HashMap<ConnectionId, ConnectionRecord>,
    history: Vec<PhaseTransition>,
    per_generation: BTreeMap<u64, usize>,
    counters: BookCounters,
    next_ordinal: u64,
}

impl ConnectionBook {
    pub fn accept(
        &mut self,
        id: ConnectionId,
        endpoints: EndpointFingerprint,
        now: Instant,
    ) -> Result<&ConnectionRecord> {
        if self.records.contains_key(&id) {
            return Err(Error::DuplicateConnection(id.to_string()));
        }
        self.records.insert(id, ConnectionRecord::new(id, endpoints, now));
        *self.per_generation.entry(id.accept_generation).or_insert(0) += 1;
        self.counters.accepted += 1;
        self.next_ordinal = self.next_ordinal.saturating_add(1);
        self.records
            .get(&id)
            .ok_or_else(|| Error::Invariant("accepted record disappeared".into()))
    }

    pub fn enqueue(&mut self, id: ConnectionId, now: Instant) -> Result<()> {
        self.transition(
            id,
            &[ConnectionPhase::Accepted],
            ConnectionPhase::Pending,
            now,
            "entered bounded pending queue",
        )
    }

    pub fn offer(
        &mut self,
        id: ConnectionId,
        worker: &str,
        lease_epoch: u64,
        now: Instant,
    ) -> Result<()> {
        if worker.is_empty() || lease_epoch == 0 {
            return Err(Error::Invariant(
                "offer requires worker and non-zero lease epoch".into(),
            ));
        }
        {
            let record = self.record_mut(id)?;
            if !matches!(record.phase, ConnectionPhase::Pending | ConnectionPhase::Offered) {
                return Err(illegal(record.phase, ConnectionPhase::Offered, id));
            }
            if lease_epoch <= record.lease_epoch {
                return Err(Error::StaleLease {
                    expected: record.lease_epoch.saturating_add(1),
                    actual: lease_epoch,
                });
            }
            if record.phase == ConnectionPhase::Offered {
                record.retry_count = record.retry_count.saturating_add(1);
            }
            record.candidate_worker = Some(worker.to_owned());
            record.lease_epoch = lease_epoch;
        }
        self.transition(
            id,
            &[ConnectionPhase::Pending, ConnectionPhase::Offered],
            ConnectionPhase::Offered,
            now,
            format!("lease {lease_epoch} offered to {worker}"),
        )?;
        self.counters.offered += 1;
        Ok(())
    }

    pub fn claim(
        &mut self,
        id: ConnectionId,
        worker: &str,
        lease_epoch: u64,
        ack_token: u64,
        now: Instant,
    ) -> Result<()> {
        {
            let record = self.record_mut(id)?;
            if record.phase == ConnectionPhase::Claimed {
                let owner = record.owner.as_ref().expect("claimed record owns worker");
                if owner.worker == worker
                    && owner.lease_epoch == lease_epoch
                    && owner.ack_token == ack_token
                {
                    return Ok(());
                }
                return Err(Error::DuplicateConnection(id.to_string()));
            }
            if record.phase != ConnectionPhase::Offered {
                return Err(illegal(record.phase, ConnectionPhase::Claimed, id));
            }
            if record.lease_epoch != lease_epoch {
                return Err(Error::StaleLease {
                    expected: record.lease_epoch,
                    actual: lease_epoch,
                });
            }
            let candidate = record
                .candidate_worker
                .as_deref()
                .ok_or_else(|| Error::Invariant("offered record lacks candidate".into()))?;
            if candidate != worker {
                return Err(Error::WrongWorker {
                    expected: candidate.to_owned(),
                    actual: worker.to_owned(),
                });
            }
            record.owner = Some(Owner {
                worker: worker.to_owned(),
                lease_epoch,
                ack_token,
            });
        }
        self.transition(
            id,
            &[ConnectionPhase::Offered],
            ConnectionPhase::Claimed,
            now,
            format!("lease {lease_epoch} claimed by {worker}"),
        )?;
        self.counters.claimed += 1;
        Ok(())
    }

    pub fn update_watermark(
        &mut self,
        id: ConnectionId,
        worker: &str,
        lease_epoch: u64,
        delivered_watermark: u64,
        now: Instant,
    ) -> Result<()> {
        let repeated_progress = {
            let record = self.record_mut(id)?;
            if !matches!(record.phase, ConnectionPhase::Claimed | ConnectionPhase::Closing) {
                return Err(illegal(record.phase, ConnectionPhase::Claimed, id));
            }
            let owner = record
                .owner
                .as_ref()
                .ok_or_else(|| Error::Invariant("claimed record lacks owner".into()))?;
            if owner.worker != worker {
                return Err(Error::WrongWorker {
                    expected: owner.worker.clone(),
                    actual: worker.to_owned(),
                });
            }
            if owner.lease_epoch != lease_epoch {
                return Err(Error::StaleLease {
                    expected: owner.lease_epoch,
                    actual: lease_epoch,
                });
            }
            if delivered_watermark < record.delivered_watermark {
                return Err(Error::Invariant(format!(
                    "watermark regressed from {} to {delivered_watermark}",
                    record.delivered_watermark
                )));
            }
            let repeated = delivered_watermark > record.delivered_watermark
                && record.delivered_watermark > 0;
            if delivered_watermark > record.delivered_watermark {
                record.delivered_watermark = delivered_watermark;
                record.changed_at = now;
            }
            repeated
        };
        self.counters.redelivered += u64::from(repeated_progress);
        Ok(())
    }

    pub fn begin_close(&mut self, id: ConnectionId, now: Instant) -> Result<()> {
        self.transition(
            id,
            &[ConnectionPhase::Claimed],
            ConnectionPhase::Closing,
            now,
            "worker observed peer end-of-stream",
        )
    }

    pub fn finish_close(
        &mut self,
        id: ConnectionId,
        detail: impl Into<String>,
        now: Instant,
    ) -> Result<()> {
        let detail = detail.into();
        self.transition(
            id,
            &[ConnectionPhase::Claimed, ConnectionPhase::Closing],
            ConnectionPhase::Closed,
            now,
            detail.clone(),
        )?;
        self.record_mut(id)?.terminal_detail = Some(detail);
        self.counters.closed += 1;
        Ok(())
    }

    pub fn reject(
        &mut self,
        id: ConnectionId,
        reason: impl Into<String>,
        now: Instant,
    ) -> Result<()> {
        let reason = reason.into();
        self.transition(
            id,
            &[ConnectionPhase::Accepted, ConnectionPhase::Pending],
            ConnectionPhase::Rejected,
            now,
            reason.clone(),
        )?;
        self.record_mut(id)?.terminal_detail = Some(reason);
        self.counters.rejected += 1;
        Ok(())
    }

    fn transition(
        &mut self,
        id: ConnectionId,
        allowed: &[ConnectionPhase],
        to: ConnectionPhase,
        now: Instant,
        detail: impl Into<String>,
    ) -> Result<()> {
        let from = self.record(id)?.phase;
        if !allowed.contains(&from) {
            return Err(illegal(from, to, id));
        }
        let detail = detail.into();
        let record = self.record_mut(id)?;
        record.phase = to;
        record.changed_at = now;
        self.next_ordinal = self.next_ordinal.saturating_add(1);
        self.history.push(PhaseTransition {
            ordinal: self.next_ordinal,
            connection: id,
            from,
            to,
            detail,
        });
        Ok(())
    }

    pub fn record(&self, id: ConnectionId) -> Result<&ConnectionRecord> {
        self.records
            .get(&id)
            .ok_or_else(|| Error::UnknownConnection(id.to_string()))
    }

    fn record_mut(&mut self, id: ConnectionId) -> Result<&mut ConnectionRecord> {
        self.records
            .get_mut(&id)
            .ok_or_else(|| Error::UnknownConnection(id.to_string()))
    }

    pub fn counters(&self) -> &BookCounters {
        &self.counters
    }

    pub fn history(&self) -> &[PhaseTransition] {
        &self.history
    }

    pub fn active_for_generation(&self, generation: u64) -> usize {
        self.records
            .values()
            .filter(|record| {
                record.id.accept_generation == generation && !record.phase.terminal()
            })
            .count()
    }

    pub fn owner_index(&self) -> BTreeMap<String, Vec<ConnectionId>> {
        let mut index: BTreeMap<String, Vec<ConnectionId>> = BTreeMap::new();
        for record in self.records.values() {
            if let Some(owner) = &record.owner {
                if !record.phase.terminal() {
                    index.entry(owner.worker.clone()).or_default().push(record.id);
                }
            }
        }
        for connections in index.values_mut() {
            connections.sort_unstable();
        }
        index
    }

    pub fn check_invariants(&self) -> Result<()> {
        let generation_total: usize = self.per_generation.values().sum();
        if generation_total != self.records.len() {
            return Err(Error::Invariant(format!(
                "generation index has {generation_total}, records have {}",
                self.records.len()
            )));
        }
        for record in self.records.values() {
            let claimed = matches!(
                record.phase,
                ConnectionPhase::Claimed | ConnectionPhase::Closing | ConnectionPhase::Closed
            );
            if claimed != record.owner.is_some() {
                return Err(Error::Invariant(format!(
                    "{} phase {} and owner disagree",
                    record.id, record.phase
                )));
            }
            if record.phase == ConnectionPhase::Offered
                && (record.candidate_worker.is_none() || record.lease_epoch == 0)
            {
                return Err(Error::Invariant(format!(
                    "{} offered without complete lease",
                    record.id
                )));
            }
        }
        Ok(())
    }
}

fn illegal(from: ConnectionPhase, to: ConnectionPhase, id: ConnectionId) -> Error {
    Error::Invariant(format!("cannot move {id} from {from} to {to}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn endpoints() -> EndpointFingerprint {
        EndpointFingerprint::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 11),
        )
        .unwrap()
    }

    #[test]
    fn late_owner_cannot_replace_claimed_owner() {
        let id = ConnectionId::new(1, 1, 1, 10).unwrap();
        let mut book = ConnectionBook::default();
        let now = Instant::now();
        book.accept(id, endpoints(), now).unwrap();
        book.enqueue(id, now).unwrap();
        book.offer(id, "a", 1, now).unwrap();
        book.claim(id, "a", 1, 7, now).unwrap();
        assert!(book.claim(id, "b", 2, 8, now).is_err());
        book.update_watermark(id, "a", 1, 10, now).unwrap();
        book.finish_close(id, "done", now).unwrap();
        book.check_invariants().unwrap();
    }
}

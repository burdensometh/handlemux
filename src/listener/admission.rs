//! FD-budget and pending-watermark admission decisions.

use crate::{Error, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionLimits {
    pub fd_soft_limit: usize,
    pub fd_hard_limit: usize,
    pub queue_high_watermark: usize,
    pub queue_capacity: usize,
    pub generation_reserve: usize,
}

impl AdmissionLimits {
    pub fn validate(self) -> Result<Self> {
        if self.fd_soft_limit == 0
            || self.fd_soft_limit > self.fd_hard_limit
            || self.queue_high_watermark == 0
            || self.queue_high_watermark > self.queue_capacity
        {
            return Err(Error::Invariant("invalid admission limits".into()));
        }
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdmissionSnapshot {
    pub open_descriptors: usize,
    pub pending: usize,
    pub active_generation_pending: usize,
    pub draining_generation_pending: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcceptMode {
    Accept,
    AcceptReserved,
    PauseListener,
    RejectAfterAccept,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionVerdict {
    pub mode: AcceptMode,
    pub reason: &'static str,
}

pub fn decide(limits: AdmissionLimits, snapshot: AdmissionSnapshot) -> Result<AdmissionVerdict> {
    let limits = limits.validate()?;
    if snapshot.open_descriptors >= limits.fd_hard_limit {
        return Ok(AdmissionVerdict {
            mode: AcceptMode::PauseListener,
            reason: "fd-hard-limit",
        });
    }
    if snapshot.pending >= limits.queue_capacity {
        return Ok(AdmissionVerdict {
            mode: AcceptMode::PauseListener,
            reason: "queue-capacity",
        });
    }
    let remaining = limits.queue_capacity - snapshot.pending;
    let reserve_needed = limits
        .generation_reserve
        .saturating_sub(snapshot.active_generation_pending);
    if snapshot.draining_generation_pending > 0 && remaining <= reserve_needed {
        return Ok(AdmissionVerdict {
            mode: AcceptMode::AcceptReserved,
            reason: "active-generation-reserve",
        });
    }
    if snapshot.open_descriptors >= limits.fd_soft_limit
        || snapshot.pending >= limits.queue_high_watermark
    {
        return Ok(AdmissionVerdict {
            mode: AcceptMode::RejectAfterAccept,
            reason: "high-watermark",
        });
    }
    Ok(AdmissionVerdict {
        mode: AcceptMode::Accept,
        reason: "capacity-available",
    })
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AdmissionCounters {
    pub accepted: u64,
    pub accepted_reserved: u64,
    pub listener_pauses: u64,
    pub rejected_after_accept: u64,
}

impl AdmissionCounters {
    pub fn record(&mut self, verdict: AdmissionVerdict) {
        match verdict.mode {
            AcceptMode::Accept => self.accepted += 1,
            AcceptMode::AcceptReserved => self.accepted_reserved += 1,
            AcceptMode::PauseListener => self.listener_pauses += 1,
            AcceptMode::RejectAfterAccept => self.rejected_after_accept += 1,
        }
    }
}

//! Worker claim-session bookkeeping independent of socket I/O.

use crate::handoff::HandoffEnvelope;
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionPhase {
    Validated,
    Reading,
    HalfClosed,
    Complete,
    Failed,
}

#[derive(Clone, Debug)]
pub struct WorkerSession {
    pub envelope: HandoffEnvelope,
    pub phase: SessionPhase,
    pub frames: u64,
    pub delivered_bytes: u64,
    pub opened_at: Instant,
    pub changed_at: Instant,
    pub terminal_error: Option<String>,
}

impl WorkerSession {
    pub fn validated(envelope: HandoffEnvelope, now: Instant) -> Self {
        let delivered_bytes = envelope.delivered_watermark;
        Self {
            envelope,
            phase: SessionPhase::Validated,
            frames: 0,
            delivered_bytes,
            opened_at: now,
            changed_at: now,
            terminal_error: None,
        }
    }

    pub fn begin_reading(&mut self, now: Instant) -> Result<()> {
        if self.phase != SessionPhase::Validated {
            return Err(Error::Invariant("session must be validated before reading".into()));
        }
        self.phase = SessionPhase::Reading;
        self.changed_at = now;
        Ok(())
    }

    pub fn record_frame(&mut self, bytes: usize, now: Instant) -> Result<()> {
        if self.phase != SessionPhase::Reading {
            return Err(Error::Invariant("session is not reading".into()));
        }
        self.frames = self.frames.saturating_add(1);
        self.delivered_bytes = self.delivered_bytes.saturating_add(bytes as u64);
        self.changed_at = now;
        Ok(())
    }

    pub fn half_close(&mut self, now: Instant) -> Result<()> {
        if self.phase != SessionPhase::Reading {
            return Err(Error::Invariant("half-close requires reading session".into()));
        }
        self.phase = SessionPhase::HalfClosed;
        self.changed_at = now;
        Ok(())
    }

    pub fn complete(&mut self, now: Instant) -> Result<()> {
        if !matches!(self.phase, SessionPhase::Reading | SessionPhase::HalfClosed) {
            return Err(Error::Invariant("cannot complete current session phase".into()));
        }
        self.phase = SessionPhase::Complete;
        self.changed_at = now;
        Ok(())
    }

    pub fn fail(&mut self, error: impl Into<String>, now: Instant) {
        self.phase = SessionPhase::Failed;
        self.terminal_error = Some(error.into());
        self.changed_at = now;
    }
}

#[derive(Debug, Default)]
pub struct SessionSet {
    sessions: BTreeMap<(String, u64), WorkerSession>,
}

impl SessionSet {
    pub fn insert(&mut self, session: WorkerSession) -> Result<()> {
        let key = (
            session.envelope.connection.to_string(),
            session.envelope.lease_epoch,
        );
        if self.sessions.insert(key.clone(), session).is_some() {
            return Err(Error::DuplicateConnection(format!("{}:{}", key.0, key.1)));
        }
        Ok(())
    }

    pub fn get_mut(
        &mut self,
        connection: &str,
        lease_epoch: u64,
    ) -> Option<&mut WorkerSession> {
        self.sessions.get_mut(&(connection.to_owned(), lease_epoch))
    }

    pub fn active(&self) -> impl Iterator<Item = &WorkerSession> {
        self.sessions.values().filter(|session| {
            !matches!(session.phase, SessionPhase::Complete | SessionPhase::Failed)
        })
    }

    pub fn prune_terminal(&mut self, maximum: usize) {
        let terminal: Vec<_> = self
            .sessions
            .iter()
            .filter_map(|(key, session)| {
                matches!(session.phase, SessionPhase::Complete | SessionPhase::Failed)
                    .then_some((key.clone(), session.changed_at))
            })
            .collect();
        if terminal.len() <= maximum {
            return;
        }
        let mut terminal = terminal;
        terminal.sort_by_key(|(_, changed_at)| *changed_at);
        let remove = terminal.len().saturating_sub(maximum);
        for (key, _) in terminal.into_iter().take(remove) {
            self.sessions.remove(&key);
        }
    }
}

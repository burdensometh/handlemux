//! Versioned generation checkpoint codec.

use super::{GenerationPhase, GenerationState};
use crate::{digest64, Error, Result};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerationSnapshot {
    pub version: u8,
    pub generation: u64,
    pub worker: String,
    pub phase: GenerationPhase,
    pub claimed: BTreeSet<String>,
    /// Received-but-uncommitted handoffs that must be isolated on retirement.
    pub pending_fds: BTreeSet<String>,
}

impl GenerationSnapshot {
    pub const VERSION: u8 = 3;

    pub fn from_state(state: &GenerationState) -> Self {
        Self {
            version: Self::VERSION,
            generation: state.generation,
            worker: state.worker.clone(),
            phase: state.phase,
            claimed: state.claimed.clone(),
            pending_fds: state.pending_fds.clone(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let phase = match self.phase {
            GenerationPhase::Active => 1u8,
            GenerationPhase::Draining => 2,
            GenerationPhase::Retired => 3,
        };
        let mut body = Vec::new();
        body.push(self.version);
        body.push(phase);
        body.extend_from_slice(&self.generation.to_be_bytes());
        body.extend_from_slice(&(self.worker.len() as u16).to_be_bytes());
        body.extend_from_slice(self.worker.as_bytes());
        body.extend_from_slice(&(self.claimed.len() as u32).to_be_bytes());
        for connection in &self.claimed {
            body.extend_from_slice(&(connection.len() as u16).to_be_bytes());
            body.extend_from_slice(connection.as_bytes());
        }
        body.extend_from_slice(&(self.pending_fds.len() as u32).to_be_bytes());
        for connection in &self.pending_fds {
            body.extend_from_slice(&(connection.len() as u16).to_be_bytes());
            body.extend_from_slice(connection.as_bytes());
        }
        body.extend_from_slice(&digest64(&body).to_be_bytes());
        body
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 1 + 1 + 8 + 2 + 4 + 4 + 8 {
            return Err(Error::Invariant("truncated generation snapshot".into()));
        }
        let body_len = bytes.len() - 8;
        let mut digest_raw = [0u8; 8];
        digest_raw.copy_from_slice(&bytes[body_len..]);
        if digest64(&bytes[..body_len]) != u64::from_be_bytes(digest_raw) {
            return Err(Error::Invariant("generation snapshot digest mismatch".into()));
        }
        let mut cursor = 0usize;
        let version = bytes[cursor];
        cursor += 1;
        if version != Self::VERSION {
            return Err(Error::Invariant(format!(
                "unsupported generation snapshot version {version}"
            )));
        }
        let phase = match bytes[cursor] {
            1 => GenerationPhase::Active,
            2 => GenerationPhase::Draining,
            3 => GenerationPhase::Retired,
            value => return Err(Error::Invariant(format!("invalid phase {value}"))),
        };
        cursor += 1;
        let generation = take_u64(bytes, &mut cursor, body_len)?;
        let worker = take_string(bytes, &mut cursor, body_len)?;
        let count = take_u32(bytes, &mut cursor, body_len)? as usize;
        let mut claimed = BTreeSet::new();
        for _ in 0..count {
            if !claimed.insert(take_string(bytes, &mut cursor, body_len)?) {
                return Err(Error::Invariant("duplicate claimed connection".into()));
            }
        }
        let pending_count = take_u32(bytes, &mut cursor, body_len)? as usize;
        let mut pending_fds = BTreeSet::new();
        for _ in 0..pending_count {
            if !pending_fds.insert(take_string(bytes, &mut cursor, body_len)?) {
                return Err(Error::Invariant("duplicate pending handoff".into()));
            }
        }
        if cursor != body_len {
            return Err(Error::Invariant("generation snapshot trailing bytes".into()));
        }
        Ok(Self {
            version,
            generation,
            worker,
            phase,
            claimed,
            pending_fds,
        })
    }
}

fn take_u64(bytes: &[u8], cursor: &mut usize, limit: usize) -> Result<u64> {
    if *cursor + 8 > limit {
        return Err(Error::Invariant("truncated u64".into()));
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[*cursor..*cursor + 8]);
    *cursor += 8;
    Ok(u64::from_be_bytes(raw))
}

fn take_u32(bytes: &[u8], cursor: &mut usize, limit: usize) -> Result<u32> {
    if *cursor + 4 > limit {
        return Err(Error::Invariant("truncated u32".into()));
    }
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[*cursor..*cursor + 4]);
    *cursor += 4;
    Ok(u32::from_be_bytes(raw))
}

fn take_string(bytes: &[u8], cursor: &mut usize, limit: usize) -> Result<String> {
    if *cursor + 2 > limit {
        return Err(Error::Invariant("truncated string length".into()));
    }
    let mut raw = [0u8; 2];
    raw.copy_from_slice(&bytes[*cursor..*cursor + 2]);
    *cursor += 2;
    let length = u16::from_be_bytes(raw) as usize;
    if *cursor + length > limit {
        return Err(Error::Invariant("truncated string".into()));
    }
    let text = std::str::from_utf8(&bytes[*cursor..*cursor + length])
        .map_err(|_| Error::Invariant("snapshot string not UTF-8".into()))?
        .to_owned();
    *cursor += length;
    Ok(text)
}

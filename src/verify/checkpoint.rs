//! Checksummed verifier checkpoints for bounded evidence replay.

use super::replay::{ReplayState, ReplayedConnection};
use crate::identity::ConnectionId;
use crate::{digest64, Error, Result};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationCheckpoint {
    pub source_receipt_sequence: u64,
    pub source_prefix_digest: u64,
    pub replay: ReplayState,
}

impl VerificationCheckpoint {
    pub const VERSION: u8 = 1;

    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(Self::VERSION);
        body.extend_from_slice(&self.source_receipt_sequence.to_be_bytes());
        body.extend_from_slice(&self.source_prefix_digest.to_be_bytes());
        body.extend_from_slice(&self.replay.last_sequence.to_be_bytes());
        body.extend_from_slice(&(self.replay.connections.len() as u32).to_be_bytes());
        for (id, state) in &self.replay.connections {
            body.extend_from_slice(&id.encode());
            body.push(u8::from(state.accepted));
            body.extend_from_slice(&state.offered_epoch.to_be_bytes());
            match &state.owner {
                Some((worker, epoch)) => {
                    body.push(1);
                    body.extend_from_slice(&epoch.to_be_bytes());
                    body.extend_from_slice(&(worker.len() as u16).to_be_bytes());
                    body.extend_from_slice(worker.as_bytes());
                }
                None => body.push(0),
            }
            match &state.pending_proof {
                Some(proof) => {
                    let encoded = proof.encode();
                    body.push(1);
                    body.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
                    body.extend_from_slice(&encoded);
                }
                None => body.push(0),
            }
            body.extend_from_slice(&state.delivered_watermark.to_be_bytes());
            body.push(u8::from(state.terminal));
        }
        body.extend_from_slice(&digest64(&body).to_be_bytes());
        body
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 1 + 8 * 3 + 4 + 8 {
            return Err(Error::Invariant("truncated verification checkpoint".into()));
        }
        let body_len = bytes.len() - 8;
        let mut digest_raw = [0u8; 8];
        digest_raw.copy_from_slice(&bytes[body_len..]);
        if digest64(&bytes[..body_len]) != u64::from_be_bytes(digest_raw) {
            return Err(Error::Invariant("verification checkpoint digest mismatch".into()));
        }
        let mut cursor = 0usize;
        if bytes[cursor] != Self::VERSION {
            return Err(Error::Invariant(format!(
                "unsupported verifier checkpoint version {}",
                bytes[cursor]
            )));
        }
        cursor += 1;
        let source_receipt_sequence = take_u64(bytes, &mut cursor, body_len)?;
        let source_prefix_digest = take_u64(bytes, &mut cursor, body_len)?;
        let last_sequence = take_u64(bytes, &mut cursor, body_len)?;
        let count = take_u32(bytes, &mut cursor, body_len)? as usize;
        let mut connections = BTreeMap::new();
        for _ in 0..count {
            if cursor + ConnectionId::ENCODED_LEN > body_len {
                return Err(Error::Invariant("truncated checkpoint identity".into()));
            }
            let id = ConnectionId::decode(
                &bytes[cursor..cursor + ConnectionId::ENCODED_LEN],
            )?;
            cursor += ConnectionId::ENCODED_LEN;
            let accepted = take_flag(bytes, &mut cursor, body_len)?;
            let offered_epoch = take_u64(bytes, &mut cursor, body_len)?;
            let owner = if take_flag(bytes, &mut cursor, body_len)? {
                let epoch = take_u64(bytes, &mut cursor, body_len)?;
                let worker = take_string(bytes, &mut cursor, body_len)?;
                Some((worker, epoch))
            } else {
                None
            };
            let pending_proof = if take_flag(bytes, &mut cursor, body_len)? {
                let length = take_u32(bytes, &mut cursor, body_len)? as usize;
                if cursor + length > body_len {
                    return Err(Error::Invariant("truncated checkpoint proof".into()));
                }
                let proof = crate::proof::ClaimProof::decode(&bytes[cursor..cursor + length])?;
                cursor += length;
                Some(proof)
            } else {
                None
            };
            let delivered_watermark = take_u64(bytes, &mut cursor, body_len)?;
            let terminal = take_flag(bytes, &mut cursor, body_len)?;
            if connections
                .insert(
                    id,
                    ReplayedConnection {
                        accepted,
                        offered_epoch,
                        owner,
                        pending_proof,
                        delivered_watermark,
                        terminal,
                    },
                )
                .is_some()
            {
                return Err(Error::Invariant("duplicate checkpoint identity".into()));
            }
        }
        if cursor != body_len {
            return Err(Error::Invariant("checkpoint trailing bytes".into()));
        }
        Ok(Self {
            source_receipt_sequence,
            source_prefix_digest,
            replay: ReplayState {
                last_sequence,
                connections,
            },
        })
    }

    pub fn validates_prefix(&self, prefix: &[u8], last_sequence: u64) -> bool {
        self.source_receipt_sequence == last_sequence
            && self.source_prefix_digest == digest64(prefix)
            && self.replay.last_sequence == last_sequence
    }
}

fn take_u64(bytes: &[u8], cursor: &mut usize, limit: usize) -> Result<u64> {
    if *cursor + 8 > limit {
        return Err(Error::Invariant("checkpoint truncated u64".into()));
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[*cursor..*cursor + 8]);
    *cursor += 8;
    Ok(u64::from_be_bytes(raw))
}

fn take_u32(bytes: &[u8], cursor: &mut usize, limit: usize) -> Result<u32> {
    if *cursor + 4 > limit {
        return Err(Error::Invariant("checkpoint truncated u32".into()));
    }
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[*cursor..*cursor + 4]);
    *cursor += 4;
    Ok(u32::from_be_bytes(raw))
}

fn take_flag(bytes: &[u8], cursor: &mut usize, limit: usize) -> Result<bool> {
    if *cursor >= limit {
        return Err(Error::Invariant("checkpoint truncated flag".into()));
    }
    let value = bytes[*cursor];
    *cursor += 1;
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Invariant(format!("invalid checkpoint flag {value}"))),
    }
}

fn take_string(bytes: &[u8], cursor: &mut usize, limit: usize) -> Result<String> {
    if *cursor + 2 > limit {
        return Err(Error::Invariant("checkpoint truncated string length".into()));
    }
    let mut raw = [0u8; 2];
    raw.copy_from_slice(&bytes[*cursor..*cursor + 2]);
    *cursor += 2;
    let length = u16::from_be_bytes(raw) as usize;
    if *cursor + length > limit {
        return Err(Error::Invariant("checkpoint truncated string".into()));
    }
    let value = std::str::from_utf8(&bytes[*cursor..*cursor + length])
        .map_err(|_| Error::Invariant("checkpoint worker is not UTF-8".into()))?
        .to_owned();
    *cursor += length;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_round_trip() {
        let id = ConnectionId::new(1, 2, 3, 4).unwrap();
        let checkpoint = VerificationCheckpoint {
            source_receipt_sequence: 9,
            source_prefix_digest: 10,
            replay: ReplayState {
                last_sequence: 9,
                connections: BTreeMap::from([(
                    id,
                    ReplayedConnection {
                        accepted: true,
                        offered_epoch: 2,
                        owner: Some(("worker".into(), 2)),
                        pending_proof: None,
                        delivered_watermark: 44,
                        terminal: false,
                    },
                )]),
            },
        };
        assert_eq!(VerificationCheckpoint::decode(&checkpoint.encode()).unwrap(), checkpoint);
    }
}

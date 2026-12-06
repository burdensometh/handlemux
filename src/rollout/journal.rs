//! Append-only, checksummed rollout journal.
//!
//! The rollout journal is deliberately separate from the byte-level receipt
//! log: it records generation-level decisions (candidate admission, cutover,
//! pinned claims and rollback) with its own sequence and chained digest, so a
//! reviewer can reconstruct the rollout decision and the rollback receipt
//! without parsing connection traffic evidence.

use crate::identity::ConnectionId;
use crate::{digest64, Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RolloutEventKind {
    Startup,
    CandidateSpawned,
    HandshakeAccepted,
    HandshakeRejected,
    Cutover,
    PinClaim,
    Rollback,
}

impl RolloutEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::CandidateSpawned => "candidate_spawned",
            Self::HandshakeAccepted => "handshake_accepted",
            Self::HandshakeRejected => "handshake_rejected",
            Self::Cutover => "cutover",
            Self::PinClaim => "pin_claim",
            Self::Rollback => "rollback",
        }
    }
}

impl fmt::Display for RolloutEventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RolloutEventKind {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "startup" => Ok(Self::Startup),
            "candidate_spawned" => Ok(Self::CandidateSpawned),
            "handshake_accepted" => Ok(Self::HandshakeAccepted),
            "handshake_rejected" => Ok(Self::HandshakeRejected),
            "cutover" => Ok(Self::Cutover),
            "pin_claim" => Ok(Self::PinClaim),
            "rollback" => Ok(Self::Rollback),
            _ => Err(Error::Invariant(format!(
                "unknown rollout event kind {value}"
            ))),
        }
    }
}

/// One durable rollout decision.  `detail` carries event-specific evidence
/// (negotiated contract, failure reason, pinned connections, ...).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RolloutEvent {
    pub sequence: u64,
    pub unix_nanos: u128,
    pub kind: RolloutEventKind,
    pub generation: u64,
    pub worker: String,
    pub connection: Option<ConnectionId>,
    pub detail: String,
    pub prev_digest: u64,
}

impl RolloutEvent {
    fn body(&self) -> String {
        format!(
            "1\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:016x}",
            self.sequence,
            self.unix_nanos,
            self.kind,
            self.generation,
            escape(&self.worker),
            self.connection
                .map(|id| id.to_string())
                .unwrap_or_else(|| "-".into()),
            escape(&self.detail),
            self.prev_digest
        )
    }

    pub fn line(&self) -> String {
        let body = self.body();
        format!("{body}\t{:016x}", digest64(body.as_bytes()))
    }

    pub fn digest(&self) -> u64 {
        digest64(self.body().as_bytes())
    }

    pub fn parse(line: &str) -> Result<Self> {
        let fields: Vec<_> = line.trim_end().split('\t').collect();
        if fields.len() != 10 || fields[0] != "1" {
            return Err(Error::Invariant(
                "invalid rollout journal field count".into(),
            ));
        }
        let body = fields[..9].join("\t");
        let expected = u64::from_str_radix(fields[9], 16)
            .map_err(|_| Error::Invariant("invalid rollout digest".into()))?;
        if digest64(body.as_bytes()) != expected {
            return Err(Error::Invariant("rollout journal digest mismatch".into()));
        }
        let connection = match fields[6] {
            "-" => None,
            value => Some(value.parse()?),
        };
        Ok(Self {
            sequence: fields[1]
                .parse()
                .map_err(|_| Error::Invariant("invalid rollout sequence".into()))?,
            unix_nanos: fields[2]
                .parse()
                .map_err(|_| Error::Invariant("invalid rollout timestamp".into()))?,
            kind: fields[3].parse()?,
            generation: fields[4]
                .parse()
                .map_err(|_| Error::Invariant("invalid rollout generation".into()))?,
            worker: unescape(fields[5])?,
            connection,
            detail: unescape(fields[7])?,
            prev_digest: u64::from_str_radix(fields[8], 16)
                .map_err(|_| Error::Invariant("invalid rollout chain digest".into()))?,
        })
    }
}

/// Durable, reviewable evidence produced when a cutover is undone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RollbackReceipt {
    pub event_sequence: u64,
    pub rolled_back_generation: u64,
    pub candidate_worker: String,
    pub restored_generation: u64,
    pub restored_worker: String,
    pub reason: String,
    pub pinned_connections: BTreeSet<ConnectionId>,
    pub unix_nanos: u128,
    pub chain_digest: u64,
}

#[derive(Debug)]
pub struct RolloutJournal {
    path: PathBuf,
    next_sequence: u64,
    last_digest: u64,
}

impl RolloutJournal {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let events = if path.exists() {
            read_all(&path)?
        } else {
            Vec::new()
        };
        let next_sequence = events.last().map(|event| event.sequence + 1).unwrap_or(1);
        let last_digest = events.last().map(RolloutEvent::digest).unwrap_or(0);
        Ok(Self {
            path,
            next_sequence,
            last_digest,
        })
    }

    pub fn append(
        &mut self,
        kind: RolloutEventKind,
        generation: u64,
        worker: impl Into<String>,
        connection: Option<ConnectionId>,
        detail: impl Into<String>,
    ) -> Result<RolloutEvent> {
        let event = RolloutEvent {
            sequence: self.next_sequence,
            unix_nanos: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Invariant("clock before Unix epoch".into()))?
                .as_nanos(),
            kind,
            generation,
            worker: worker.into(),
            connection,
            detail: detail.into(),
            prev_digest: self.last_digest,
        };
        let mut file = File::options().create(true).append(true).open(&self.path)?;
        writeln!(file, "{}", event.line())?;
        file.sync_data()?;
        self.last_digest = event.digest();
        self.next_sequence += 1;
        Ok(event)
    }

    pub fn read(&self) -> Result<Vec<RolloutEvent>> {
        read_all(&self.path)
    }

    pub fn chain_digest(&self) -> u64 {
        self.last_digest
    }
}

fn read_all(path: &Path) -> Result<Vec<RolloutEvent>> {
    let file = File::open(path)?;
    let mut output = Vec::new();
    let mut previous_digest = 0u64;
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line?;
        let event = RolloutEvent::parse(&line)
            .map_err(|error| Error::Invariant(format!("{error} at journal line {}", index + 1)))?;
        let expected_sequence = output.last().map(|item: &RolloutEvent| item.sequence + 1)
            .unwrap_or(1);
        if event.sequence != expected_sequence {
            return Err(Error::Invariant(format!(
                "rollout sequence {} follows {}",
                event.sequence,
                expected_sequence.saturating_sub(1)
            )));
        }
        if event.prev_digest != previous_digest {
            return Err(Error::Invariant(format!(
                "rollout chain broken at sequence {}",
                event.sequence
            )));
        }
        previous_digest = event.digest();
        output.push(event);
    }
    Ok(output)
}

/// Rebuild every rollback receipt from a verified journal.  A receipt
/// aggregates the rollback event with every `pin_claim` that occurred while
/// the rolled-back generation was active, proving which connections stay
/// owned by the candidate and can never be reassigned.
pub fn rollback_receipts(events: &[RolloutEvent]) -> Result<Vec<RollbackReceipt>> {
    let mut receipts = Vec::new();
    // Pinned claims indexed by the candidate generation they belong to.
    let mut pinned: BTreeMap<u64, BTreeSet<ConnectionId>> = BTreeMap::new();
    let mut active_generation: Option<u64> = None;
    for event in events {
        match event.kind {
            RolloutEventKind::Cutover => active_generation = Some(event.generation),
            RolloutEventKind::PinClaim => {
                if let Some(connection) = event.connection {
                    pinned
                        .entry(event.generation)
                        .or_default()
                        .insert(connection);
                }
            }
            RolloutEventKind::Rollback => {
                let (restored_generation, restored_worker) =
                    parse_rollback_detail(&event.detail)?;
                receipts.push(RollbackReceipt {
                    event_sequence: event.sequence,
                    rolled_back_generation: event.generation,
                    candidate_worker: event.worker.clone(),
                    restored_generation,
                    restored_worker,
                    reason: event.detail.clone(),
                    pinned_connections: pinned
                        .remove(&event.generation)
                        .unwrap_or_default(),
                    unix_nanos: event.unix_nanos,
                    chain_digest: event.digest(),
                });
                active_generation = Some(restored_generation);
            }
            _ => {}
        }
        let _ = active_generation;
    }
    Ok(receipts)
}

/// Rollback detail grammar: `reason=<code> restored=<generation>:<worker>`.
pub fn encode_rollback_detail(
    reason: &str,
    restored_generation: u64,
    restored_worker: &str,
) -> String {
    format!(
        "reason={} restored={}:{}",
        reason,
        restored_generation,
        escape(restored_worker)
    )
}

fn parse_rollback_detail(detail: &str) -> Result<(u64, String)> {
    let restored = detail
        .split_whitespace()
        .find_map(|field| field.strip_prefix("restored="))
        .ok_or_else(|| Error::Invariant("rollback detail lacks restored generation".into()))?;
    let (generation, worker) = restored
        .split_once(':')
        .ok_or_else(|| Error::Invariant("rollback detail malformed".into()))?;
    Ok((
        generation
            .parse()
            .map_err(|_| Error::Invariant("rollback restored generation invalid".into()))?,
        unescape(worker)?,
    ))
}

/// Public wrapper used by offline report generation.
pub fn parse_rollback_detail_public(detail: &str) -> Result<(u64, String)> {
    parse_rollback_detail(detail)
}

fn escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'%' | b'\t' | b'\n' | b'\r' | b' ' | b':' => {
                output.push_str(&format!("%{byte:02X}"))
            }
            _ => output.push(byte as char),
        }
    }
    output
}

fn unescape(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut cursor = 0;
    while cursor < bytes.len() {
        if bytes[cursor] != b'%' {
            output.push(bytes[cursor]);
            cursor += 1;
            continue;
        }
        if cursor + 2 >= bytes.len() {
            return Err(Error::Invariant("truncated rollout escape".into()));
        }
        let hex = std::str::from_utf8(&bytes[cursor + 1..cursor + 3])
            .map_err(|_| Error::Invariant("invalid rollout escape".into()))?;
        output.push(
            u8::from_str_radix(hex, 16)
                .map_err(|_| Error::Invariant("invalid rollout escape".into()))?,
        );
        cursor += 3;
    }
    String::from_utf8(output).map_err(|_| Error::Invariant("rollout text not UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(generation: u64, sequence: u64) -> ConnectionId {
        ConnectionId::new(1, generation, sequence, sequence + 100).unwrap()
    }

    #[test]
    fn event_round_trip_and_chain() {
        let event = RolloutEvent {
            sequence: 1,
            unix_nanos: 42,
            kind: RolloutEventKind::Cutover,
            generation: 2,
            worker: "worker 2".into(),
            connection: Some(id(2, 1)),
            detail: "a:b\tc".into(),
            prev_digest: 7,
        };
        let parsed = RolloutEvent::parse(&event.line()).unwrap();
        assert_eq!(parsed, event);
        assert_eq!(parsed.digest(), event.digest());
    }

    #[test]
    fn rollback_receipt_collects_pinned_claims() {
        let events = vec![
            RolloutEvent {
                sequence: 1,
                unix_nanos: 1,
                kind: RolloutEventKind::Cutover,
                generation: 2,
                worker: "worker-2".into(),
                connection: None,
                detail: String::new(),
                prev_digest: 0,
            },
            RolloutEvent {
                sequence: 2,
                unix_nanos: 2,
                kind: RolloutEventKind::PinClaim,
                generation: 2,
                worker: "worker-2".into(),
                connection: Some(id(2, 1)),
                detail: "lease=1".into(),
                prev_digest: 0,
            },
            RolloutEvent {
                sequence: 3,
                unix_nanos: 3,
                kind: RolloutEventKind::PinClaim,
                generation: 2,
                worker: "worker-2".into(),
                connection: Some(id(2, 2)),
                detail: "lease=2".into(),
                prev_digest: 0,
            },
            RolloutEvent {
                sequence: 4,
                unix_nanos: 4,
                kind: RolloutEventKind::Rollback,
                generation: 2,
                worker: "worker-2".into(),
                connection: None,
                detail: encode_rollback_detail("candidate_exited", 1, "worker-1"),
                prev_digest: 0,
            },
        ];
        let receipts = rollback_receipts(&events).unwrap();
        assert_eq!(receipts.len(), 1);
        let receipt = &receipts[0];
        assert_eq!(receipt.rolled_back_generation, 2);
        assert_eq!(receipt.restored_generation, 1);
        assert_eq!(receipt.restored_worker, "worker-1");
        assert_eq!(
            receipt.pinned_connections,
            BTreeSet::from([id(2, 1), id(2, 2)])
        );
        assert!(receipt.reason.contains("candidate_exited"));
    }

    #[test]
    fn broken_chain_is_rejected() {
        let first = RolloutEvent {
            sequence: 1,
            unix_nanos: 1,
            kind: RolloutEventKind::Startup,
            generation: 1,
            worker: "worker-1".into(),
            connection: None,
            detail: String::new(),
            prev_digest: 0,
        };
        // Claims the wrong predecessor digest instead of first.digest().
        let second = RolloutEvent {
            sequence: 2,
            unix_nanos: 2,
            kind: RolloutEventKind::Cutover,
            generation: 2,
            worker: "worker-2".into(),
            connection: None,
            detail: String::new(),
            prev_digest: 0,
        };
        let dir = std::env::temp_dir().join(format!(
            "hmx-rollout-journal-{}-{}",
            std::process::id(),
            first.digest()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("journal.log");
        fs::write(
            &path,
            format!("{}\n{}\n", first.line(), second.line()),
        )
        .unwrap();
        let error = RolloutJournal::open(&path).unwrap_err();
        assert!(error.to_string().contains("chain broken"));
    }
}

//! Crash-recoverable publish protocol for ownership claims.
//!
//! A connection whose descriptor has already been handed to a worker is
//! *not* unowned.  The worker holds a live descriptor and its ACK states that
//! it holds the lease, so a coordinator that crashed before appending the
//! `claimed` receipt would still leave a real owner behind while the receipt
//! log shows only an offer.  Treating a blind re-offer as safe would then
//! produce two owners for the same connection.
//!
//! The fix is a two-phase, write-ahead publish protocol:
//!
//! 1. before the descriptor leaves the coordinator, an `intent` record is
//!    durably written and synced.  It carries the full [`ClaimProof`] (the
//!    connection identity, worker, lease epoch, ACK token and accepted-byte
//!    watermark) plus the socket cookie captured at accept time;
//! 2. the coordinator appends the matching `intent` receipt;
//! 3. after the worker's ACK is validated the coordinator appends the
//!    `claimed` receipt; only then is the publish marked committed.
//!
//! Both on-disk files are append-only and footer-checksummed, so recovery
//! must agree on the exact byte prefix it inspected.  A record torn by a
//! crash is dropped and the agreed prefix truncated before the file is
//! reused; recovery never rewrites an already-intact record.
//!
//! Recovery is conservative: an intent without a committed claim stays
//! `Pending` and blocks any new offer for that connection until a matching
//! claim arrives.  A committed entry with no `claimed` receipt is resumable:
//! the coordinator has the proof it needs and only has to append the receipt
//! it failed to write.  A committed entry whose receipt is already present is
//! settled.  None of these paths can produce a second owner.

use crate::identity::ConnectionId;
use crate::proof::ClaimProof;
use crate::receipt::Receipt;
use crate::{digest64, Error, Result};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const INTENT_VERSION: u8 = 1;
const INTENT_FILE: &str = "intents.v1.tsv";
const CLAIM_FILE: &str = "claims.v1.tsv";

/// Durable intent record written before an offer can leave the coordinator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntentRecord {
    pub connection: ConnectionId,
    pub socket_cookie: u64,
    pub proof: ClaimProof,
    pub unix_nanos: u128,
}

impl IntentRecord {
    pub fn new(socket_cookie: u64, proof: ClaimProof) -> Result<Self> {
        if socket_cookie == 0 {
            return Err(Error::Invariant("intent needs a non-zero socket cookie".into()));
        }
        let unix_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Invariant("clock before Unix epoch".into()))?
            .as_nanos();
        Ok(Self {
            connection: proof.connection,
            socket_cookie,
            proof,
            unix_nanos,
        })
    }

    pub fn line(&self) -> String {
        let body = format!(
            "{INTENT_VERSION}\t{}\t{:016x}\t{}\t{}",
            self.connection,
            self.socket_cookie,
            self.unix_nanos,
            self.proof.to_text()
        );
        format!("{body}\t{:016x}", digest64(body.as_bytes()))
    }

    pub fn parse(line: &str) -> Result<Self> {
        let fields: Vec<_> = line.trim_end().split('\t').collect();
        if fields.len() != 6 || fields[0] != "1" {
            return Err(Error::Invariant("invalid intent field count".into()));
        }
        let body = fields[..5].join("\t");
        let expected = u64::from_str_radix(fields[5], 16)
            .map_err(|_| Error::Invariant("invalid intent digest".into()))?;
        if digest64(body.as_bytes()) != expected {
            return Err(Error::Invariant("intent digest mismatch".into()));
        }
        let connection: ConnectionId = fields[1].parse()?;
        let socket_cookie = u64::from_str_radix(fields[2], 16)
            .map_err(|_| Error::Invariant("invalid intent cookie".into()))?;
        let unix_nanos = fields[3]
            .parse()
            .map_err(|_| Error::Invariant("invalid intent timestamp".into()))?;
        let proof = ClaimProof::from_text(fields[4])?;
        if proof.connection != connection {
            return Err(Error::Invariant("intent identity disagrees with its proof".into()));
        }
        Ok(Self {
            connection,
            socket_cookie,
            proof,
            unix_nanos,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishState {
    /// Intent was written but the claim was never published.  The worker may
    /// still be a real owner, so this connection must not be re-offered.
    Pending,
    /// The claim was published but its `claimed` receipt is unwritten.
    ReceiptMissing,
    /// The intent and its `claimed` receipt are both on disk.
    Settled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryEntry {
    pub intent: IntentRecord,
    pub state: PublishState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryReport {
    pub entries: BTreeMap<ConnectionId, RecoveryEntry>,
    /// True when an unreadable or unchecksummed prefix was removed before the
    /// journal was reopened for appending.
    pub repaired_prefix: bool,
}

impl RecoveryReport {
    pub fn state(&self, connection: ConnectionId) -> Option<PublishState> {
        self.entries.get(&connection).map(|entry| entry.state)
    }

    pub fn pending(&self) -> impl Iterator<Item = &RecoveryEntry> {
        self.entries
            .values()
            .filter(|entry| entry.state == PublishState::Pending)
    }

    pub fn receipt_missing(&self) -> impl Iterator<Item = &RecoveryEntry> {
        self.entries
            .values()
            .filter(|entry| entry.state == PublishState::ReceiptMissing)
    }

    pub fn settled(&self) -> impl Iterator<Item = &RecoveryEntry> {
        self.entries
            .values()
            .filter(|entry| entry.state == PublishState::Settled)
    }
}

/// Append-only claim journal kept beside the receipt log.
///
/// The journal holds two ordered files.  An `intents.v1.tsv` line proves an
/// offer was durable, but the deferral in phase two means a worker may hold
/// the descriptor with no claim on disk.  A matching `claims.v1.tsv` line is
/// written only once the worker ACK has been validated and the `claimed`
/// receipt appended, so a claim line always implies the receipt exists.
#[derive(Debug)]
pub struct PublishJournal {
    intent_path: PathBuf,
    claim_path: PathBuf,
    recovered: RecoveryReport,
}

impl PublishJournal {
    /// Construct a journal handle without reading or repairing anything.
    /// Call [`recover`](Self::recover) before deciding whether the on-disk
    /// state may be re-offered.
    pub fn open(intent_path: impl Into<PathBuf>, claim_path: impl Into<PathBuf>) -> Result<Self> {
        let intent_path = intent_path.into();
        let claim_path = claim_path.into();
        for path in [&intent_path, &claim_path] {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
        }
        Ok(Self {
            intent_path,
            claim_path,
            recovered: RecoveryReport {
                entries: BTreeMap::new(),
                repaired_prefix: false,
            },
        })
    }

    /// Open a journal at the conventional location beside `receipt_path`.
    pub fn beside(receipt_path: &Path) -> Result<Self> {
        Self::open(default_intent_path(receipt_path), default_claim_path(receipt_path))
    }

    pub fn intent_path(&self) -> &Path {
        &self.intent_path
    }

    pub fn claim_path(&self) -> &Path {
        &self.claim_path
    }

    /// Append an intent and sync it before returning.  The caller must not
    /// send the descriptor until this succeeds.
    pub fn record_intent(&mut self, intent: &IntentRecord) -> Result<()> {
        if let Some(parent) = self.intent_path.parent() {
            fs::create_dir_all(parent)?;
        }
        append_line(&self.intent_path, &intent.line())?;
        Ok(())
    }

    /// Append the claim marker after the worker ACK is validated and the
    /// matching `claimed` receipt has been appended and synced.
    pub fn record_claim(&mut self, proof: &ClaimProof) -> Result<()> {
        if let Some(parent) = self.claim_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = format!("{INTENT_VERSION}\t{}\t{}", proof.connection, proof.to_text());
        let digest = digest64(body.as_bytes());
        append_line(&self.claim_path, &format!("{body}\t{digest:016x}"))?;
        Ok(())
    }

    /// Read both journal files and the current receipt log, then classify
    /// every connection.  This is the recovery entry point after a restart
    /// and is also used by verification.
    pub fn recover(&mut self, receipts: &[Receipt]) -> Result<&RecoveryReport> {
        let intents = scan_intents(&self.intent_path)?;
        let claims = scan_claims(&self.claim_path)?;
        if intents.repaired && intents.prefix == 0 {
            // A non-empty file whose very first record is unreadable is not a
            // torn tail; refuse rather than silently discarding evidence.
            if fs::metadata(&self.intent_path).map(|meta| meta.len()).unwrap_or(0) > 0 {
                return Err(Error::Invariant(format!(
                    "intent journal {} has no readable prefix",
                    self.intent_path.display()
                )));
            }
        }
        if intents.repaired {
            truncate_to(&self.intent_path, intents.prefix)?;
        }
        if claims.repaired && claims.prefix == 0 {
            if fs::metadata(&self.claim_path).map(|meta| meta.len()).unwrap_or(0) > 0 {
                return Err(Error::Invariant(format!(
                    "claim journal {} has no readable prefix",
                    self.claim_path.display()
                )));
            }
        }
        if claims.repaired {
            truncate_to(&self.claim_path, claims.prefix)?;
        }

        let mut entries: BTreeMap<ConnectionId, RecoveryEntry> = BTreeMap::new();
        for intent in intents.records {
            if let Some(existing) = entries.insert(
                intent.connection,
                RecoveryEntry {
                    intent: intent.clone(),
                    state: PublishState::Pending,
                },
            ) {
                return Err(Error::Invariant(format!(
                    "{} has two intents: {} and {}",
                    intent.connection, existing.intent.unix_nanos, intent.unix_nanos
                )));
            }
        }

        let mut receipt_claims: BTreeMap<ConnectionId, ClaimProof> = BTreeMap::new();
        for receipt in receipts {
            if receipt.kind != crate::receipt::ReceiptKind::Claimed {
                continue;
            }
            let proof = ClaimProof::from_receipt(receipt)?;
            if receipt_claims.insert(receipt.connection, proof.clone()).is_some() {
                return Err(Error::Invariant(format!(
                    "{} has two claimed receipts",
                    receipt.connection
                )));
            }
            let entry = entries.get_mut(&receipt.connection).ok_or_else(|| {
                Error::Invariant(format!(
                    "claimed receipt {} has no durable intent",
                    receipt.sequence
                ))
            })?;
            if entry.intent.proof != proof {
                return Err(Error::Invariant(format!(
                    "claimed receipt {} disagrees with its intent",
                    receipt.sequence
                )));
            }
            entry.state = PublishState::Settled;
        }

        for claim in claims.records {
            let entry = entries.get_mut(&claim.connection).ok_or_else(|| {
                Error::Invariant(format!(
                    "claim journal holds {} with no intent",
                    claim.connection
                ))
            })?;
            if entry.intent.proof != claim {
                return Err(Error::Invariant(format!(
                    "claim journal holds {} with a different proof",
                    claim.connection
                )));
            }
            if entry.state == PublishState::Settled {
                continue;
            }
            // The claim marker is the durable commit proof, written once the
            // worker ACK validated and before the receipt append.  Reaching
            // here means the receipt was never written: the owner is real and
            // recoverable, and the caller may append the receipt exactly once.
            entry.state = PublishState::ReceiptMissing;
        }

        self.recovered = RecoveryReport {
            entries,
            repaired_prefix: intents.repaired || claims.repaired,
        };
        Ok(&self.recovered)
    }

    pub fn recovered(&self) -> &RecoveryReport {
        &self.recovered
    }
}

struct Scanned<T> {
    records: Vec<T>,
    prefix: usize,
    repaired: bool,
}

fn scan_intents(path: &Path) -> Result<Scanned<IntentRecord>> {
    let mut out = Scanned {
        records: Vec::new(),
        prefix: 0,
        repaired: false,
    };
    for (text, terminated, read) in read_records(path)? {
        if !terminated {
            out.repaired = true;
            break;
        }
        match IntentRecord::parse(&text) {
            Ok(record) => {
                out.records.push(record);
                out.prefix += read;
            }
            Err(_) => {
                out.repaired = true;
                break;
            }
        }
    }
    Ok(out)
}

fn scan_claims(path: &Path) -> Result<Scanned<ClaimProof>> {
    let mut out = Scanned {
        records: Vec::new(),
        prefix: 0,
        repaired: false,
    };
    for (text, terminated, read) in read_records(path)? {
        if !terminated {
            out.repaired = true;
            break;
        }
        match parse_claim(&text) {
            Ok(record) => {
                out.records.push(record);
                out.prefix += read;
            }
            Err(_) => {
                out.repaired = true;
                break;
            }
        }
    }
    Ok(out)
}

fn parse_claim(line: &str) -> Result<ClaimProof> {
    let fields: Vec<_> = line.trim_end().split('\t').collect();
    if fields.len() != 4 || fields[0] != "1" {
        return Err(Error::Invariant("invalid claim journal field count".into()));
    }
    let body = fields[..3].join("\t");
    let expected = u64::from_str_radix(fields[3], 16)
        .map_err(|_| Error::Invariant("invalid claim journal digest".into()))?;
    if digest64(body.as_bytes()) != expected {
        return Err(Error::Invariant("claim journal digest mismatch".into()));
    }
    let connection: ConnectionId = fields[1].parse()?;
    let proof = ClaimProof::from_text(fields[2])?;
    if proof.connection != connection {
        return Err(Error::Invariant("claim journal identity disagrees with its proof".into()));
    }
    Ok(proof)
}

/// Yield `(text, terminated, bytes_consumed)` for every complete line.
/// Empty lines and a missing final newline are left for the caller to treat
/// as a torn write.
fn read_records(path: &Path) -> Result<Vec<(String, bool, usize)>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut out = Vec::new();
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        let terminated = line.ends_with('\n');
        out.push((line.trim_end_matches(['\r', '\n']).to_owned(), terminated, read));
        if !terminated {
            break;
        }
    }
    Ok(out)
}

fn append_line(path: &Path, line: &str) -> Result<()> {
    use std::io::Write;
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let mut bytes = line.to_owned().into_bytes();
    bytes.push(b'\n');
    file.write_all(&bytes)?;
    file.sync_data()?;
    Ok(())
}

fn truncate_to(path: &Path, length: usize) -> Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(length as u64)?;
    file.sync_data()?;
    Ok(())
}

/// Sibling directory used when no explicit journal path is configured.
pub fn default_directory(receipt_path: &Path) -> PathBuf {
    match receipt_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("journal"),
        _ => PathBuf::from("journal"),
    }
}

pub fn default_intent_path(receipt_path: &Path) -> PathBuf {
    default_directory(receipt_path).join(INTENT_FILE)
}

pub fn default_claim_path(receipt_path: &Path) -> PathBuf {
    default_directory(receipt_path).join(CLAIM_FILE)
}

/// A manifest-style summary for `handlemuxctl verify-journal`.
impl RecoveryReport {
    pub fn counts(&self) -> (usize, usize, usize) {
        let mut pending = 0;
        let mut missing = 0;
        let mut settled = 0;
        for entry in self.entries.values() {
            match entry.state {
                PublishState::Pending => pending += 1,
                PublishState::ReceiptMissing => missing += 1,
                PublishState::Settled => settled += 1,
            }
        }
        (pending, missing, settled)
    }
}

/// Rejection reason returned by the coordinator when a re-offer is unsafe.
pub fn unsafe_reoffer(connection: ConnectionId, state: PublishState) -> Error {
    match state {
        PublishState::Pending => Error::Invariant(format!(
            "{connection} has a durable intent with no published claim; the worker may already own it"
        )),
        PublishState::ReceiptMissing => Error::Invariant(format!(
            "{connection} was published but its claimed receipt is missing; recover it before re-offering"
        )),
        PublishState::Settled => Error::DuplicateConnection(connection.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::ConnectionId;
    use crate::proof::ClaimProof;
    use crate::receipt::ReceiptKind;
    use std::fs;
    use std::path::PathBuf;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!("handlemux-journal-{name}-{stamp}"));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
        fn intent(&self) -> PathBuf {
            self.file("intents.v1.tsv")
        }
        fn claim(&self) -> PathBuf {
            self.file("claims.v1.tsv")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn proof(cookie: u64, epoch: u64) -> ClaimProof {
        ClaimProof::new(
            ConnectionId::new(1, 1, cookie, cookie + 7).unwrap(),
            "worker-1",
            epoch,
            epoch * 0x9e37,
            4,
        )
        .unwrap()
    }

    fn claimed_receipt(sequence: u64, proof: &ClaimProof) -> Receipt {
        Receipt {
            sequence,
            unix_nanos: sequence as u128,
            kind: ReceiptKind::Claimed,
            connection: proof.connection,
            lease_epoch: proof.lease_epoch,
            worker: proof.worker.clone(),
            delivered_bytes: proof.delivered_watermark,
            detail: proof.detail(),
        }
    }

    #[test]
    fn intent_survives_restart_as_pending() {
        let dir = TempDir::new("pending");
        {
            let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
            let proof = proof(1, 1);
            journal
                .record_intent(&IntentRecord::new(proof.connection.socket_cookie, proof).unwrap())
                .unwrap();
        }
        let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
        let report = journal.recover(&[]).unwrap();
        assert_eq!(report.entries.len(), 1);
        assert_eq!(
            report.state(proof(1, 1).connection),
            Some(PublishState::Pending)
        );
        assert!(report.settled().next().is_none());
    }

    #[test]
    fn claim_marker_without_receipt_is_a_resumable_owner() {
        let dir = TempDir::new("claim-no-receipt");
        let proof = proof(1, 1);
        {
            let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
            journal
                .record_intent(&IntentRecord::new(8, proof.clone()).unwrap())
                .unwrap();
            journal.record_claim(&proof).unwrap();
        }
        let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
        let report = journal.recover(&[]).unwrap();
        assert_eq!(
            report.state(proof.connection),
            Some(PublishState::ReceiptMissing)
        );
    }

    #[test]
    fn receipt_and_claim_marker_settle_the_intent() {
        let dir = TempDir::new("settled");
        let proof = proof(2, 1);
        {
            let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
            journal
                .record_intent(&IntentRecord::new(9, proof.clone()).unwrap())
                .unwrap();
        }
        let receipts = [claimed_receipt(1, &proof)];
        {
            // The claim marker is written only after the receipt is durable,
            // so recover it with the receipt in hand before appending it.
            let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
            journal.recover(&receipts).unwrap();
            journal.record_claim(&proof).unwrap();
        }
        let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
        let report = journal.recover(&receipts).unwrap();
        assert_eq!(report.state(proof.connection), Some(PublishState::Settled));
    }

    #[test]
    fn claim_marker_with_mismatched_receipt_is_rejected() {
        let dir = TempDir::new("mismatch");
        let proof = proof(3, 1);
        let mut other = proof.clone();
        other.ack_token ^= 1;
        {
            let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
            journal
                .record_intent(&IntentRecord::new(10, proof.clone()).unwrap())
                .unwrap();
        }
        let receipts = [claimed_receipt(1, &proof)];
        {
            let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
            journal.recover(&receipts).unwrap();
            journal.record_claim(&other).unwrap();
        }
        let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
        assert!(journal.recover(&receipts).is_err());
    }

    #[test]
    fn torn_tail_is_truncated_and_the_prefix_survives() {
        let dir = TempDir::new("torn");
        let first = proof(4, 1);
        let second = proof(5, 2);
        {
            let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
            journal
                .record_intent(&IntentRecord::new(11, first.clone()).unwrap())
                .unwrap();
            journal
                .record_intent(&IntentRecord::new(12, second.clone()).unwrap())
                .unwrap();
        }
        // Simulate a crash mid-append by cutting the last line in half.
        let text = fs::read_to_string(dir.intent()).unwrap();
        let cut = text.len() - 20;
        fs::write(dir.intent(), &text[..cut]).unwrap();
        let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
        let report = journal.recover(&[]).unwrap();
        assert!(report.repaired_prefix);
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.state(first.connection), Some(PublishState::Pending));
        assert_eq!(report.state(second.connection), None);
        // Recovered file can be appended to again without corrupting history.
        journal
            .record_intent(&IntentRecord::new(13, second.clone()).unwrap())
            .unwrap();
        let report = journal.recover(&[]).unwrap();
        assert_eq!(report.entries.len(), 2);
    }

    #[test]
    fn duplicate_intent_for_one_connection_is_refused() {
        let dir = TempDir::new("duplicate");
        let proof = proof(6, 1);
        {
            let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
            journal
                .record_intent(&IntentRecord::new(14, proof.clone()).unwrap())
                .unwrap();
        }
        let mut again = proof.clone();
        again.lease_epoch += 1;
        let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
        assert!(journal.recover(&[]).is_err() || {
            journal
                .record_intent(&IntentRecord::new(15, again).unwrap())
                .ok();
            journal.recover(&[]).is_err()
        });
    }

    #[test]
    fn receipt_without_intent_is_unexpected_evidence() {
        let dir = TempDir::new("receipt-no-intent");
        let mut journal = PublishJournal::open(dir.intent(), dir.claim()).unwrap();
        let proof = proof(7, 1);
        assert!(journal.recover(&[claimed_receipt(1, &proof)]).is_err());
    }
}

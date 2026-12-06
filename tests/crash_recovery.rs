//! End-to-end crash/restart proofs for the publish protocol.
//!
//! Each test starts the real daemon with `HANDLEMUX_FAULT` set so it exits
//! hard at one publish write point, then runs a fresh `--recover-only`
//! process and checks the recovered evidence.  The invariant under test:
//! after any single write-point crash, reopening can neither show two owners
//! nor present an unclaimed offer as a completed connection.

#![cfg(target_os = "linux")]

use handlemux::journal::{IntentRecord, PublishJournal, PublishState};
use handlemux::proof::ClaimProof;
use handlemux::receipt::{ReceiptKind, ReceiptLog};
use handlemux::verify::verify_receipts;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const DAEMON: &str = env!("CARGO_BIN_EXE_handlemuxd");

fn scratch(name: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("handlemux-crash-{name}-{stamp}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn receipts_path(dir: &Path) -> PathBuf {
    dir.join("receipts.v2")
}

fn intent_path(dir: &Path) -> PathBuf {
    dir.join("journal").join("intents.v1.tsv")
}

fn claim_path(dir: &Path) -> PathBuf {
    dir.join("journal").join("claims.v1.tsv")
}

fn recover(dir: &Path) -> String {
    let output = Command::new(DAEMON)
        .arg("--receipts")
        .arg(receipts_path(dir))
        .env("HANDLEMUX_FAULT", "recover-only")
        .output()
        .expect("recover-only invocation failed");
    String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr)
}

fn connect_and_send(address: &str) -> std::io::Result<()> {
    let (host, port) = address.rsplit_once(':').unwrap();
    let mut stream = TcpStream::connect(format!("{host}:{port}"))?;
    let payload = b"HandleMux\0crash-proof";
    let frame = {
        let mut frame = Vec::new();
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&1u64.to_be_bytes());
        frame.extend_from_slice(&digest64(payload).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    };
    stream.write_all(&frame)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    let mut echoed = Vec::new();
    let _ = std::io::Read::read_to_end(&mut stream, &mut echoed);
    Ok(())
}

fn digest64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn worker_binary() -> PathBuf {
    let sibling = Path::new(DAEMON).with_file_name("handlemux-worker");
    if sibling.exists() {
        return sibling;
    }
    // Fall back to the integration test binary's directory, where cargo also
    // places the worker when the test target is built.
    if let Ok(current) = std::env::current_exe() {
        let candidate = current.with_file_name("handlemux-worker");
        if candidate.exists() {
            return candidate;
        }
    }
    sibling
}

/// Start a daemon in the background and feed it one connection.
fn spawn_and_drive(dir: &Path, fault: &str) -> (std::process::Child, String) {
    let mut child = Command::new(DAEMON)
        .arg("--listen")
        .arg("0")
        .arg("--max-connections")
        .arg("1")
        .arg("--receipts")
        .arg(receipts_path(dir))
        .env("HANDLEMUX_FAULT", fault)
        .env("HANDLEMUX_WORKER_BIN", worker_binary())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("daemon spawn failed");
    let stdout = child.stdout.take().expect("stdout captured");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("READY line");
    let address = line
        .split('\t')
        .nth(1)
        .expect("address field")
        .trim()
        .to_owned();
    if let Err(error) = connect_and_send(&address) {
        eprintln!("client error (daemon may have crashed first): {error}");
    }
    (child, address)
}


fn verified_clean(dir: &Path) {
    let report = verify_receipts(&ReceiptLog::open(receipts_path(dir)).unwrap().read().unwrap());
    assert!(
        report.is_clean(),
        "receipt verification found issues: {:?}",
        report.findings
    );
}

#[test]
fn crash_after_intent_keeps_the_offer_unclaimed() {
    let dir = scratch("after-intent");
    let (mut child, _) = spawn_and_drive(&dir, "after-intent");
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(97), "fault point did not trip");
    let output = recover(&dir);
    assert!(
        output.contains("RECOVERED"),
        "recovery did not report: {output}"
    );
    assert!(
        output.contains("Pending"),
        "intent should be unresolved: {output}"
    );
    // No claimed receipt may exist for an offer that never completed.
    let receipts = ReceiptLog::open(receipts_path(&dir)).unwrap().read().unwrap();
    assert!(
        receipts
            .iter()
            .all(|receipt| receipt.kind != ReceiptKind::Claimed),
        "unclaimed offer was recorded as claimed"
    );
    verified_clean(&dir);
}

#[test]
fn crash_after_intent_receipt_still_refuses_reoffer() {
    let dir = scratch("after-intent-receipt");
    let (mut child, _) = spawn_and_drive(&dir, "after-intent-receipt");
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(97));
    let output = recover(&dir);
    assert!(output.contains("Pending"), "intent should be unresolved: {output}");
    let receipts = ReceiptLog::open(receipts_path(&dir)).unwrap().read().unwrap();
    assert!(receipts.iter().all(|receipt| receipt.kind != ReceiptKind::Claimed));
    verified_clean(&dir);
}

#[test]
fn crash_after_send_recovers_as_pending_without_a_second_owner() {
    let dir = scratch("after-send");
    let (mut child, _) = spawn_and_drive(&dir, "after-send");
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(97));
    let output = recover(&dir);
    // The descriptor is at the worker; recovery must not pretend the offer
    // is free or that a claim exists.
    assert!(output.contains("Pending"), "worker-held intent must be pending: {output}");
    let receipts = ReceiptLog::open(receipts_path(&dir)).unwrap().read().unwrap();
    assert!(receipts.iter().all(|receipt| receipt.kind != ReceiptKind::Claimed));
    verified_clean(&dir);
}

#[test]
fn crash_after_claim_marker_resumes_the_receipt_once() {
    let dir = scratch("after-claim-marker");
    let (mut child, _) = spawn_and_drive(&dir, "after-claim-marker");
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(97));
    let before = recover(&dir);
    // The marker is durable but the receipt is not: the first recovery reports
    // the connection as a real owner awaiting its receipt, then appends it.
    assert!(
        before.contains("missing=1"),
        "expected a receipt-missing owner: {before}"
    );
    let receipts = ReceiptLog::open(receipts_path(&dir)).unwrap().read().unwrap();
    let claimed = receipts
        .iter()
        .filter(|receipt| receipt.kind == ReceiptKind::Claimed)
        .count();
    assert_eq!(claimed, 1, "recovery must append exactly one owner receipt");
    // A second recovery sees only a settled intent and appends nothing.
    let after = recover(&dir);
    assert!(after.contains("settled=1"), "expected settled after resume: {after}");
    let receipts = ReceiptLog::open(receipts_path(&dir)).unwrap().read().unwrap();
    let claimed = receipts
        .iter()
        .filter(|receipt| receipt.kind == ReceiptKind::Claimed)
        .count();
    assert_eq!(claimed, 1, "a repeated recovery must not duplicate the owner receipt");
    verified_clean(&dir);
}

#[test]
fn crash_after_claim_receipt_is_settled_and_clean() {
    let dir = scratch("after-claim-receipt");
    let (mut child, _) = spawn_and_drive(&dir, "after-claim-receipt");
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(97));
    let output = recover(&dir);
    assert!(output.contains("settled=1"), "expected a settled intent: {output}");
    assert!(
        !output.contains("missing=1"),
        "recovery duplicated work: {output}"
    );
    verified_clean(&dir);
}

#[test]
fn complete_run_leaves_one_owner_and_a_clean_log() {
    let dir = scratch("complete");
    let (mut child, _) = spawn_and_drive(&dir, "none");
    let _ = child.wait();
    let receipts = ReceiptLog::open(receipts_path(&dir)).unwrap().read().unwrap();
    let claimed = receipts
        .iter()
        .filter(|receipt| receipt.kind == ReceiptKind::Claimed)
        .count();
    assert_eq!(claimed, 1);
    verified_clean(&dir);
    let output = recover(&dir);
    assert!(output.contains("settled=1"), "expected settled intent: {output}");
}

#[test]
fn journal_proof_binds_all_five_facts_after_a_full_run() {
    let dir = scratch("bind");
    let (mut child, _) = spawn_and_drive(&dir, "none");
    let _ = child.wait();
    let receipts = ReceiptLog::open(receipts_path(&dir)).unwrap().read().unwrap();
    let claimed = receipts
        .iter()
        .find(|receipt| receipt.kind == ReceiptKind::Claimed)
        .expect("a claimed receipt");
    let proof = ClaimProof::from_receipt(claimed).expect("claim proof");
    let intents: Vec<_> = fs::read_to_string(intent_path(&dir))
        .unwrap()
        .lines()
        .map(|line| IntentRecord::parse(line).unwrap())
        .collect();
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].proof, proof);
    assert_ne!(proof.ack_token, 0);
    let mut journal = PublishJournal::open(intent_path(&dir), claim_path(&dir)).unwrap();
    let report = journal.recover(&receipts).unwrap();
    assert_eq!(
        report.state(proof.connection),
        Some(PublishState::Settled)
    );
}

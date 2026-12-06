#![cfg(target_os = "linux")]

//! End-to-end mixed-version rollout tests using real worker processes,
//! `SCM_RIGHTS` descriptor transfer and the framing echo worker.
//!
//! Each test drives the public [`RolloutRuntime`] the same way `handlemuxd`
//! does: admit the initial worker, warm a candidate, cut over, then transfer a
//! real loopback TCP stream.  Fault-injection environment variables exercise
//! the handshake-rejection, startup-exit, envelope-rejection and post-claim
//! crash paths, including the no-reassignment pin guarantee.

use handlemux::handoff::ENVELOPE_VERSION;
use handlemux::identity::IdentityAllocator;
use handlemux::listener::LoopbackListener;
use handlemux::rollout::coordinator::RolloutPhase;
use handlemux::rollout::runtime::{
    CandidateSpec, DispatchOutcome, RolloutRuntime, WorkerEndpoint,
};
use handlemux::worker::Frame;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn worker_binary() -> PathBuf {
    env!("CARGO_BIN_EXE_handlemux-worker").into()
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hmx-rollout-test-{}-{}-{}",
        label,
        std::process::id(),
        std::thread::current().name().unwrap_or("t").replace(['-', ' '], "_")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn framed_client(address: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let frame = Frame {
        sequence: 1,
        payload: payload.to_vec(),
    };
    let encoded = frame.encode().unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    stream.write_all(&encoded).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).unwrap();
    assert_eq!(echoed, encoded);
    echoed
}

/// Build a runtime with an admitted, handshaken initial worker.
fn boot_runtime(dir: &PathBuf) -> (Arc<Mutex<RolloutRuntime>>, LoopbackListener) {
    let allocator = IdentityAllocator::new(1, 1).unwrap();
    let listener = LoopbackListener::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        allocator,
    )
    .unwrap();
    let endpoint = WorkerEndpoint::spawn(&worker_binary(), "worker-1", Vec::new()).unwrap();
    let mut runtime = RolloutRuntime::new(
        "worker-1".to_owned(),
        dir.join("receipts.v2"),
        dir.join("rollout.journal"),
    )
    .unwrap();
    runtime
        .admit_initial_worker(endpoint, "test-daemon", Duration::from_secs(5))
        .unwrap();
    (Arc::new(Mutex::new(runtime)), listener)
}

fn candidate_spec(generation: u64, env: Vec<(String, String)>) -> CandidateSpec {
    CandidateSpec {
        binary: worker_binary(),
        name: "worker-2".to_owned(),
        generation,
        env,
    }
}

/// Accept one loopback connection and hand its owned descriptor to dispatch.
fn accept_and_dispatch(
    runtime: Arc<Mutex<RolloutRuntime>>,
    listener: &mut LoopbackListener,
    address: SocketAddr,
    payload: &'static [u8],
    sequence: u64,
) -> DispatchOutcome {
    let client = thread::spawn(move || framed_client(address, payload));
    let accepted = listener.accept().unwrap();
    let connection = accepted.id;
    let canonical = accepted.endpoints.canonical();
    let descriptor = std::os::fd::OwnedFd::from(accepted.stream);
    {
        let mut daemon = runtime.lock().unwrap();
        daemon
            .receipts
            .append(
                handlemux::receipt::ReceiptKind::Accepted,
                connection,
                0,
                "",
                0,
                canonical,
            )
            .unwrap();
    }
    let nonce = connection.digest() ^ sequence.wrapping_add(1);
    let outcome = RolloutRuntime::dispatch(runtime, connection, descriptor, nonce).unwrap();
    client.join().unwrap();
    outcome
}

#[test]
fn successful_rollout_cuts_over_to_candidate() {
    let dir = temp_dir("happy");
    let (runtime, mut listener) = boot_runtime(&dir);
    let address = listener.local_addr().unwrap();

    // First connection served by the initial generation.
    let first = accept_and_dispatch(runtime.clone(), &mut listener, address, b"before", 1);
    assert!(matches!(first, DispatchOutcome::Completed { .. }));

    // Warm and cut over the candidate.
    let spec = candidate_spec(2, Vec::new());
    let warmup = {
        let mut daemon = runtime.lock().unwrap();
        daemon
            .warm_candidate(&spec, "test-daemon", Duration::from_secs(5))
            .unwrap()
    };
    match warmup {
        handlemux::rollout::runtime::Warmup::Ready { endpoint, contract } => {
            assert_eq!(contract.envelope_version, ENVELOPE_VERSION);
            let mut daemon = runtime.lock().unwrap();
            daemon.register_worker(endpoint);
            daemon.cutover(&spec, Duration::from_secs(30)).unwrap();
        }
        other => panic!("expected ready candidate, got {other:?}"),
    }
    assert_eq!(
        runtime.lock().unwrap().active_generation(),
        2
    );

    let after = accept_and_dispatch(runtime.clone(), &mut listener, address, b"after", 2);
    assert!(matches!(after, DispatchOutcome::Completed { .. }));

    let daemon = runtime.lock().unwrap();
    assert_eq!(daemon.coordinator.phase(), RolloutPhase::CutOver);
    daemon.coordinator.check_invariants().unwrap();
    daemon.generations.check_invariants().unwrap();
    let receipts = daemon.receipts.read().unwrap();
    assert!(handlemux::verify::verify_receipts(&receipts).is_clean());
}

#[test]
fn incompatible_candidate_handshake_rolls_back_without_cutover() {
    let dir = temp_dir("bad-caps");
    let (runtime, mut listener) = boot_runtime(&dir);
    let address = listener.local_addr().unwrap();
    let spec = candidate_spec(
        2,
        vec![(
            "HANDLEMUX_FAULT_BAD_CAPABILITIES".into(),
            "1".into(),
        )],
    );
    let warmup = {
        let mut daemon = runtime.lock().unwrap();
        daemon
            .warm_candidate(&spec, "test-daemon", Duration::from_secs(5))
            .unwrap()
    };
    match warmup {
        handlemux::rollout::runtime::Warmup::Rejected { decision, .. } => {
            assert_eq!(decision.restored_generation, 1);
            assert!(decision.pinned_connections.is_empty());
        }
        other => panic!("expected rejected warmup, got {other:?}"),
    }
    assert_eq!(runtime.lock().unwrap().active_generation(), 1);
    let outcome = accept_and_dispatch(runtime.clone(), &mut listener, address, b"old", 1);
    assert!(matches!(outcome, DispatchOutcome::Completed { .. }));
}

#[test]
fn candidate_that_exits_at_start_is_rolled_back() {
    let dir = temp_dir("start-exit");
    let (runtime, mut listener) = boot_runtime(&dir);
    let address = listener.local_addr().unwrap();
    let spec = candidate_spec(
        2,
        vec![("HANDLEMUX_FAULT_EXIT_ON_START".into(), "1".into())],
    );
    let warmup = {
        let mut daemon = runtime.lock().unwrap();
        daemon
            .warm_candidate(&spec, "test-daemon", Duration::from_secs(5))
            .unwrap()
    };
    match warmup {
        handlemux::rollout::runtime::Warmup::Rejected { decision, reason, .. } => {
            assert_eq!(decision.restored_generation, 1);
            assert!(reason.contains("candidate"));
        }
        other => panic!("expected rejected warmup, got {other:?}"),
    }
    assert_eq!(runtime.lock().unwrap().active_generation(), 1);
    let outcome = accept_and_dispatch(runtime.clone(), &mut listener, address, b"old", 1);
    assert!(matches!(outcome, DispatchOutcome::Completed { .. }));
}

#[test]
fn envelope_rejection_rolls_back_and_reoffers_unclaimed_connection() {
    let dir = temp_dir("reject-envelope");
    let (runtime, mut listener) = boot_runtime(&dir);
    let address = listener.local_addr().unwrap();
    let spec = candidate_spec(
        2,
        vec![("HANDLEMUX_FAULT_REJECT_ENVELOPE".into(), "1".into())],
    );
    let warmup = {
        let mut daemon = runtime.lock().unwrap();
        daemon
            .warm_candidate(&spec, "test-daemon", Duration::from_secs(5))
            .unwrap()
    };
    let endpoint = match warmup {
        handlemux::rollout::runtime::Warmup::Ready { endpoint, .. } => endpoint,
        other => panic!("expected ready candidate, got {other:?}"),
    };
    {
        let mut daemon = runtime.lock().unwrap();
        daemon.register_worker(endpoint);
        daemon.cutover(&spec, Duration::from_secs(30)).unwrap();
    }

    let outcome = accept_and_dispatch(runtime.clone(), &mut listener, address, b"x", 1);
    // Never claimed, so it is re-offered to and completed on the restored
    // generation rather than pinned.
    assert!(matches!(
        outcome,
        DispatchOutcome::ReofferedAndCompleted { .. }
    ));
    let daemon = runtime.lock().unwrap();
    assert_eq!(daemon.active_generation(), 1);
    assert_eq!(daemon.coordinator.phase(), RolloutPhase::RolledBack);
    let receipts = daemon.receipts.read().unwrap();
    assert!(handlemux::verify::verify_receipts(&receipts).is_clean());
}

#[test]
fn post_claim_crash_pins_connection_and_never_reassigns() {
    let dir = temp_dir("post-claim");
    let (runtime, listener) = boot_runtime(&dir);
    let address = listener.local_addr().unwrap();
    let spec = candidate_spec(
        2,
        vec![("HANDLEMUX_FAULT_EXIT_AFTER_CLAIM".into(), "1".into())],
    );
    let warmup = {
        let mut daemon = runtime.lock().unwrap();
        daemon
            .warm_candidate(&spec, "test-daemon", Duration::from_secs(5))
            .unwrap()
    };
    let endpoint = match warmup {
        handlemux::rollout::runtime::Warmup::Ready { endpoint, .. } => endpoint,
        other => panic!("expected ready candidate, got {other:?}"),
    };
    {
        let mut daemon = runtime.lock().unwrap();
        daemon.register_worker(endpoint);
        daemon.cutover(&spec, Duration::from_secs(30)).unwrap();
    }

    // Drive the doomed candidate connection directly: it must be pinned and
    // closed, not handed to the restored worker.
    let mut listener = listener;
    let frame = Frame {
        sequence: 1,
        payload: b"doomed".to_vec(),
    };
    let encoded = frame.encode().unwrap();
    let client = thread::spawn(move || {
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(&encoded).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut buf = Vec::new();
        // The pinned connection is terminated; a clean EOF or reset is fine.
        let _ = stream.read_to_end(&mut buf);
    });
    let accepted = listener.accept().unwrap();
    let connection = accepted.id;
    let canonical = accepted.endpoints.canonical();
    let descriptor = std::os::fd::OwnedFd::from(accepted.stream);
    {
        let mut daemon = runtime.lock().unwrap();
        daemon
            .receipts
            .append(
                handlemux::receipt::ReceiptKind::Accepted,
                connection,
                0,
                "",
                0,
                canonical,
            )
            .unwrap();
    }
    let nonce = connection.digest() ^ 0x9e37;
    let outcome = RolloutRuntime::dispatch(runtime.clone(), connection, descriptor, nonce).unwrap();
    client.join().unwrap();
    assert!(matches!(outcome, DispatchOutcome::PinnedAndClosed { .. }));

    let daemon = runtime.lock().unwrap();
    assert!(daemon.coordinator.is_pinned(connection));
    // Reassignment must be refused.
    assert!(daemon.coordinator.ensure_reassignable(connection).is_err());
    assert_eq!(daemon.active_generation(), 1);
    assert!(daemon
        .coordinator
        .rolled_back_generations()
        .contains(&2));
    let receipts = daemon.receipts.read().unwrap();
    assert!(handlemux::verify::verify_receipts(&receipts).is_clean());

    // A subsequent connection is served normally by the restored old worker.
    drop(daemon);
    let next = accept_and_dispatch(runtime.clone(), &mut listener, address, b"healthy", 2);
    assert!(matches!(next, DispatchOutcome::Completed { .. }));
}

#[test]
fn rollback_journal_chain_is_verified_offline() {
    let dir = temp_dir("journal");
    let (runtime, _listener) = boot_runtime(&dir);
    let spec = candidate_spec(
        2,
        vec![("HANDLEMUX_FAULT_EXIT_ON_START".into(), "1".into())],
    );
    {
        let mut daemon = runtime.lock().unwrap();
        let warmup = daemon
            .warm_candidate(&spec, "test-daemon", Duration::from_secs(5))
            .unwrap();
        match warmup {
            handlemux::rollout::runtime::Warmup::Rejected { .. } => {}
            other => panic!("expected rejection, got {other:?}"),
        }
    }
    let journal_path = dir.join("rollout.journal");
    let journal = handlemux::rollout::journal::RolloutJournal::open(&journal_path).unwrap();
    let events = journal.read().unwrap();
    assert!(events
        .iter()
        .any(|event| event.kind
            == handlemux::rollout::journal::RolloutEventKind::Rollback));
    let receipts = handlemux::rollout::journal::rollback_receipts(&events).unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].restored_generation, 1);

    // Tampering with any line must break the chained verification.
    let mut raw = std::fs::read_to_string(&journal_path).unwrap();
    raw.push_str("garbage-not-a-real-event\n");
    let tampered = dir.join("tampered.journal");
    std::fs::write(&tampered, raw).unwrap();
    assert!(handlemux::rollout::journal::RolloutJournal::open(&tampered).is_err());
}

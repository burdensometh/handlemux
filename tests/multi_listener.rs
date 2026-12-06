#![cfg(target_os = "linux")]

//! End-to-end library checks for multiple loopback listeners sharing one
//! monotonic generation/sequence space and the FD/cookie alias guards.

use handlemux::identity::registry::{IdentityRegistry, RegistryState};
use handlemux::identity::{AddressFamily, ConnectionId, SharedIdentityAllocator};
use handlemux::listener::{socket_cookie, ListenerSet};
use handlemux::receipt::{ReceiptKind, ReceiptLog};
use handlemux::verify::replay::ReplayState;
use handlemux::verify::verify_receipts;
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn dual_addresses() -> Vec<SocketAddr> {
    vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
    ]
}

fn unique_receipt_dir(label: &str) -> std::path::PathBuf {
    let tag = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "hmx-{label}-{}-{tag}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn dual_stack_listeners_share_sequence_cookie_and_family() {
    let sequence = SharedIdentityAllocator::new(0x0D4A_0000_0000_0001, 1).unwrap();
    let set = ListenerSet::bind_shared(sequence.clone(), &dual_addresses()).unwrap();
    assert_eq!(set.endpoints().len(), 2);
    assert_eq!(set.endpoints()[0].family, AddressFamily::Ipv4);
    assert_eq!(set.endpoints()[1].family, AddressFamily::Ipv6);
    let v4_address = set.endpoints()[0].address;
    let v6_address = set.endpoints()[1].address;

    let pump = set.spawn_accept_pump().unwrap();

    let client4 = thread::spawn(move || TcpStream::connect(v4_address).unwrap());
    let conn4 = pump
        .recv_timeout(Duration::from_secs(10))
        .unwrap()
        .expect("IPv4 connection accepted");
    client4.join().unwrap();

    assert_eq!(conn4.endpoints.family, AddressFamily::Ipv4);
    assert!(conn4.endpoints.local.ip().is_ipv4());
    assert!(conn4.endpoints.peer.ip().is_ipv4());
    assert_eq!(conn4.id.accept_generation, 1);
    assert_eq!(conn4.id.sequence, 1);
    assert_ne!(conn4.id.socket_cookie, 0);
    assert_eq!(
        socket_cookie(&conn4.stream, &conn4.endpoints).unwrap(),
        conn4.id.socket_cookie,
        "identity cookie must equal the live SO_COOKIE"
    );

    let client6 = thread::spawn(move || TcpStream::connect(v6_address).unwrap());
    let conn6 = pump
        .recv_timeout(Duration::from_secs(10))
        .unwrap()
        .expect("IPv6 connection accepted");
    client6.join().unwrap();

    assert_eq!(conn6.endpoints.family, AddressFamily::Ipv6);
    assert!(conn6.endpoints.local.ip().is_ipv6());
    assert!(conn6.endpoints.peer.ip().is_ipv6());
    assert_eq!(conn6.id.accept_generation, 1);
    // The second listener draws from the SAME sequence counter.
    assert_eq!(conn6.id.sequence, 2);
    assert_ne!(conn6.id.socket_cookie, conn4.id.socket_cookie);
    assert_eq!(
        socket_cookie(&conn6.stream, &conn6.endpoints).unwrap(),
        conn6.id.socket_cookie
    );
    assert_eq!(sequence.cursor().next_sequence, 3);

    let now = Instant::now();
    set.register_connection(&conn4, now).unwrap();
    set.register_connection(&conn6, now).unwrap();
    let registry = set.registry();
    let guard = registry.lock().unwrap_or_else(|p| p.into_inner());
    guard.check_invariants().unwrap();
    assert_eq!(guard.active_in_generation(1), 2);
    assert_eq!(
        guard.by_cookie(conn4.id.socket_cookie).unwrap().id,
        conn4.id
    );
    assert_eq!(
        guard.by_cookie(conn6.id.socket_cookie).unwrap().id,
        conn6.id
    );
}

#[test]
fn concurrent_dual_family_arrivals_at_generation_boundary_have_no_duplicates() {
    let sequence = SharedIdentityAllocator::new(0x0D4A_0000_0000_0002, 1).unwrap();
    let set = ListenerSet::bind_shared(sequence.clone(), &dual_addresses()).unwrap();
    let addresses: Vec<SocketAddr> = set.endpoints().iter().map(|e| e.address).collect();
    let pump = set.spawn_accept_pump().unwrap();

    // Run one concurrent wave of `wave` clients split evenly across families.
    // Every connection is collected before the caller advances the generation,
    // so each wave's generation assignment is deterministic while the accepts
    // themselves race across the two listener threads.
    let run_wave = |wave: usize,
                    count: usize,
                    barrier: Arc<Barrier>|
     -> Vec<handlemux::listener::AcceptedConnection> {
        let mut threads = Vec::with_capacity(count);
        for index in 0..count {
            let address = addresses[(wave + index) % 2];
            let barrier = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                barrier.wait();
                // Connect and immediately close; the handshake is complete in
                // the kernel and the acceptor still captures the socket cookie.
                let stream = TcpStream::connect(address).unwrap();
                drop(stream);
            }));
        }
        barrier.wait();
        let mut connections = Vec::with_capacity(count);
        let deadline = Instant::now() + Duration::from_secs(30);
        while connections.len() < count {
            let remaining = deadline.saturating_duration_since(Instant::now());
            connections.push(
                pump.recv_timeout(remaining)
                    .unwrap()
                    .expect("all wave connections accepted"),
            );
        }
        for handle in threads {
            handle.join().unwrap();
        }
        connections
    };

    // Wave 1: 24 concurrent arrivals, all in generation 1.
    let barrier1 = Arc::new(Barrier::new(24 + 1));
    let wave1 = run_wave(0, 24, barrier1);
    assert!(wave1.iter().all(|c| c.id.accept_generation == 1));
    let mut seq1: Vec<u64> = wave1.iter().map(|c| c.id.sequence).collect();
    seq1.sort_unstable();
    assert_eq!(seq1, (1..=24u64).collect::<Vec<_>>());
    assert_eq!(
        wave1
            .iter()
            .filter(|c| c.endpoints.family == AddressFamily::Ipv4)
            .count(),
        12
    );
    assert_eq!(
        wave1
            .iter()
            .filter(|c| c.endpoints.family == AddressFamily::Ipv6)
            .count(),
        12
    );

    // Clean generation switch: the shared handle advances once; the next wave
    // must be tagged generation 2 with sequences restarting at one but the
    // (generation, sequence) pairs remain globally unique.
    sequence.advance_generation(2).unwrap();

    let barrier2 = Arc::new(Barrier::new(24 + 1));
    let wave2 = run_wave(1, 24, barrier2);
    assert!(wave2.iter().all(|c| c.id.accept_generation == 2));
    let mut seq2: Vec<u64> = wave2.iter().map(|c| c.id.sequence).collect();
    seq2.sort_unstable();
    assert_eq!(seq2, (1..=24u64).collect::<Vec<_>>());

    // Chaos wave: a large concurrent arrival while a switcher advances through
    // several generations with no barrier coordination.  The invariants that
    // must hold regardless of where each allocation lands are uniqueness and
    // per-generation contiguity.
    let chaos_count = 64;
    let barrier3 = Arc::new(Barrier::new(chaos_count + 1));
    let switcher = {
        let sequence = sequence.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(2));
            for generation in 3..=8u64 {
                let _ = sequence.advance_generation(generation);
                thread::sleep(Duration::from_millis(1));
            }
        })
    };
    let wave3 = run_wave(0, chaos_count, barrier3);
    switcher.join().unwrap();

    let mut connections = wave1;
    connections.extend(wave2);
    connections.extend(wave3);
    let ids: Vec<ConnectionId> = connections.iter().map(|c| c.id).collect();

    // No repeated full identity and no repeated (generation, sequence) number.
    let full_ids: HashSet<ConnectionId> = ids.iter().copied().collect();
    assert_eq!(
        full_ids.len(),
        connections.len(),
        "duplicate ConnectionId assigned"
    );
    let pairs: HashSet<(u64, u64)> = ids
        .iter()
        .map(|id| (id.accept_generation, id.sequence))
        .collect();
    assert_eq!(
        pairs.len(),
        connections.len(),
        "duplicate generation/sequence at boundary"
    );

    // Sequences within each generation are contiguous from 1 (the shared lock
    // makes the reset-on-advance and the allocations serializable).
    let mut per_generation: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for id in &ids {
        per_generation
            .entry(id.accept_generation)
            .or_default()
            .push(id.sequence);
    }
    assert!(per_generation.contains_key(&3) || per_generation.len() > 2);
    for (generation, mut sequences) in per_generation {
        sequences.sort_unstable();
        let expected: Vec<u64> = (1..=sequences.len() as u64).collect();
        assert_eq!(
            sequences, expected,
            "generation {generation} has a gap or duplicate sequence"
        );
    }

    // Every identity is still bound to its own kernel cookie and family.
    let mut cookies = HashSet::new();
    for connection in &connections {
        assert_ne!(connection.id.socket_cookie, 0);
        assert!(cookies.insert(connection.id.socket_cookie), "cookie reused");
        assert_eq!(
            socket_cookie(&connection.stream, &connection.endpoints).unwrap(),
            connection.id.socket_cookie
        );
        match connection.endpoints.family {
            AddressFamily::Ipv4 => assert!(connection.endpoints.local.ip().is_ipv4()),
            AddressFamily::Ipv6 => assert!(connection.endpoints.local.ip().is_ipv6()),
        }
    }

    // The shared registry accepts every identity and keeps its indexes coherent.
    let now = Instant::now();
    for connection in &connections {
        set.register_connection(connection, now).unwrap();
    }
    let registry = set.registry();
    let guard = registry.lock().unwrap_or_else(|p| p.into_inner());
    guard.check_invariants().unwrap();
    let total: usize = (1..=8).map(|g| guard.active_in_generation(g)).sum();
    assert_eq!(total, connections.len());
}

#[test]
fn old_receipt_identity_survives_numeric_fd_reuse() {
    let sequence = SharedIdentityAllocator::new(0x0D4A_0000_0000_0003, 1).unwrap();
    let set = ListenerSet::bind_shared(
        sequence,
        &[SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
    )
    .unwrap();
    let address = set.endpoints()[0].address;

    // --- Old connection A: real socket, real cookie, real numeric FD. ---
    let client_a = TcpStream::connect(address).unwrap();
    let conn_a = set.accept_on(0).unwrap();
    let fd_a = conn_a.raw_fd();
    let id_a = conn_a.id;
    assert_ne!(id_a.socket_cookie, 0);
    let now = Instant::now();
    set.register_connection(&conn_a, now).unwrap();

    let dir = unique_receipt_dir("fd-reuse");
    let receipt_path = dir.join("receipts.v2");
    let mut log = ReceiptLog::open(&receipt_path).unwrap();
    log.append(
        ReceiptKind::Accepted,
        id_a,
        0,
        "",
        0,
        conn_a.endpoints.canonical(),
    )
    .unwrap();
    log.append(ReceiptKind::Offered, id_a, 1, "worker-1", 0, "ack=01")
        .unwrap();
    log.append(ReceiptKind::Claimed, id_a, 1, "worker-1", 0, "ok")
        .unwrap();
    log.append(ReceiptKind::Delivered, id_a, 1, "worker-1", 7, "frames=1")
        .unwrap();
    log.append(ReceiptKind::Closed, id_a, 1, "worker-1", 7, "done")
        .unwrap();

    // Lifecycle closes: registry releases the FD/cookie indexes; the parent
    // descriptor and the client side are dropped, recycling the numeric FD.
    set.close_connection(id_a, now).unwrap();
    drop(conn_a);
    drop(client_a);

    // --- New connection B on the same listener.  Try to observe the kernel
    // reusing the exact numeric FD; the bookkeeping guarantee below does not
    // depend on scheduler luck. ---
    let mut observed_reuse = false;
    let mut extra_clients = Vec::new();
    for _ in 0..64 {
        let client = TcpStream::connect(address).unwrap();
        let conn = set.accept_on(0).unwrap();
        if conn.raw_fd() == fd_a {
            observed_reuse = true;
            // Register the genuinely reused descriptor under the new identity.
            let id_b = conn.id;
            assert_ne!(id_b, id_a);
            assert_ne!(id_b.socket_cookie, id_a.socket_cookie);
            set.register_connection(&conn, Instant::now()).unwrap();

            // New receipts for B, appended to the same log (full lifecycle
            // so the strict replay model accepts them).
            log.append(
                ReceiptKind::Accepted,
                id_b,
                0,
                "",
                0,
                conn.endpoints.canonical(),
            )
            .unwrap();
            log.append(ReceiptKind::Offered, id_b, 1, "worker-1", 0, "ack=02")
                .unwrap();
            log.append(ReceiptKind::Claimed, id_b, 1, "worker-1", 0, "ok")
                .unwrap();
            log.append(ReceiptKind::Closed, id_b, 1, "worker-1", 3, "done")
                .unwrap();
            extra_clients.push(client);
            break;
        }
        // Not the recycled number yet: close both sides and retry.
        drop(conn);
        drop(client);
    }

    // Deterministic bookkeeping scenario: the numeric FD `fd_a` is now bound
    // to a brand-new identity (as kernel reuse would produce).  The registry
    // must map the FD to the new id while retaining the old terminal entry.
    let id_new = ConnectionId::new(2, 1, 99, 0xC0FFEE).unwrap();
    {
        let mut registry = IdentityRegistry::default();
        let endpoints_a = handlemux::identity::EndpointFingerprint::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2),
        )
        .unwrap();
        let endpoints_new = handlemux::identity::EndpointFingerprint::new(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4),
        )
        .unwrap();
        registry
            .register(id_a, endpoints_a.clone(), fd_a, now)
            .unwrap();
        registry.close(id_a, now).unwrap();
        registry.register(id_new, endpoints_new, fd_a, now).unwrap();

        assert_eq!(registry.by_fd(fd_a).unwrap().id, id_new);
        assert_eq!(registry.by_cookie(0xC0FFEE).unwrap().id, id_new);
        let old_entry = registry.entry(id_a).unwrap();
        assert_eq!(old_entry.state, RegistryState::Closed);
        assert_eq!(old_entry.numeric_fd, fd_a);
        assert_eq!(old_entry.id.socket_cookie, id_a.socket_cookie);
        registry.check_invariants().unwrap();
    }

    // The persisted receipts still parse and verify cleanly, and replay keys
    // every event by the full ConnectionId: the old receipt can never be
    // reinterpreted as the reused-FD connection.
    let receipts = ReceiptLog::open(&receipt_path).unwrap().read().unwrap();
    let report = verify_receipts(&receipts);
    assert!(
        report.is_clean(),
        "receipt verification findings: {:?}",
        report.findings
    );
    let replay = ReplayState::replay(&receipts).unwrap();
    assert!(replay.connections.contains_key(&id_a));
    assert!(replay.connections[&id_a].terminal);
    assert_eq!(
        replay.connections[&id_a].owner,
        Some(("worker-1".to_owned(), 1))
    );

    let old_lines: Vec<_> = receipts.iter().filter(|r| r.connection == id_a).collect();
    assert_eq!(old_lines.len(), 5);
    for receipt in &old_lines {
        // The receipt's identity is the cookie-bearing original, not an FD.
        assert_eq!(receipt.connection.socket_cookie, id_a.socket_cookie);
        assert_ne!(receipt.connection, id_new);
    }

    // Whatever the kernel did with FD recycling, the two real identities are
    // distinct and both carry their own cookies.
    if observed_reuse {
        // The real reused-FD connection was registered above; the shared set
        // registry now maps fd_a to it (or to the retry winner).
        let registry = set.registry();
        let guard = registry.lock().unwrap_or_else(|p| p.into_inner());
        guard.check_invariants().unwrap();
    }
    drop(extra_clients);
}

#[test]
fn single_listener_api_remains_fully_usable() {
    // The original construction path (private IdentityAllocator per
    // listener) and the blocking accept flow must keep working unchanged.
    let private = handlemux::identity::IdentityAllocator::new(42, 3).unwrap();
    let mut listener = handlemux::listener::LoopbackListener::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        private,
    )
    .unwrap();
    let address = listener.local_addr().unwrap();
    assert_eq!(listener.family(), AddressFamily::Ipv4);
    let client = thread::spawn(move || TcpStream::connect(address).unwrap());
    let accepted = listener.accept().unwrap();
    client.join().unwrap();
    assert_eq!(accepted.id.accept_generation, 3);
    assert_eq!(accepted.id.sequence, 1);
    assert_eq!(accepted.endpoints.family, AddressFamily::Ipv4);
}

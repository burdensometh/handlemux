#![cfg(target_os = "linux")]

//! Spawns the real `handlemuxd`/`handlemux-worker` binaries and drives both
//! loopback families through the full SCM_RIGHTS handoff and receipt path.

use handlemux::receipt::{ReceiptKind, ReceiptLog};
use handlemux::verify::verify_receipts;
use handlemux::worker::Frame;
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn cargo_bin(name: &str) -> PathBuf {
    match name {
        "handlemuxd" => PathBuf::from(env!("CARGO_BIN_EXE_handlemuxd")),
        "handlemux-worker" => PathBuf::from(env!("CARGO_BIN_EXE_handlemux-worker")),
        "handlemuxctl" => PathBuf::from(env!("CARGO_BIN_EXE_handlemuxctl")),
        other => panic!("unknown binary {other}"),
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let tag = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("hmx-daemon-{label}-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Connect to `address` (`127.0.0.1:PORT` or `[::1]:PORT`), send a framed
/// payload in tiny fragments like examples/demo.py, half-close and verify the
/// echoed frame byte-for-byte.
fn echo_probe(address: &str, payload: &[u8]) {
    let (host, port) = address.rsplit_once(':').expect("host:port");
    let host = host
        .strip_prefix('[')
        .unwrap_or(host)
        .strip_suffix(']')
        .unwrap_or(host);
    let port: u16 = port.parse().unwrap();
    let mut stream = TcpStream::connect((host, port)).expect("connect to daemon listener");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let frame = Frame {
        sequence: 1,
        payload: payload.to_vec(),
    }
    .encode()
    .unwrap();
    for chunk in frame.chunks(3) {
        stream.write_all(chunk).unwrap();
    }
    stream.flush().unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut echoed = Vec::with_capacity(frame.len());
    stream.read_to_end(&mut echoed).unwrap();
    assert_eq!(echoed, frame, "echo mismatch for {address}");
}

/// Spawn the daemon, collect READY lines until `expected_ready` are seen, and
/// return the parsed addresses plus the child handle and log directory.
fn spawn_daemon(
    args: &[&str],
    expected_ready: usize,
) -> (std::process::Child, Vec<String>, PathBuf) {
    let dir = temp_dir("e2e");
    let receipts = dir.join("receipts.v2");
    let mut command = Command::new(cargo_bin("handlemuxd"));
    command
        .args(args)
        .arg("--receipts")
        .arg(&receipts)
        .env("HANDLEMUX_WORKER_BIN", cargo_bin("handlemux-worker"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn handlemuxd");
    let stdout = child.stdout.take().expect("daemon stdout piped");
    let lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let reader_lines = Arc::clone(&lines);
    thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            match line {
                Ok(line) => reader_lines
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(line),
                Err(_) => break,
            }
        }
    });

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let ready: Vec<String> = lines
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|line| line.starts_with("READY\t"))
            .cloned()
            .collect();
        if ready.len() >= expected_ready {
            let addresses: Vec<String> = ready
                .iter()
                .map(|line| {
                    line.split('\t')
                        .nth(1)
                        .expect("READY has address")
                        .to_owned()
                })
                .collect();
            return (child, addresses, dir);
        }
        if Instant::now() >= deadline {
            let stderr = child.stderr.take();
            let mut stderr_text = String::new();
            if let Some(mut stderr) = stderr {
                let _ = stderr.read_to_string(&mut stderr_text);
            }
            let all = lines.lock().unwrap_or_else(|p| p.into_inner()).clone();
            child.kill().ok();
            let _ = child.wait();
            panic!("timed out waiting for {expected_ready} READY lines\nlines={all:?}\nstderr={stderr_text}");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_exit(child: &mut std::process::Child, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                assert!(status.success(), "{label} exited with {status}");
                return;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    child.kill().ok();
                    let _ = child.wait();
                    let mut stderr = String::new();
                    if let Some(mut err) = child.stderr.take() {
                        let _ = err.read_to_string(&mut stderr);
                    }
                    panic!("{label} did not exit in time; stderr={stderr}");
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(error) => panic!("wait {label}: {error}"),
        }
    }
}

fn assert_receipts_clean(
    dir: &PathBuf,
    expected_connections: usize,
) -> Vec<handlemux::receipt::Receipt> {
    let path = dir.join("receipts.v2");
    let receipts = ReceiptLog::open(&path)
        .expect("open receipt log")
        .read()
        .expect("read receipts");
    let report = verify_receipts(&receipts);
    assert!(
        report.is_clean(),
        "receipt findings: {:#?}",
        report.findings
    );
    let accepted: Vec<_> = receipts
        .iter()
        .filter(|r| r.kind == ReceiptKind::Accepted)
        .collect();
    assert_eq!(accepted.len(), expected_connections);

    // handlemuxctl verify must agree with the library checker.
    let output = Command::new(cargo_bin("handlemuxctl"))
        .arg("verify")
        .arg(&path)
        .output()
        .expect("run handlemuxctl");
    assert!(
        output.status.success(),
        "handlemuxctl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(&format!("connections={expected_connections}"))
            && stdout.contains("findings=0"),
        "unexpected ctl output: {stdout}"
    );
    receipts
}

#[test]
fn daemon_serves_ipv4_and_ipv6_with_shared_sequence() {
    let (mut child, addresses, dir) = spawn_daemon(&["--dual", "--max-connections", "2"], 2);
    assert_eq!(addresses.len(), 2, "READY lines: {addresses:?}");
    let v4 = addresses
        .iter()
        .find(|address| address.contains("127.0.0.1:"))
        .expect("IPv4 READY address");
    let v6 = addresses
        .iter()
        .find(|address| address.contains("[::1]:"))
        .expect("IPv6 READY address");

    // Drive both families concurrently; the daemon's accept pump captures
    // both while the serial handoff loop processes them in arrival order.
    let v4_addr = v4.clone();
    let v6_addr = v6.clone();
    let probe4 = thread::spawn(move || echo_probe(&v4_addr, b"dual-stack-ipv4-proof"));
    let probe6 = thread::spawn(move || echo_probe(&v6_addr, b"dual-stack-ipv6-proof"));
    probe4.join().unwrap();
    probe6.join().unwrap();

    wait_for_exit(&mut child, "dual-stack handlemuxd");

    let receipts = assert_receipts_clean(&dir, 2);
    let accepted: Vec<_> = receipts
        .iter()
        .filter(|r| r.kind == ReceiptKind::Accepted)
        .collect();
    assert!(accepted
        .iter()
        .any(|r| r.detail.contains("family=ipv4") && r.detail.contains("127.0.0.1")));
    assert!(accepted
        .iter()
        .any(|r| r.detail.contains("family=ipv6") && r.detail.contains("[::1]")));

    // Shared sequence space: both identities share generation 1 and own the
    // distinct sequence numbers 1 and 2 regardless of family/arrival order.
    let ids: HashSet<_> = accepted.iter().map(|r| r.connection).collect();
    assert_eq!(ids.len(), 2);
    let mut sequences: Vec<u64> = ids.iter().map(|id| id.sequence).collect();
    sequences.sort_unstable();
    assert_eq!(sequences, vec![1, 2]);
    assert!(ids.iter().all(|id| id.accept_generation == 1));
    assert!(ids.iter().all(|id| id.socket_cookie != 0));

    // Every connection has the complete lifecycle through Closed.
    for id in &ids {
        let kinds: Vec<ReceiptKind> = receipts
            .iter()
            .filter(|r| &r.connection == id)
            .map(|r| r.kind)
            .collect();
        for required in [
            ReceiptKind::Accepted,
            ReceiptKind::Offered,
            ReceiptKind::Claimed,
            ReceiptKind::Delivered,
            ReceiptKind::Closed,
        ] {
            assert!(
                kinds.contains(&required),
                "{id} missing {required:?}: {kinds:?}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn legacy_single_listener_cli_flow_still_works() {
    // The documented invocation shape: bare --listen port (0 = ephemeral),
    // one connection, default receipt path overridden to a temp file.
    let (mut child, addresses, dir) = spawn_daemon(&["--listen", "0", "--max-connections", "1"], 1);
    assert_eq!(addresses.len(), 1);
    let address = &addresses[0];
    assert!(
        address.contains("127.0.0.1:"),
        "legacy default must stay IPv4: {address}"
    );

    let payload = b"legacy-single-listener-proof";
    echo_probe(address, payload);
    wait_for_exit(&mut child, "legacy handlemuxd");

    let receipts = assert_receipts_clean(&dir, 1);
    let accepted = receipts
        .iter()
        .find(|r| r.kind == ReceiptKind::Accepted)
        .unwrap();
    assert_eq!(accepted.connection.accept_generation, 1);
    assert_eq!(accepted.connection.sequence, 1);
    assert!(accepted.detail.contains("127.0.0.1"));
    let closed = receipts
        .iter()
        .find(|r| r.kind == ReceiptKind::Closed)
        .unwrap();
    // The worker counts frame payload bytes only (20-byte frame headers excluded).
    assert_eq!(closed.delivered_bytes, payload.len() as u64);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn equals_form_and_dual_selector_default_to_one_per_family() {
    // `--listen=dual` exercises inline `--flag=value` parsing and the `dual`
    // spec selector; omitting --max-connections defaults to one connection
    // per configured listener (two total), so both families must be served.
    let (mut child, addresses, dir) = spawn_daemon(&["--listen=dual"], 2);
    assert_eq!(addresses.len(), 2);
    let v4 = addresses
        .iter()
        .find(|a| a.starts_with("127.0.0.1:"))
        .unwrap()
        .clone();
    let v6 = addresses
        .iter()
        .find(|a| a.starts_with("[::1]:"))
        .unwrap()
        .clone();
    echo_probe(&v4, b"equals-form-v4");
    echo_probe(&v6, b"equals-form-v6");
    wait_for_exit(&mut child, "equals-form handlemuxd");
    let receipts = assert_receipts_clean(&dir, 2);
    assert_eq!(
        receipts
            .iter()
            .filter(|r| r.kind == ReceiptKind::Accepted)
            .count(),
        2
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn repeated_listen_flags_bind_each_family() {
    // Explicit repeated --listen specs with a bare port for v4 and a bracketed
    // address for v6 on fixed ephemeral-style port 0.
    let (mut child, addresses, dir) = spawn_daemon(
        &[
            "--listen",
            "127.0.0.1:0",
            "--listen",
            "[::1]:0",
            "--max-connections",
            "2",
        ],
        2,
    );
    assert_eq!(addresses.len(), 2);
    let v4 = addresses
        .iter()
        .find(|a| a.starts_with("127.0.0.1:"))
        .unwrap()
        .clone();
    let v6 = addresses
        .iter()
        .find(|a| a.starts_with("[::1]:"))
        .unwrap()
        .clone();
    echo_probe(&v4, b"repeated-v4");
    echo_probe(&v6, b"repeated-v6");
    wait_for_exit(&mut child, "repeated-listen handlemuxd");
    let receipts = assert_receipts_clean(&dir, 2);
    assert_eq!(
        receipts
            .iter()
            .filter(|r| r.kind == ReceiptKind::Accepted)
            .count(),
        2
    );
    let _ = std::fs::remove_dir_all(&dir);
}

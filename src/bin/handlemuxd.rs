use handlemux::generation::GenerationManager;
use handlemux::handoff::coordinator::ClaimCoordinator;
use handlemux::handoff::{send_descriptor, LeaseBook};
use handlemux::identity::IdentityAllocator;
use handlemux::journal::{IntentRecord, PublishJournal};
use handlemux::listener::LoopbackListener;
use handlemux::proof::ClaimProof;
use handlemux::receipt::{ReceiptKind, ReceiptLog};
use handlemux::{Error, Result};
use std::env;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::process::CommandExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FaultPoint {
    RecoverOnly,
    AfterIntent,
    AfterIntentReceipt,
    AfterSend,
    AfterClaimReceipt,
    AfterClaimMarker,
}

impl FaultPoint {
    fn from_env() -> Option<Self> {
        let value = env::var("HANDLEMUX_FAULT").ok()?;
        match value.as_str() {
            "recover-only" => Some(Self::RecoverOnly),
            "after-intent" => Some(Self::AfterIntent),
            "after-intent-receipt" => Some(Self::AfterIntentReceipt),
            "after-send" => Some(Self::AfterSend),
            "after-claim-receipt" => Some(Self::AfterClaimReceipt),
            "after-claim-marker" => Some(Self::AfterClaimMarker),
            _ => None,
        }
    }

}

fn trip(fault: Option<FaultPoint>, point: FaultPoint) {
    if fault == Some(point) && point != FaultPoint::RecoverOnly {
        // Exit without unwinding: no destructors run, so nothing further can
        // be flushed, which is what a real crash would leave behind.
        std::process::exit(97);
    }
}

fn parse_arg(name: &str, default: Option<&str>) -> Result<String> {
    let mut args = env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        if arg == name {
            return args
                .next()
                .ok_or_else(|| Error::Invariant(format!("missing value for {name}")));
        }
        // Skip the value of any other known option so an earlier flag never
        // consumes a later flag's name.
        if matches!(
            arg.as_str(),
            "--listen" | "--receipts" | "--max-connections" | "--recover-only"
        ) {
            if arg != "--recover-only" {
                args.next();
            }
        }
    }
    default
        .map(ToOwned::to_owned)
        .ok_or_else(|| Error::Invariant(format!("missing required {name}")))
}

fn worker_binary() -> Result<PathBuf> {
    if let Ok(path) = env::var("HANDLEMUX_WORKER_BIN") {
        return Ok(path.into());
    }
    let current = env::current_exe()?;
    let name = if cfg!(windows) {
        "handlemux-worker.exe"
    } else {
        "handlemux-worker"
    };
    Ok(current.with_file_name(name))
}

fn spawn_worker(name: &str) -> Result<(Child, UnixStream)> {
    let (parent, child) = UnixStream::pair()?;
    let fd = child.into_raw_fd();
    let mut command = Command::new(worker_binary()?);
    command
        .arg(name)
        .arg(fd.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(move || {
            const F_SETFD: i32 = 2;
            extern "C" {
                fn fcntl(fd: i32, command: i32, argument: i32) -> i32;
            }
            if fcntl(fd, F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let process = command.spawn()?;
    // The exec'd worker inherited this descriptor after pre_exec cleared
    // CLOEXEC. The coordinator must release its duplicate or the worker will
    // never observe EOF when the other control endpoint closes.
    unsafe { drop(UnixStream::from_raw_fd(fd)) };
    Ok((process, parent))
}

fn run() -> Result<()> {
    let listen_port: u16 = parse_arg("--listen", Some("0"))?
        .parse()
        .map_err(|_| Error::Invariant("invalid --listen port".into()))?;
    let receipt_path = PathBuf::from(parse_arg("--receipts", Some("var/receipts.v2"))?);
    let max_connections: usize = parse_arg("--max-connections", Some("1"))?
        .parse()
        .map_err(|_| Error::Invariant("invalid --max-connections".into()))?;
    if max_connections == 0 {
        return Err(Error::Invariant("--max-connections must be positive".into()));
    }
    // Fault-injection seam used only by the crash/restart tests.  Values name
    // a publish write point; reaching it exits immediately, simulating a
    // process death between the two durable phases.
    let fault = FaultPoint::from_env();
    if fault == Some(FaultPoint::RecoverOnly) {
        let mut receipts = ReceiptLog::open(&receipt_path)?;
        let mut journal = PublishJournal::beside(&receipt_path)?;
        let existing = receipts.read()?;
        let recovery = journal.recover(&existing)?.clone();
        let mut coordinator = ClaimCoordinator::recover_from(&recovery)?;
        resume_pending_receipts(&mut coordinator, &mut receipts)?;
        let (pending, missing, settled) = recovery.counts();
        println!(
            "RECOVERED\tpending={pending}\tmissing={missing}\tsettled={settled}\trepaired={}",
            recovery.repaired_prefix
        );
        for entry in recovery.entries.values() {
            println!(
                "RECOVER-ENTRY\t{}\t{:?}\t{}\t{}",
                entry.intent.connection,
                entry.state,
                entry.intent.proof.worker,
                entry.intent.proof.lease_epoch
            );
        }
        coordinator.check_invariants()?;
        return Ok(());
    }
    let allocator = IdentityAllocator::for_process(1)?;
    let mut listener = LoopbackListener::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen_port),
        allocator,
    )?;
    let address = listener.local_addr()?;
    let worker_name = "worker-1";
    let (mut child, control) = spawn_worker(worker_name)?;
    let mut control_reader = BufReader::new(control.try_clone()?);
    let mut generations = GenerationManager::new(1, worker_name)?;
    let mut leases = LeaseBook::default();
    let mut receipts = ReceiptLog::open(&receipt_path)?;
    let mut journal = PublishJournal::beside(&receipt_path)?;
    let existing = receipts.read()?;
    let recovery = journal.recover(&existing)?.clone();
    let mut coordinator = ClaimCoordinator::recover_from(&recovery)?;
    resume_pending_receipts(&mut coordinator, &mut receipts)?;
    println!(
        "READY\t{address}\t{}\trecovered={}",
        child.id(),
        recovery.entries.len()
    );
    for index in 0..max_connections {
        let accepted = listener.accept()?;
        accepted.set_io_timeout(Duration::from_secs(10))?;
        receipts.append(
            ReceiptKind::Accepted,
            accepted.id,
            0,
            "",
            0,
            accepted.endpoints.canonical(),
        )?;
        let prepared = coordinator.prepare_offer(
            accepted.id,
            worker_name,
            0,
            Duration::from_secs(5),
            accepted.id.digest() ^ (index as u64 + 1),
        )?;
        let envelope = prepared.envelope.clone();
        receipts.append(
            ReceiptKind::Offered,
            accepted.id,
            envelope.lease_epoch,
            worker_name,
            prepared.proof.delivered_watermark,
            format!("ack={:016x}", prepared.proof.ack_token),
        )?;
        // Durable intent before the descriptor leaves this process.  If the
        // daemon dies after this point, recovery treats the worker as a
        // possible owner and refuses to re-offer the connection.
        let intent = IntentRecord::new(accepted.id.socket_cookie, prepared.proof.clone())?;
        journal.record_intent(&intent)?;
        trip(fault, FaultPoint::AfterIntent);
        receipts.append(
            ReceiptKind::ClaimIntent,
            accepted.id,
            envelope.lease_epoch,
            worker_name,
            prepared.proof.delivered_watermark,
            prepared.proof.detail(),
        )?;
        trip(fault, FaultPoint::AfterIntentReceipt);
        send_descriptor(control.as_raw_fd(), accepted.raw_fd(), &envelope)?;
        trip(fault, FaultPoint::AfterSend);
        let mut ack = String::new();
        control_reader.read_line(&mut ack)?;
        let fields: Vec<_> = ack.trim_end().split('\t').collect();
        if fields.len() != 5 || fields[0] != "ACK" {
            return Err(Error::InvalidEnvelope(format!("bad worker ack {ack:?}")));
        }
        let ack_connection = fields[1].parse()?;
        let ack_epoch = fields[2]
            .parse()
            .map_err(|_| Error::InvalidEnvelope("invalid ack epoch".into()))?;
        let ack_token = u64::from_str_radix(fields[4], 16)
            .map_err(|_| Error::InvalidEnvelope("invalid ack token".into()))?;
        let disposition = coordinator.acknowledge(
            ack_connection,
            ack_epoch,
            fields[3],
            ack_token,
            std::time::Instant::now(),
        )?;
        if disposition != handlemux::handoff::coordinator::AckDisposition::Committed {
            return Err(Error::Invariant(format!(
                "worker ACK for {ack_connection} was not committed: {disposition:?}"
            )));
        }
        // Commit phase: the claim marker is the durable proof that the worker
        // ACK validated, so it is written first.  The `claimed` receipt is
        // then appended; if the crash lands between them, recovery finds the
        // marker, treats the worker as a real owner, and resumes the receipt.
        journal.record_claim(&prepared.proof)?;
        trip(fault, FaultPoint::AfterClaimMarker);
        receipts.append(
            ReceiptKind::Claimed,
            accepted.id,
            envelope.lease_epoch,
            worker_name,
            prepared.proof.delivered_watermark,
            prepared.proof.detail(),
        )?;
        trip(fault, FaultPoint::AfterClaimReceipt);
        generations.record_claim(
            accepted.id.accept_generation,
            worker_name,
            accepted.id.to_string(),
            std::time::Instant::now(),
        )?;
        let mut delivered = String::new();
        control_reader.read_line(&mut delivered)?;
        let fields: Vec<_> = delivered.trim_end().split('\t').collect();
        if fields.len() != 7 || fields[0] != "DELIVERED" {
            return Err(Error::Invariant(format!(
                "bad delivery report {delivered:?}"
            )));
        }
        let bytes = fields[5]
            .parse()
            .map_err(|_| Error::Invariant("invalid delivered byte count".into()))?;
        receipts.append(
            ReceiptKind::Delivered,
            accepted.id,
            envelope.lease_epoch,
            worker_name,
            bytes,
            format!("frames={} digest={}", fields[4], fields[6]),
        )?;
        receipts.append(
            ReceiptKind::Closed,
            accepted.id,
            envelope.lease_epoch,
            worker_name,
            bytes,
            "peer half-closed and worker flushed echo",
        )?;
        generations.record_close(accepted.id.accept_generation, &accepted.id.to_string())?;
        coordinator.finish(accepted.id)?;
        leases.finish(accepted.id);
        println!("CLOSED\t{}\t{}", accepted.id, bytes);
    }
    drop(control_reader);
    drop(control);
    let status = child.wait()?;
    if !status.success() {
        return Err(Error::Invariant(format!("worker exited with {status}")));
    }
    generations.check_invariants()?;
    coordinator.check_invariants()?;
    Ok(())
}

/// After a restart, append any `claimed` receipt the previous process managed
/// to publish but not to write.  The claim marker is already durable (that is
/// what identified the owner), and the proof supplies every receipt field, so
/// the appended receipt is byte-for-byte what the original would have written.
/// Resume appends at most one receipt per owner; a repeated run finds the
/// intent settled and appends nothing.
fn resume_pending_receipts(
    coordinator: &mut ClaimCoordinator,
    receipts: &mut ReceiptLog,
) -> Result<()> {
    let pending: Vec<ClaimProof> = coordinator.published_without_receipt().cloned().collect();
    for proof in pending {
        receipts.append(
            ReceiptKind::Claimed,
            proof.connection,
            proof.lease_epoch,
            proof.worker.clone(),
            proof.delivered_watermark,
            proof.detail(),
        )?;
        coordinator.mark_receipt_written(proof.connection)?;
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("handlemuxd: {error}");
        std::process::exit(1);
    }
}

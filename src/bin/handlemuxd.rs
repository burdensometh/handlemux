use handlemux::generation::GenerationManager;
use handlemux::handoff::{send_descriptor, LeaseBook};
use handlemux::identity::IdentityAllocator;
use handlemux::listener::LoopbackListener;
use handlemux::receipt::{ReceiptKind, ReceiptLog};
use handlemux::reconcile::{AcceptanceLedger, TerminalKind};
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

fn parse_arg(name: &str, default: Option<&str>) -> Result<String> {
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == name {
            return args
                .next()
                .ok_or_else(|| Error::Invariant(format!("missing value for {name}")));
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
    let allocator = IdentityAllocator::for_process(1)?;
    let mut listener = LoopbackListener::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listen_port),
        allocator,
    )?;
    let address = listener.local_addr()?;
    let worker_name = "worker-1";
    let (mut child, mut control) = spawn_worker(worker_name)?;
    let mut control_reader = BufReader::new(control.try_clone()?);
    let mut generations = GenerationManager::new(1, worker_name)?;
    let mut leases = LeaseBook::default();
    let mut receipts = ReceiptLog::open(receipt_path)?;
    let entry = address.to_string();
    let mut ledger = AcceptanceLedger::new();
    println!("READY\t{address}\t{}", child.id());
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
        ledger.record_accepted(&entry, accepted.id, std::time::Instant::now())?;
        let envelope = leases.offer(
            accepted.id,
            worker_name,
            0,
            Duration::from_secs(5),
            accepted.id.digest() ^ (index as u64 + 1),
        )?;
        receipts.append(
            ReceiptKind::Offered,
            accepted.id,
            envelope.lease_epoch,
            worker_name,
            0,
            format!("ack={:016x}", envelope.ack_token()),
        )?;
        send_descriptor(control.as_raw_fd(), accepted.raw_fd(), &envelope)?;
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
        leases.claim(ack_connection, ack_epoch, fields[3], ack_token)?;
        generations.record_claim(
            accepted.id.accept_generation,
            worker_name,
            accepted.id.to_string(),
            std::time::Instant::now(),
        )?;
        receipts.append(
            ReceiptKind::Claimed,
            accepted.id,
            envelope.lease_epoch,
            worker_name,
            0,
            "worker acknowledged descriptor identity",
        )?;
        ledger.record_handed_over(accepted.id, std::time::Instant::now())?;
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
        ledger.record_terminal(
            accepted.id,
            TerminalKind::Closed,
            "peer half-closed and worker flushed echo",
            std::time::Instant::now(),
        )?;
        generations.record_close(accepted.id.accept_generation, &accepted.id.to_string())?;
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
    ledger.check_invariants()?;
    let totals = ledger.counts();
    println!(
        "RECONCILED\t{entry}\taccepted={}\thanded_over={}\tclosed={}\trejected={}\tactive={}",
        totals.accepted,
        totals.handed_over,
        totals.closed,
        totals.rejected,
        totals.active()
    );
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("handlemuxd: {error}");
        std::process::exit(1);
    }
}

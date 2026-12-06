use handlemux::generation::GenerationManager;
use handlemux::handoff::{send_descriptor, LeaseBook};
use handlemux::identity::SharedIdentityAllocator;
use handlemux::listener::ListenerSet;
use handlemux::receipt::{ReceiptKind, ReceiptLog};
use handlemux::{Error, Result};
use std::env;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug)]
struct DaemonArgs {
    receipt_path: PathBuf,
    /// `None` means "use the default": one connection for a single listener
    /// and one per configured listener for a multi-listener set.
    max_connections: Option<usize>,
    initial_generation: u64,
    /// Raw `--listen` values; each may be a bare port (IPv4 loopback), a full
    /// loopback `SocketAddr` (including `[::1]:PORT`), or the literal
    /// `dual`/`both`/`all` selector.  A value may also contain a
    /// comma-separated list of specs.
    listen_specs: Vec<String>,
    listen_v4: Option<String>,
    listen_v6: Option<String>,
    /// Bind both `127.0.0.1:0` and `[::1]:0`.
    dual_stack: bool,
}

impl Default for DaemonArgs {
    fn default() -> Self {
        Self {
            receipt_path: PathBuf::from("var/receipts.v2"),
            max_connections: None,
            initial_generation: 1,
            listen_specs: Vec::new(),
            listen_v4: None,
            listen_v6: None,
            dual_stack: false,
        }
    }
}

fn next_arg(name: &str, args: &mut impl Iterator<Item = String>) -> Result<String> {
    args.next()
        .ok_or_else(|| Error::Invariant(format!("missing value for {name}")))
}

/// Split a CLI token into `(option, optional inline value)` so both
/// `--listen 0` and `--listen=0` work.
fn split_option(token: &str) -> (&str, Option<&str>) {
    match token.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (token, None),
    }
}

fn value_or_next<'a>(
    name: &str,
    inline: Option<&'a str>,
    args: &mut impl Iterator<Item = String>,
) -> Result<String> {
    match inline {
        Some(value) if !value.is_empty() => Ok(value.to_owned()),
        _ => next_arg(name, args),
    }
}

fn print_usage() {
    eprintln!(
        "usage: handlemuxd [OPTIONS]\n\
         options:\n\
         \x20 --listen SPEC        listen spec (bare port => 127.0.0.1:PORT, SocketAddr,\n\
         \x20                      or dual/both/all); repeat for multiple listeners;\n\
         \x20                      comma-separated lists and --name=value are accepted\n\
         \x20 --listen-v4 PORT     bind 127.0.0.1:PORT (port 0 = ephemeral)\n\
         \x20 --listen-v6 PORT     bind [::1]:PORT (port 0 = ephemeral)\n\
         \x20 --dual               bind both 127.0.0.1:0 and [::1]:0\n\
         \x20 --max-connections N  total accepted connections across all listeners\n\
         \x20                      (default: 1 for one listener, one per listener)\n\
         \x20 --generation G       initial shared accept generation (default 1)\n\
         \x20 --receipts PATH      receipt log path (default var/receipts.v2)\n\
         \x20 -h, --help           show this help"
    );
}

fn parse_args() -> Result<DaemonArgs> {
    let mut args = env::args().skip(1);
    let mut parsed = DaemonArgs::default();
    while let Some(token) = args.next() {
        let (name, inline) = split_option(&token);
        match name {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "--receipts" => {
                parsed.receipt_path =
                    PathBuf::from(value_or_next("--receipts", inline, &mut args)?);
            }
            "--max-connections" => {
                let value = value_or_next("--max-connections", inline, &mut args)?;
                let count: usize = value
                    .parse()
                    .map_err(|_| Error::Invariant("invalid --max-connections".into()))?;
                if count == 0 {
                    return Err(Error::Invariant(
                        "--max-connections must be positive".into(),
                    ));
                }
                parsed.max_connections = Some(count);
            }
            "--generation" => {
                let value = value_or_next("--generation", inline, &mut args)?;
                let generation: u64 = value
                    .parse()
                    .map_err(|_| Error::Invariant("invalid --generation".into()))?;
                if generation == 0 {
                    return Err(Error::Invariant("--generation must be non-zero".into()));
                }
                parsed.initial_generation = generation;
            }
            "--listen" => {
                let value = value_or_next("--listen", inline, &mut args)?;
                for part in value.split(',') {
                    let part = part.trim();
                    if !part.is_empty() {
                        parsed.listen_specs.push(part.to_owned());
                    }
                }
            }
            "--listen-v4" | "--listen-ipv4" => {
                parsed.listen_v4 = Some(value_or_next("--listen-v4", inline, &mut args)?);
            }
            "--listen-v6" | "--listen-ipv6" => {
                parsed.listen_v6 = Some(value_or_next("--listen-v6", inline, &mut args)?);
            }
            "--dual" | "--dual-stack" | "--both" | "--ipv4-and-ipv6" => {
                parsed.dual_stack = true;
            }
            other => {
                return Err(Error::Invariant(format!(
                    "unknown argument {other:?} (try --help)"
                )));
            }
        }
    }
    Ok(parsed)
}

/// Add a loopback address to the resolved list, deduplicating exact specs.
fn push_loopback(addresses: &mut Vec<SocketAddr>, address: SocketAddr) -> Result<()> {
    if !address.ip().is_loopback() {
        return Err(Error::Unsupported(format!(
            "refusing non-loopback listener {address}"
        )));
    }
    if !addresses.contains(&address) {
        addresses.push(address);
    }
    Ok(())
}

/// Resolve CLI listen specifications to concrete loopback socket addresses.
///
/// A bare numeric spec is the historical `--listen PORT` form and means
/// `127.0.0.1:PORT`.  Full socket addresses (`127.0.0.1:PORT`,
/// `[::1]:PORT`) are accepted as well, which is how IPv6 loopback is
/// selected.  When no listener option is given the historical default
/// `127.0.0.1:0` is used, so the original single-listener invocation is
/// unchanged.
fn resolve_addresses(args: &DaemonArgs) -> Result<Vec<SocketAddr>> {
    let mut addresses: Vec<SocketAddr> = Vec::new();

    if args.dual_stack {
        push_loopback(
            &mut addresses,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )?;
        push_loopback(
            &mut addresses,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        )?;
    }

    for spec in &args.listen_specs {
        match spec.as_str() {
            "dual" | "dual-stack" | "both" | "all" => {
                push_loopback(
                    &mut addresses,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                )?;
                push_loopback(
                    &mut addresses,
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
                )?;
                continue;
            }
            _ => {}
        }
        if let Ok(port) = spec.parse::<u16>() {
            push_loopback(
                &mut addresses,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            )?;
        } else {
            let address: SocketAddr = spec.parse().map_err(|error| {
                Error::Invariant(format!("invalid listen address {spec:?}: {error}"))
            })?;
            push_loopback(&mut addresses, address)?;
        }
    }

    if let Some(spec) = &args.listen_v4 {
        if let Ok(port) = spec.parse::<u16>() {
            push_loopback(
                &mut addresses,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            )?;
        } else {
            let address: SocketAddr = spec.parse().map_err(|error| {
                Error::Invariant(format!("invalid --listen-v4 address {spec:?}: {error}"))
            })?;
            if !address.ip().is_ipv4() {
                return Err(Error::Invariant(format!(
                    "--listen-v4 requires an IPv4 address, got {address}"
                )));
            }
            push_loopback(&mut addresses, address)?;
        }
    }

    if let Some(spec) = &args.listen_v6 {
        if let Ok(port) = spec.parse::<u16>() {
            push_loopback(
                &mut addresses,
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
            )?;
        } else {
            let address: SocketAddr = spec.parse().map_err(|error| {
                Error::Invariant(format!("invalid --listen-v6 address {spec:?}: {error}"))
            })?;
            if !address.ip().is_ipv6() {
                return Err(Error::Invariant(format!(
                    "--listen-v6 requires an IPv6 address, got {address}"
                )));
            }
            push_loopback(&mut addresses, address)?;
        }
    }

    if addresses.is_empty() {
        // Historical default: `--listen` defaulted to port 0 on IPv4 loopback.
        push_loopback(
            &mut addresses,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )?;
    }
    Ok(addresses)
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
    let args = parse_args()?;
    let addresses = resolve_addresses(&args)?;

    // One shared allocator for every listener: generation and sequence are a
    // single monotonic space across IPv4 and IPv6 accepts.
    let sequence = SharedIdentityAllocator::for_process(args.initial_generation)?;
    let listeners = ListenerSet::bind_shared(sequence, &addresses)?;
    let endpoints = listeners.endpoints().to_vec();
    // Explicit --max-connections always wins.  Otherwise a single listener
    // keeps the historical default of one connection; a multi-listener set
    // defaults to one accepted connection per endpoint so a dual-stack probe
    // without the flag still serves both families.
    let max_connections = args
        .max_connections
        .unwrap_or_else(|| endpoints.len().max(1));

    let worker_name = "worker-1";
    let (mut child, control) = spawn_worker(worker_name)?;
    let mut control_reader = BufReader::new(control.try_clone()?);
    let mut generations = GenerationManager::new(args.initial_generation, worker_name)?;
    let mut leases = LeaseBook::default();
    let mut receipts = ReceiptLog::open(&args.receipt_path)?;

    // One blocking accept thread per family/listener.  Identity capture runs
    // inside each accept thread against the shared allocator, so simultaneous
    // arrivals at the generation boundary are serialized correctly.
    let pump = listeners.spawn_accept_pump()?;

    // One READY line per bound endpoint.  With a single endpoint the output
    // is byte-for-byte the historical `READY\tADDR\tWORKER_PID` line.
    for endpoint in &endpoints {
        println!("READY\t{}\t{}", endpoint.address, child.id());
    }

    for index in 0..max_connections {
        let accepted = pump.recv()?;
        accepted.set_io_timeout(Duration::from_secs(10))?;
        let now = Instant::now();

        // Bind the identity to the live numeric FD and kernel cookie before
        // any receipt is written; the registry rejects cookie/FD aliasing.
        listeners.register_connection(&accepted, now)?;

        receipts.append(
            ReceiptKind::Accepted,
            accepted.id,
            0,
            "",
            0,
            format!(
                "family={} {}",
                accepted.endpoints.family,
                accepted.endpoints.canonical()
            ),
        )?;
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
        listeners.mark_transferred(accepted.id, Instant::now())?;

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
        leases.finish(accepted.id);
        // Release the numeric FD/cookie indexes only after the full lifecycle
        // is recorded.  A later accept may reuse the FD number; the terminal
        // registry entry and the cookie-bearing receipt keep the old identity
        // distinct.
        listeners.close_connection(accepted.id, Instant::now())?;
        println!("CLOSED\t{}\t{}", accepted.id, bytes);
    }
    drop(pump);
    drop(control_reader);
    drop(control);
    let status = child.wait()?;
    if !status.success() {
        return Err(Error::Invariant(format!("worker exited with {status}")));
    }
    generations.check_invariants()?;
    listeners
        .registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .check_invariants()?;
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("handlemuxd: {error}");
        std::process::exit(1);
    }
}

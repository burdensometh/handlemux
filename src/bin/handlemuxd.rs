use handlemux::identity::IdentityAllocator;
use handlemux::listener::LoopbackListener;
use handlemux::receipt::ReceiptKind;
use handlemux::rollout::journal::{rollback_receipts, RolloutEventKind};
use handlemux::rollout::report::RolloutReport;
use handlemux::rollout::runtime::{
    CandidateSpec, DispatchOutcome, RolloutRuntime, Warmup, WorkerEndpoint,
};
use handlemux::{Error, Result};
use std::collections::BTreeMap;
use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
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

fn opt_arg(name: &str) -> Option<String> {
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == name {
            return args.next();
        }
    }
    None
}

fn worker_binary() -> Result<PathBuf> {
    if let Ok(path) = env::var("HANDLEMUX_WORKER_BIN") {
        return Ok(path.into());
    }
    let current = env::current_exe()?;
    Ok(current.with_file_name("handlemux-worker"))
}

/// Candidate environment parsed from repeated `--candidate-env KEY=VALUE`.
fn candidate_env() -> Vec<(String, String)> {
    let mut output = Vec::new();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--candidate-env" {
            if let Some(raw) = args.next() {
                if let Some((key, value)) = raw.split_once('=') {
                    output.push((key.to_owned(), value.to_owned()));
                }
            }
        }
    }
    output
}

struct Config {
    listen_port: u16,
    receipt_path: PathBuf,
    journal_path: PathBuf,
    report_path: Option<PathBuf>,
    max_connections: usize,
    candidate_binary: Option<PathBuf>,
    candidate_name: String,
    cutover_after: usize,
    drain_timeout: Duration,
    handshake_timeout: Duration,
}

fn parse_config() -> Result<Config> {
    let listen_port: u16 = parse_arg("--listen", Some("0"))?
        .parse()
        .map_err(|_| Error::Invariant("invalid --listen port".into()))?;
    let receipt_path =
        PathBuf::from(parse_arg("--receipts", Some("var/receipts.v2"))?);
    let journal_path = PathBuf::from(parse_arg(
        "--rollout-journal",
        Some("var/rollout.journal"),
    )?);
    let report_path = opt_arg("--rollout-report").map(PathBuf::from);
    let max_connections: usize = parse_arg("--max-connections", Some("4"))?
        .parse()
        .map_err(|_| Error::Invariant("invalid --max-connections".into()))?;
    if max_connections == 0 {
        return Err(Error::Invariant("--max-connections must be positive".into()));
    }
    let candidate_binary = opt_arg("--candidate-bin").map(PathBuf::from);
    let candidate_name =
        parse_arg("--candidate-name", Some("worker-2"))?;
    let cutover_after: usize = parse_arg("--rollout-after", Some("1"))?
        .parse()
        .map_err(|_| Error::Invariant("invalid --rollout-after".into()))?;
    if cutover_after == 0 || cutover_after > max_connections {
        return Err(Error::Invariant(
            "--rollout-after must be between 1 and --max-connections".into(),
        ));
    }
    let drain_secs: u64 = parse_arg("--drain-timeout-secs", Some("30"))?
        .parse()
        .map_err(|_| Error::Invariant("invalid drain timeout".into()))?;
    let handshake_secs: u64 = parse_arg("--handshake-timeout-secs", Some("5"))?
        .parse()
        .map_err(|_| Error::Invariant("invalid handshake timeout".into()))?;
    Ok(Config {
        listen_port,
        receipt_path,
        journal_path,
        report_path,
        max_connections,
        candidate_binary,
        candidate_name,
        cutover_after,
        drain_timeout: Duration::from_secs(drain_secs.max(1)),
        handshake_timeout: Duration::from_secs(handshake_secs.max(1)),
    })
}

fn run() -> Result<()> {
    let config = parse_config()?;
    let allocator = IdentityAllocator::for_process(1)?;
    let mut listener = LoopbackListener::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), config.listen_port),
        allocator,
    )?;
    let address = listener.local_addr()?;

    let initial_name = "worker-1".to_owned();
    let initial_endpoint = WorkerEndpoint::spawn(&worker_binary()?, &initial_name, Vec::new())?;
    let initial_pid = initial_endpoint.pid();
    let mut runtime = RolloutRuntime::new(initial_name.clone(), config.receipt_path.clone(), config.journal_path.clone())?;
    // The bootstrap worker must pass the same capability handshake a candidate
    // faces before it may own any descriptor.
    let initial_contract =
        runtime.admit_initial_worker(initial_endpoint, "handlemuxd", config.handshake_timeout)?;
    runtime.journal.append(
        RolloutEventKind::Startup,
        1,
        initial_name.clone(),
        None,
        format!(
            "pid={} listen={address} protocol={} envelope={}",
            initial_pid.unwrap_or(0),
            initial_contract.protocol_version,
            initial_contract.envelope_version
        ),
    )?;
    let runtime = Arc::new(Mutex::new(runtime));
    println!("READY\t{address}\t{}", initial_pid.unwrap_or(0));

    let mut handles = Vec::new();
    let mut accepted_count = 0usize;
    let mut rolled_out = false;

    while accepted_count < config.max_connections {
        // Rollout trigger: warm and cut over the candidate once the configured
        // number of old-generation connections have been accepted.  Warmup and
        // cutover happen between accepts so dispatch switches atomically.
        if !rolled_out
            && accepted_count >= config.cutover_after
            && config.candidate_binary.is_some()
        {
            rolled_out = true;
            execute_rollout(runtime.clone(), &config)?;
        }

        let accepted = listener.accept()?;
        accepted.set_io_timeout(Duration::from_secs(15))?;
        accepted_count += 1;
        let connection = accepted.id;
        // Move full ownership of the open file description into the worker
        // thread.  Passing a bare RawFd would let this AcceptedConnection close
        // the descriptor on drop before the handoff sendmsg.
        let owned = OwnedFd::from(accepted.stream);
        {
            let mut daemon = runtime.lock().expect("runtime poisoned");
            daemon.receipts.append(
                ReceiptKind::Accepted,
                connection,
                0,
                "",
                0,
                accepted.endpoints.canonical(),
            )?;
        }
        let nonce = connection.digest() ^ (accepted_count as u64 + 1);
        let runtime = runtime.clone();
        let handle = thread::spawn(move || {
            RolloutRuntime::dispatch(runtime, connection, owned, nonce)
        });
        handles.push((connection, handle));
    }

    // Collect per-connection outcomes so the final report is evidence-based.
    let mut outcomes = Vec::new();
    for (connection, handle) in handles {
        let outcome = handle
            .join()
            .map_err(|_| Error::Invariant("connection worker panicked".into()))??;
        println!(
            "OUTCOME\t{connection}\t{}",
            match &outcome {
                DispatchOutcome::Completed { bytes } => format!("completed bytes={bytes}"),
                DispatchOutcome::ReofferedAndCompleted { bytes, .. } => {
                    format!("reoffered-completed bytes={bytes}")
                }
                DispatchOutcome::PinnedAndClosed { .. } => "pinned-and-closed".into(),
                DispatchOutcome::Rejected { reason, .. } => format!("rejected reason={reason}"),
            }
        );
        outcomes.push(outcome);
    }

    shutdown_and_report(runtime, &config, outcomes)?;
    Ok(())
}

fn execute_rollout(runtime: Arc<Mutex<RolloutRuntime>>, config: &Config) -> Result<()> {
    let candidate_path = config
        .candidate_binary
        .clone()
        .expect("rollout requires a candidate binary");
    let spec = {
        let daemon = runtime.lock().expect("runtime poisoned");
        let generation = daemon.coordinator.next_available_generation();
        CandidateSpec {
            binary: candidate_path,
            name: config.candidate_name.clone(),
            generation,
            env: candidate_env(),
        }
    };
    println!(
        "ROLLOUT\tstart\tgeneration={}\tworker={}\tbinary={}",
        spec.generation,
        spec.name,
        spec.binary.display()
    );

    let warmup = {
        let mut daemon = runtime.lock().expect("runtime poisoned");
        daemon.warm_candidate(&spec, "handlemuxd", config.handshake_timeout)?
    };
    match warmup {
        Warmup::Ready { endpoint, contract } => {
            println!(
                "ROLLOUT\thandshake-ok\tgeneration={}\tprotocol={}\tenvelope={}",
                spec.generation, contract.protocol_version, contract.envelope_version
            );
            {
                let mut daemon = runtime.lock().expect("runtime poisoned");
                daemon.register_worker(endpoint);
            }
            let previous = {
                let mut daemon = runtime.lock().expect("runtime poisoned");
                daemon.cutover(&spec, config.drain_timeout)?
            };
            println!(
                "ROLLOUT\tcutover\tgeneration={}\tprevious_generation={}\tworker={}",
                spec.generation, previous, spec.name
            );
            // Connection identity generations stay stable for the daemon's
            // lifetime; the worker rollout generation is a separate dispatch
            // concept tracked by the coordinator, so the listener's identity
            // allocator is intentionally not advanced here.
            Ok(())
        }
        Warmup::Rejected {
            endpoint,
            decision,
            reason,
        } => {
            drop(endpoint);
            println!(
                "ROLLOUT\thandshake-rejected\tgeneration={}\treason={reason}",
                spec.generation
            );
            emit_rollback(&decision, reason);
            // The old generation remains active; keep serving on it.
            Ok(())
        }
    }
}

fn emit_rollback(decision: &handlemux::rollout::coordinator::RollbackDecision, reason: String) {
    println!(
        "ROLLBACK\trolled_back_generation={}\tcandidate={}\trestored_generation={}\trestored_worker={}\treason={reason}\tpinned={}",
        decision.rolled_back_generation,
        decision.candidate_worker,
        decision.restored_generation,
        decision.restored_worker,
        decision.pinned_connections.len()
    );
    for connection in &decision.pinned_connections {
        println!("ROLLBACK\tpinned\t{connection}");
    }
}

fn shutdown_and_report(
    runtime: Arc<Mutex<RolloutRuntime>>,
    config: &Config,
    outcomes: Vec<DispatchOutcome>,
) -> Result<()> {
    let (events, owners) = {
        let daemon = runtime.lock().expect("runtime poisoned");
        let events = daemon.journal.read()?;
        let mut owners: BTreeMap<String, Vec<handlemux::identity::ConnectionId>> =
            BTreeMap::new();
        // Project current ownership from completed outcomes and pinned claims.
        for outcome in &outcomes {
            match outcome {
                DispatchOutcome::PinnedAndClosed { connection } => {
                    if let Some(candidate) = daemon.coordinator.candidate() {
                        owners
                            .entry(candidate.worker.clone())
                            .or_default()
                            .push(*connection);
                    }
                }
                _ => {}
            }
        }
        (events, owners)
    };
    let report = RolloutReport::build(&events, &owners)?;
    let rendered = report.render();
    print!("{rendered}");
    if let Some(path) = &config.report_path {
        std::fs::write(path, rendered)?;
    }
    // Stop every worker cleanly; the old generation keeps control until exit.
    let daemon = runtime.lock().expect("runtime poisoned");
    for (name, endpoint) in daemon.workers.iter() {
        let status = endpoint.lock().expect("worker lock").exit_status();
        println!("WORKER\tshutdown\t{name}\t{status}");
        endpoint.lock().expect("worker lock").terminate();
    }
    daemon.coordinator.check_invariants()?;
    daemon.generations.check_invariants()?;
    let receipts = daemon.receipts.read()?;
    let verification = handlemux::verify::verify_receipts(&receipts);
    if !verification.is_clean() {
        for finding in &verification.findings {
            eprintln!(
                "receipt finding: {} {:?} {}",
                finding.code, finding.connection, finding.detail
            );
        }
        return Err(Error::Invariant(
            "receipt verification reported findings after rollout".into(),
        ));
    }
    // Sanity: every journal rollback must have a matching receipt.
    let rollback_receipts = rollback_receipts(&events)?;
    if rollback_receipts.len()
        != events
            .iter()
            .filter(|event| event.kind == RolloutEventKind::Rollback)
            .count()
    {
        return Err(Error::Invariant(
            "rollback journal and receipt reconstruction disagree".into(),
        ));
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("handlemuxd: {error}");
        std::process::exit(1);
    }
}

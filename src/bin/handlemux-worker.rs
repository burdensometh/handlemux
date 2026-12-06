use handlemux::handoff::protocol::ControlMessage;
use handlemux::handoff::receive_descriptor;
use handlemux::rollout::capability::{negotiate, CapabilityAdvertisement};
use handlemux::worker::serve_descriptor;
use handlemux::{Error, Result};
use std::env;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;

/// Fault-injection knobs, consumed only from the process environment so the
/// normal product path has no hidden test switches in its arguments.
mod fault {
    /// Exit immediately after spawning, before any handshake.
    pub const EXIT_ON_START: &str = "HANDLEMUX_FAULT_EXIT_ON_START";
    /// Refuse the capability handshake with an incompatible envelope set.
    pub const BAD_CAPABILITIES: &str = "HANDLEMUX_FAULT_BAD_CAPABILITIES";
    /// Reject the next descriptor envelope instead of claiming it.
    pub const REJECT_ENVELOPE: &str = "HANDLEMUX_FAULT_REJECT_ENVELOPE";
    /// Acknowledge the next envelope, then exit before the delivery report.
    pub const EXIT_AFTER_CLAIM: &str = "HANDLEMUX_FAULT_EXIT_AFTER_CLAIM";
    /// Report a software version distinct from the running daemon build.
    pub const SOFTWARE_VERSION: &str = "HANDLEMUX_WORKER_VERSION";
}

fn default_software_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Read exactly one newline-terminated line one byte at a time.  No buffering
/// is used so bytes belonging to a later `SCM_RIGHTS` message can never be
/// consumed ahead of `recvmsg`.
fn read_line_unbuffered(stream: &mut UnixStream) -> Result<String> {
    let mut line = String::new();
    let mut byte = [0u8; 1];
    loop {
        use std::io::Read;
        let count = stream.read(&mut byte)?;
        if count == 0 {
            if line.is_empty() {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "control channel closed during handshake",
                )));
            }
            break;
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0] as char);
    }
    Ok(line)
}

/// Perform the daemon->worker capability handshake.  The daemon speaks first.
fn handshake(control: &mut UnixStream, worker_name: &str) -> Result<()> {
    let line = read_line_unbuffered(control)?;
    let daemon_advert = CapabilityAdvertisement::parse(line.trim_end())?;
    if daemon_advert.role != "daemon" {
        return Err(Error::InvalidEnvelope(format!(
            "handshake expected daemon advertisement, got role {}",
            daemon_advert.role
        )));
    }
    if env::var_os(fault::BAD_CAPABILITIES).is_some() {
        // Deliberately advertise an envelope version the daemon cannot speak.
        let mut incompatible =
            CapabilityAdvertisement::worker(worker_name, default_software_version());
        incompatible.envelope_versions = std::collections::BTreeSet::from([254u8]);
        writeln!(control, "HELLOERR\tincompatible_envelope_version")?;
        control.flush()?;
        return Err(Error::InvalidEnvelope(
            "injected incompatible capability advertisement".into(),
        ));
    }
    let software = env::var(fault::SOFTWARE_VERSION)
        .unwrap_or_else(|_| default_software_version());
    let self_advert = CapabilityAdvertisement::worker(worker_name, software);
    let negotiated = negotiate(&daemon_advert, &self_advert).map_err(|error| {
        Error::InvalidEnvelope(format!("capability negotiation failed: {error}"))
    })?;
    writeln!(control, "{}", self_advert.line())?;
    control.flush()?;
    // Read the daemon's confirmation of the negotiated contract.
    let confirmation = read_line_unbuffered(control)?;
    let fields: Vec<_> = confirmation.trim_end().split('\t').collect();
    if fields.first().copied() != Some("HELLOACK") {
        return Err(Error::InvalidEnvelope(format!(
            "expected HELLOACK, got {confirmation:?}"
        )));
    }
    if fields.get(1).and_then(|value| value.parse::<u8>().ok())
        != Some(negotiated.envelope_version)
    {
        return Err(Error::InvalidEnvelope(
            "HELLOACK envelope version disagrees with negotiation".into(),
        ));
    }
    Ok(())
}

fn run() -> Result<()> {
    if env::var_os(fault::EXIT_ON_START).is_some() {
        std::process::exit(2);
    }
    let mut args = env::args().skip(1);
    let worker = args
        .next()
        .ok_or_else(|| Error::Invariant("usage: handlemux-worker WORKER CONTROL_FD".into()))?;
    let control_fd: i32 = args
        .next()
        .ok_or_else(|| Error::Invariant("missing control fd".into()))?
        .parse()
        .map_err(|_| Error::Invariant("invalid control fd".into()))?;
    if args.next().is_some() {
        return Err(Error::Invariant("too many worker arguments".into()));
    }
    let mut control = unsafe { UnixStream::from_raw_fd(control_fd) };
    // The control channel is a blocking, daemon-serialized stream: a read
    // timeout would surface EAGAIN as a spurious failure while the daemon is
    // serving another connection.
    //
    // The handshake is read one byte at a time, deliberately without a
    // BufReader: a buffered reader could prefetch bytes belonging to the first
    // SCM_RIGHTS message, which are delivered through recvmsg on this same fd.
    handshake(&mut control, &worker)?;
    let reject_envelope = env::var_os(fault::REJECT_ENVELOPE).is_some();
    let exit_after_claim = env::var_os(fault::EXIT_AFTER_CLAIM).is_some();
    loop {
        let (descriptor, envelope) = match receive_descriptor(control.as_raw_fd()) {
            Ok(value) => value,
            Err(Error::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) => break,
            Err(error) => return Err(error),
        };
        if envelope.worker != worker {
            return Err(Error::WrongWorker {
                expected: envelope.worker,
                actual: worker,
            });
        }
        if reject_envelope {
            // Refuse ownership without sending an ACK and release the
            // descriptor so it cannot be served twice.
            let reject = ControlMessage::Reject {
                connection: envelope.connection,
                lease_epoch: envelope.lease_epoch,
                code: "worker_rejected_envelope".into(),
            };
            writeln!(control, "{}", reject.line())?;
            control.flush()?;
            libc_close(descriptor);
            continue;
        }
        let ack = ControlMessage::Ack {
            connection: envelope.connection,
            lease_epoch: envelope.lease_epoch,
            worker: worker.clone(),
            token: envelope.ack_token(),
        };
        writeln!(control, "{}", ack.line())?;
        control.flush()?;
        if exit_after_claim {
            // The descriptor is closed by process exit; the daemon observes
            // the broken control channel and must pin+rollback.
            std::process::exit(3);
        }
        let report = serve_descriptor(&worker, descriptor, &envelope)?;
        writeln!(control, "{}", report.line())?;
        control.flush()?;
    }
    Ok(())
}

extern "C" {
    fn close(fd: i32) -> i32;
}

fn libc_close(fd: i32) {
    unsafe {
        close(fd);
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("handlemux-worker: {error}");
        std::process::exit(1);
    }
}

use handlemux::handoff::receive_descriptor;
use handlemux::worker::serve_descriptor;
use handlemux::{Error, Result};
use std::env;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;

fn run() -> Result<()> {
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
        writeln!(
            control,
            "ACK\t{}\t{}\t{}\t{:016x}",
            envelope.connection,
            envelope.lease_epoch,
            worker,
            envelope.ack_token()
        )?;
        control.flush()?;
        let report = serve_descriptor(&worker, descriptor, &envelope)?;
        writeln!(control, "{}", report.line())?;
        control.flush()?;
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("handlemux-worker: {error}");
        std::process::exit(1);
    }
}

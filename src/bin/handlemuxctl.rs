use handlemux::receipt::{read_legacy_v1, ReceiptLog};
use handlemux::verify::verify_receipts;
use handlemux::{Error, Result};
use std::env;
use std::path::PathBuf;

fn run() -> Result<()> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or_else(|| {
        Error::Invariant("usage: handlemuxctl verify RECEIPTS | legacy FILE".into())
    })?;
    let path = PathBuf::from(
        args.next()
            .ok_or_else(|| Error::Invariant("missing path".into()))?,
    );
    if args.next().is_some() {
        return Err(Error::Invariant("too many arguments".into()));
    }
    match command.as_str() {
        "verify" => {
            let receipts = ReceiptLog::open(path)?.read()?;
            let report = verify_receipts(&receipts);
            println!(
                "receipts={} connections={} findings={}",
                report.checked_receipts,
                report.checked_connections,
                report.findings.len()
            );
            for finding in report.findings {
                println!(
                    "{}\t{}\t{}",
                    finding.code,
                    finding
                        .connection
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| "-".into()),
                    finding.detail
                );
            }
        }
        "legacy" => {
            for receipt in read_legacy_v1(&path)? {
                println!(
                    "sequence={} generation={} cookie={:016x} worker={} outcome={}",
                    receipt.sequence,
                    receipt.generation,
                    receipt.socket_cookie,
                    receipt.worker,
                    receipt.outcome
                );
            }
        }
        _ => return Err(Error::Invariant(format!("unknown command {command}"))),
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("handlemuxctl: {error}");
        std::process::exit(1);
    }
}

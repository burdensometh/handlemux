use handlemux::migration::{
    check_migration_files, migrate_files, render_owner_table, MigrationOptions, MigrationPaths,
    MIGRATION_BOOT_NONCE,
};
use handlemux::receipt::{read_legacy_v1, ReceiptLog};
use handlemux::verify::verify_receipts;
use handlemux::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Clone, Debug, Default)]
struct CliArgs {
    positional: Vec<String>,
    options: BTreeMap<String, String>,
    flags: BTreeSet<String>,
}

impl CliArgs {
    fn option(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }

    fn positional(&self, index: usize) -> Option<&str> {
        self.positional.get(index).map(String::as_str)
    }
}

fn parse_cli(args: impl IntoIterator<Item = String>) -> Result<CliArgs> {
    let mut parsed = CliArgs::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if let Some((key, value)) = arg.split_once('=') {
            if let Some(name) = key.strip_prefix("--") {
                parsed.options.insert(name.to_owned(), value.to_owned());
            } else {
                return Err(Error::Invariant(format!("unexpected argument {arg:?}")));
            }
        } else if let Some(name) = arg.strip_prefix("--") {
            match name {
                "restart" | "dry-run" | "help" => {
                    parsed.flags.insert(name.to_owned());
                }
                other => {
                    let value = iter
                        .next()
                        .ok_or_else(|| Error::Invariant(format!("missing value for --{other}")))?;
                    parsed.options.insert(other.to_owned(), value);
                }
            }
        } else if arg == "-h" || arg == "--help" {
            parsed.flags.insert("help".into());
        } else if arg.starts_with('-') && arg.len() > 1 {
            return Err(Error::Invariant(format!("unknown flag {arg:?}")));
        } else {
            parsed.positional.push(arg);
        }
    }
    Ok(parsed)
}

const USAGE: &str = "\
usage: handlemuxctl <command> [args]

commands:
  verify RECEIPTS                         verify a checksummed v2 receipt log
  legacy FILE                             print the raw v1 compatibility view
  migrate V1 --out V2 [options]           resumable v1 -> v2 migration
      [--checkpoint PATH]   checkpoint file (default: V2.ckpt)
      [--manifest PATH]     manifest file   (default: V2.manifest)
      [--namespace N]       migration boot nonce (decimal or 0xhex; default reserved)
      [--limit N]           migrate at most N new v1 records this invocation
      [--batch N]           records per durable checkpoint batch (default 128)
      [--restart]           discard prior output/checkpoint and start over
      [--dry-run]           build and validate the plan without writing
      (V2 may also be passed as the second positional argument)
  check-migration --from V1 --out V2      compare committed prefix with v1 source
      [--checkpoint PATH]
  owners RECEIPTS [--legacy V1] [--checkpoint PATH]
                                          owner table; with --legacy also run the
                                          old-query/new-owner consistency check
  help                                    show this help";

fn run() -> Result<()> {
    let args = parse_cli(std::env::args().skip(1).collect::<Vec<_>>())?;
    if args.flag("help") || args.positional(0) == Some("help") {
        println!("{USAGE}");
        return Ok(());
    }
    let command = args
        .positional(0)
        .ok_or_else(|| Error::Invariant(USAGE.into()))?;
    match command {
        "verify" => command_verify(&args),
        "legacy" => command_legacy(&args),
        "migrate" | "migrate-v1" | "migrate_v1" | "migrate-legacy" | "import" => {
            command_migrate(&args)
        }
        "check-migration" | "verify-migration" | "check_migration" => {
            command_check_migration(&args)
        }
        "owners" | "query" | "owner-graph" => command_owners(&args),
        other => Err(Error::Invariant(format!(
            "unknown command {other:?}\n{USAGE}"
        ))),
    }
}

fn command_verify(args: &CliArgs) -> Result<()> {
    let path = args
        .positional(1)
        .ok_or_else(|| Error::Invariant("usage: handlemuxctl verify RECEIPTS".into()))?;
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
    Ok(())
}

fn command_legacy(args: &CliArgs) -> Result<()> {
    let path = args
        .positional(1)
        .ok_or_else(|| Error::Invariant("usage: handlemuxctl legacy FILE".into()))?;
    for receipt in read_legacy_v1(PathBuf::from(path).as_path())? {
        println!(
            "sequence={} generation={} cookie={:016x} worker={} outcome={}",
            receipt.sequence,
            receipt.generation,
            receipt.socket_cookie,
            receipt.worker,
            receipt.outcome
        );
    }
    Ok(())
}

fn parse_namespace(value: &str) -> Result<u64> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
            .map_err(|_| Error::Invariant(format!("invalid --namespace hex value {value:?}")))
    } else {
        value
            .parse::<u64>()
            .map_err(|_| Error::Invariant(format!("invalid --namespace value {value:?}")))
    }
}

fn resolve_out(args: &CliArgs, positional_out_index: usize) -> Result<PathBuf> {
    if let Some(out) = args.option("out").or_else(|| args.option("to")) {
        return Ok(PathBuf::from(out));
    }
    if let Some(out) = args.positional(positional_out_index) {
        return Ok(PathBuf::from(out));
    }
    Err(Error::Invariant(
        "migrate requires --out V2 (or a second positional output path)".into(),
    ))
}

fn paths_for(out: &PathBuf, args: &CliArgs) -> MigrationPaths {
    let mut paths = MigrationPaths::for_output(out.clone());
    if let Some(checkpoint) = args.option("checkpoint") {
        paths.checkpoint = PathBuf::from(checkpoint);
    }
    if let Some(manifest) = args.option("manifest") {
        paths.manifest = PathBuf::from(manifest);
    }
    paths
}

fn command_migrate(args: &CliArgs) -> Result<()> {
    let source = args
        .option("from")
        .map(str::to_owned)
        .or_else(|| args.positional(1).map(str::to_owned))
        .ok_or_else(|| Error::Invariant("usage: handlemuxctl migrate V1 --out V2".into()))?;
    let out = resolve_out(args, 2)?;
    let source_path = PathBuf::from(source.as_str());
    let paths = paths_for(&out, args);
    let namespace = match args.option("namespace") {
        Some(value) => parse_namespace(value)?,
        None => MIGRATION_BOOT_NONCE,
    };
    let batch_records = match args.option("batch") {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| Error::Invariant(format!("invalid --batch value {value:?}")))?,
        None => 128,
    };
    if batch_records == 0 {
        return Err(Error::Invariant("--batch must be positive".into()));
    }
    let limit = match args.option("limit") {
        Some(value) => Some(
            value
                .parse::<usize>()
                .map_err(|_| Error::Invariant(format!("invalid --limit value {value:?}")))?,
        ),
        None => None,
    };
    let options = MigrationOptions {
        namespace,
        batch_records,
        restart: args.flag("restart"),
        write_manifest: true,
    };

    if args.flag("dry-run") {
        let (bytes, records) = handlemux::migration::read_legacy_source(&source_path)?;
        let plan = handlemux::migration::MigrationPlan::build(
            records,
            bytes.len() as u64,
            handlemux::digest64(&bytes),
            namespace,
            source_path.clone(),
        )?;
        println!("DRY-RUN migrate {source} -> {}", out.display());
        println!(
            "records={} connections={} v2_lines={} namespace=0x{namespace:016x}",
            plan.records.len(),
            plan.connections.len(),
            plan.receipts.len()
        );
        for key in &plan.group_order {
            let view = &plan.connections[key];
            println!(
                "  {} identity={} assigned_seq={} workers={} watermark={} terminal={}",
                key.display(),
                view.identity,
                view.assigned_sequence,
                view.workers.iter().cloned().collect::<Vec<_>>().join(","),
                view.delivered_watermark,
                view.terminal
            );
        }
        println!(
            "unknown semantics preserved: {}",
            handlemux::migration::UNKNOWN_FIELDS.join(",")
        );
        return Ok(());
    }

    let report = match limit {
        Some(limit) => {
            let (bytes, records) = handlemux::migration::read_legacy_source(&source_path)?;
            let plan = handlemux::migration::MigrationPlan::build(
                records,
                bytes.len() as u64,
                handlemux::digest64(&bytes),
                options.namespace,
                source_path.clone(),
            )?;
            let mut session =
                handlemux::migration::MigrationSession::start(plan, paths.clone(), options)?;
            session.run_up_to(limit)?
        }
        None => migrate_files(&source_path, paths, options)?,
    };

    println!(
        "MIGRATE source={source} out={}",
        report.paths.output.display()
    );
    println!(
        "  records={} connections={} v2_lines={}",
        report.source_records, report.connections, report.output_receipts
    );
    println!(
        "  progress={}/{} records sequence={} status={} resumed={} restarted={} batches={} consistency={}",
        report.processed_records,
        report.source_records,
        report.output_sequence,
        if report.complete { "complete" } else { "partial" },
        report.resumed,
        report.restarted,
        report.batches_committed,
        if report.consistency_ok { "OK" } else { "DIVERGENT" }
    );
    println!("  checkpoint={}", report.paths.checkpoint.display());
    if report.complete {
        println!("  manifest={}", report.paths.manifest.display());
        println!(
            "  unknown fields kept explicit: {}",
            handlemux::migration::UNKNOWN_FIELDS.join(",")
        );
    } else {
        println!("  resume by running the same command without --limit (or with a larger --limit)");
    }
    if !report.consistency_ok {
        return Err(Error::Invariant(
            "migration consistency check reported divergences".into(),
        ));
    }
    Ok(())
}

fn command_check_migration(args: &CliArgs) -> Result<()> {
    let source = args
        .option("from")
        .map(PathBuf::from)
        .or_else(|| args.positional(1).map(PathBuf::from))
        .ok_or_else(|| {
            Error::Invariant("usage: handlemuxctl check-migration --from V1 --out V2".into())
        })?;
    let out = args
        .option("out")
        .map(PathBuf::from)
        .or_else(|| args.positional(2).map(PathBuf::from))
        .ok_or_else(|| Error::Invariant("check-migration requires --out V2".into()))?;
    let checkpoint = match args.option("checkpoint") {
        Some(path) => PathBuf::from(path),
        None => PathBuf::from(format!("{}.ckpt", out.display())),
    };
    let report =
        check_migration_files(source.as_path(), out.as_path(), Some(checkpoint.as_path()))?;
    println!("CHECK-MIGRATION {} vs {}", source.display(), out.display());
    println!("  {}", report.summary());
    for divergence in &report.divergences {
        println!(
            "DIVERGENCE\t{}\t{}\t{}",
            divergence.code,
            divergence
                .connection
                .map(|id| id.to_string())
                .unwrap_or_else(|| "-".into()),
            divergence.detail
        );
    }
    if !report.is_consistent() {
        return Err(Error::Invariant(format!(
            "migration consistency divergences: {}",
            report.divergences.len()
        )));
    }
    println!("  consistency=OK (old v1 query and committed v2 owner view agree)");
    Ok(())
}

fn command_owners(args: &CliArgs) -> Result<()> {
    let path = args.positional(1).ok_or_else(|| {
        Error::Invariant("usage: handlemuxctl owners RECEIPTS [--legacy V1]".into())
    })?;
    let receipts = ReceiptLog::open(path)?.read()?;
    println!("{}", render_owner_table(&receipts));
    let views = handlemux::migration::view_receipts(&receipts);
    let active = views
        .values()
        .filter(|view| view.terminal.is_none())
        .count();
    let terminal = views.len() - active;
    println!(
        "owners connections={} active={} terminal={}",
        views.len(),
        active,
        terminal
    );
    if let Some(legacy) = args.option("legacy") {
        let checkpoint = match args.option("checkpoint") {
            Some(path) => PathBuf::from(path),
            None => PathBuf::from(format!("{}.ckpt", PathBuf::from(path).display())),
        };
        let report = check_migration_files(
            PathBuf::from(legacy).as_path(),
            PathBuf::from(path).as_path(),
            Some(checkpoint.as_path()),
        )?;
        println!(
            "legacy-consistency {} (checkpoint={})",
            report.summary(),
            checkpoint.display()
        );
        for divergence in &report.divergences {
            println!(
                "DIVERGENCE\t{}\t{}\t{}",
                divergence.code,
                divergence
                    .connection
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "-".into()),
                divergence.detail
            );
        }
        if !report.is_consistent() {
            return Err(Error::Invariant(format!(
                "legacy/owner consistency divergences: {}",
                report.divergences.len()
            )));
        }
        println!("legacy-consistency=OK");
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("handlemuxctl: {error}");
        std::process::exit(1);
    }
}

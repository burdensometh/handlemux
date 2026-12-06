//! End-to-end migration tests: library API plus the `handlemuxctl` CLI.

use handlemux::migration::{
    check_migration_files, migrate_files, MigrationOptions, MigrationPaths, MigrationSession,
    MIGRATION_BOOT_NONCE,
};
use handlemux::receipt::ReceiptLog;
use handlemux::verify::verify_receipts;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "handlemux-it-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Row tuple: (sequence, generation, cookie, worker, outcome).
fn write_v1(path: &Path, rows: &[(u64, u64, u64, &str, &str)]) {
    let mut text = "# integration v1\n".to_string();
    for (seq, gen, cookie, worker, outcome) in rows {
        text.push_str(&format!(
            "1\t{seq}\t{gen}\t{cookie:016x}\t{worker}\t{outcome}\n"
        ));
    }
    fs::write(path, text).unwrap();
}

#[test]
fn migrates_crossgen_fixture_without_merging_cookies() {
    let dir = temp_dir("crossgen-lib");
    let source = manifest_dir().join("fixtures/legacy/receipts-v1-crossgen.tsv");
    let out = dir.join("v2.log");
    let paths = MigrationPaths::for_output(&out);
    let report = migrate_files(&source, paths.clone(), MigrationOptions::default()).unwrap();
    assert!(report.complete);
    assert_eq!(report.connections, 3);
    assert_eq!(report.output_receipts, 8);
    assert!(report.consistency_ok);

    let receipts = ReceiptLog::open(&out).unwrap().read().unwrap();
    let report_verify = verify_receipts(&receipts);
    assert!(
        report_verify.is_clean(),
        "unexpected findings: {:?}",
        report_verify.findings
    );

    // The two abc cookies live in generations 7 and 9 and must be distinct ids.
    let mut ids: Vec<_> = receipts
        .iter()
        .map(|r| r.connection)
        .filter(|id| id.socket_cookie == 0xabc)
        .collect();
    ids.sort();
    ids.dedup();
    assert_eq!(
        ids.len(),
        2,
        "same cookie across generations merged: {ids:?}"
    );
    let gens: Vec<u64> = ids.iter().map(|id| id.accept_generation).collect();
    assert_eq!(gens, vec![7, 9]);
    assert!(ids.iter().all(|id| id.boot_nonce == MIGRATION_BOOT_NONCE));

    // Checkpoint-backed consistency agrees over the complete history.
    let consistency = check_migration_files(&source, &out, Some(&paths.checkpoint)).unwrap();
    assert!(consistency.is_consistent(), "{:?}", consistency.divergences);

    // The original v1 source remains in place and queryable.
    assert!(source.exists());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn chunked_session_resume_matches_one_shot_bytes() {
    let dir = temp_dir("chunked");
    let source = dir.join("many-v1.tsv");
    let rows: Vec<(u64, u64, u64, &'static str, &'static str)> = (0..20)
        .map(|i| {
            let gen = 1 + (i % 3);
            let cookie = 0x1000 + (i % 5);
            let outcome = match i % 4 {
                0 | 3 => "claimed",
                1 => "delivered:7",
                _ => "closed",
            };
            let worker = if i % 2 == 0 { "worker-a" } else { "worker-b" };
            (i + 1, gen, cookie, worker, outcome)
        })
        .collect();
    write_v1(&source, &rows);

    // Chunked run: small batches, several checkpoints.
    let chunked_out = dir.join("chunked.log");
    let chunked_paths = MigrationPaths::for_output(&chunked_out);
    let (bytes, records) = handlemux::migration::read_legacy_source(&source).unwrap();
    let plan = handlemux::migration::MigrationPlan::build(
        records,
        bytes.len() as u64,
        handlemux::digest64(&bytes),
        MIGRATION_BOOT_NONCE,
        source.clone(),
    )
    .unwrap();
    let options = MigrationOptions {
        batch_records: 3,
        ..MigrationOptions::default()
    };
    let mut session = MigrationSession::start(plan, chunked_paths.clone(), options).unwrap();
    let report = session.run_to_completion().unwrap();
    assert!(report.complete);
    assert!(report.batches_committed >= 5);
    let chunked_bytes = fs::read(&chunked_out).unwrap();

    // One-shot reference with default batching from a copied source.
    let oneshot_dir = temp_dir("chunked-ref");
    let oneshot_source = oneshot_dir.join("many-v1.tsv");
    fs::copy(&source, &oneshot_source).unwrap();
    let oneshot_out = oneshot_dir.join("oneshot.log");
    let oneshot_paths = MigrationPaths::for_output(&oneshot_out);
    let reference =
        migrate_files(&oneshot_source, oneshot_paths, MigrationOptions::default()).unwrap();
    assert!(reference.complete);
    assert_eq!(chunked_bytes, fs::read(&oneshot_out).unwrap());

    // Reopening the completed chunked migration is an idempotent resume.
    let before = chunked_bytes.clone();
    let again = migrate_files(&source, chunked_paths, MigrationOptions::default()).unwrap();
    assert!(again.complete && again.resumed);
    assert_eq!(fs::read(&chunked_out).unwrap(), before);

    fs::remove_dir_all(&dir).ok();
    fs::remove_dir_all(&oneshot_dir).ok();
}

#[test]
fn cli_migrate_limit_resume_verify_and_owners() {
    let ctl = env!("CARGO_BIN_EXE_handlemuxctl");
    let dir = temp_dir("cli");
    let source = dir.join("receipts-v1.tsv");
    fs::copy(
        manifest_dir().join("fixtures/legacy/receipts-v1.tsv"),
        &source,
    )
    .unwrap();
    let out = dir.join("v2.log");

    // Partial run with a record limit (deterministic interruption point).
    let partial = Command::new(ctl)
        .args([
            "migrate",
            source.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--limit",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        partial.status.success(),
        "{}",
        String::from_utf8_lossy(&partial.stderr)
    );
    let stdout = String::from_utf8_lossy(&partial.stdout);
    assert!(stdout.contains("status=partial"), "{stdout}");
    assert!(stdout.contains("progress=2/3"));

    // Mid-migration consistency and owner query agree.
    let check = Command::new(ctl)
        .args([
            "check-migration",
            "--from",
            source.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    assert!(String::from_utf8_lossy(&check.stdout).contains("consistency=OK"));

    let owners = Command::new(ctl)
        .args([
            "owners",
            out.to_str().unwrap(),
            "--legacy",
            source.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        owners.status.success(),
        "{}",
        String::from_utf8_lossy(&owners.stderr)
    );
    let owners_out = String::from_utf8_lossy(&owners.stdout);
    assert!(owners_out.contains("unknown(v1)"), "{owners_out}");
    assert!(owners_out.contains("legacy-consistency=OK"));

    // Resume to completion.
    let resume = Command::new(ctl)
        .args([
            "migrate",
            source.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        resume.status.success(),
        "{}",
        String::from_utf8_lossy(&resume.stderr)
    );
    let resume_out = String::from_utf8_lossy(&resume.stdout);
    assert!(resume_out.contains("status=complete"), "{resume_out}");
    assert!(resume_out.contains("resumed=true"));

    // Stock v2 verification is clean on the migrated archive.
    let verify = Command::new(ctl)
        .args(["verify", out.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(verify.status.success());
    assert!(String::from_utf8_lossy(&verify.stdout).contains("receipts=5 connections=2 findings=0"));

    // Legacy query still works against the untouched v1 file.
    let legacy = Command::new(ctl)
        .args(["legacy", source.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(legacy.status.success());
    let legacy_out = String::from_utf8_lossy(&legacy.stdout);
    assert!(legacy_out.contains("generation=7 cookie=0000000000000abc worker=worker-old"));

    // Re-run is idempotent.
    let rerun = Command::new(ctl)
        .args([
            "migrate",
            source.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(rerun.status.success());
    assert!(String::from_utf8_lossy(&rerun.stdout).contains("resumed=true"));

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn cli_rejects_unknown_outcome_and_writes_no_output() {
    let ctl = env!("CARGO_BIN_EXE_handlemuxctl");
    let dir = temp_dir("cli-bad");
    let source = dir.join("bad-v1.tsv");
    write_v1(&source, &[(1, 1, 0xabc, "w", "mystery-result")]);
    let out = dir.join("v2.log");
    let result = Command::new(ctl)
        .args([
            "migrate",
            source.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("unsupported v1 outcome"), "{stderr}");
    // Planning happens before any output write.
    assert!(!out.exists());
    fs::remove_dir_all(&dir).ok();
}

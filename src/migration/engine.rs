//! Restartable, interruptible v1 -> v2 migration engine.
//!
//! Durability protocol per batch:
//!
//! 1. Append the batch's deterministic v2 lines to the output file and
//!    `sync_data`;
//! 2. Atomically replace the checksummed checkpoint with the new record
//!    progress and the exact output-prefix digest;
//! 3. Run the semantic consistency check over the committed prefix.
//!
//! On reopen the engine reconciles the output against the checkpoint:
//! - a prefix whose digest matches the checkpoint is trusted;
//! - complete deterministic lines written after the checkpoint (crash between
//!   append and checkpoint) are adopted and the checkpoint advanced;
//! - a half-written trailing line without newline is truncated and rewritten;
//! - any byte that diverges from the deterministic plan is a hard error rather
//!   than silently overwriting evidence; `--restart` is the explicit escape.

use super::checkpoint::{self, MigrationCheckpoint};
use super::consistency::check_plan_prefix;
use super::manifest::write_manifest;
use super::projection::{MigrationPlan, MIGRATION_BOOT_NONCE};
use crate::{digest64, Error, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Where the migration artifacts live.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationPaths {
    pub output: PathBuf,
    pub checkpoint: PathBuf,
    pub manifest: PathBuf,
}

impl MigrationPaths {
    /// Derive checkpoint/manifest sidecars from the output path.
    pub fn for_output(output: impl Into<PathBuf>) -> Self {
        let output = output.into();
        let checkpoint = PathBuf::from(format!("{}.ckpt", output.display()));
        let manifest = PathBuf::from(format!("{}.manifest", output.display()));
        Self {
            output,
            checkpoint,
            manifest,
        }
    }
}

/// Tunables for one migration invocation.
#[derive(Clone, Debug)]
pub struct MigrationOptions {
    /// Namespace boot nonce for assigned identities.
    pub namespace: u64,
    /// Maximum source records per durable batch/checkpoint.
    pub batch_records: usize,
    /// Start from zero, truncating the output and replacing the checkpoint.
    pub restart: bool,
    /// Write the manifest when the migration completes.
    pub write_manifest: bool,
}

impl Default for MigrationOptions {
    fn default() -> Self {
        Self {
            namespace: MIGRATION_BOOT_NONCE,
            batch_records: 128,
            restart: false,
            write_manifest: true,
        }
    }
}

/// Outcome of a migration invocation (one `run_to_completion` or `run_up_to`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationReport {
    pub source_records: usize,
    pub connections: usize,
    pub output_receipts: usize,
    pub processed_records: usize,
    pub output_sequence: u64,
    pub complete: bool,
    /// The session resumed from an existing checkpoint or output prefix.
    pub resumed: bool,
    /// The session was explicitly restarted.
    pub restarted: bool,
    pub batches_committed: u64,
    pub consistency_ok: bool,
    pub paths: MigrationPaths,
}

/// The stateful migration session.
pub struct MigrationSession {
    plan: MigrationPlan,
    paths: MigrationPaths,
    options: MigrationOptions,
    checkpoint: MigrationCheckpoint,
    resumed: bool,
    restarted: bool,
    batches_committed: u64,
    last_consistency_ok: bool,
}

impl MigrationSession {
    /// Open (or create) a migration session, reconciling any prior artifacts.
    pub fn start(
        plan: MigrationPlan,
        paths: MigrationPaths,
        options: MigrationOptions,
    ) -> Result<Self> {
        if options.batch_records == 0 {
            return Err(Error::Invariant(
                "migration batch size must be positive".into(),
            ));
        }
        for path in [&paths.output, &paths.checkpoint, &paths.manifest] {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut restarted = false;
        if options.restart {
            if paths.output.exists() {
                OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&paths.output)?;
            }
            let _ = fs::remove_file(&paths.checkpoint);
            restarted = true;
        }

        let mut resumed = false;
        let checkpoint = match checkpoint::load(&paths.checkpoint)? {
            Some(ckpt) => {
                validate_checkpoint(&ckpt, &plan)?;
                let reconciled =
                    reconcile_with_checkpoint(&plan, &paths.output, &paths.checkpoint, ckpt)?;
                resumed = true;
                reconciled
            }
            None if paths.output.exists() && fs::metadata(&paths.output)?.len() > 0 => {
                let ckpt = reconcile_without_checkpoint(&plan, &paths.output, &paths.checkpoint)?;
                resumed = true;
                ckpt
            }
            None => MigrationCheckpoint::fresh(plan.namespace, plan.source_len, plan.source_digest),
        };

        Ok(Self {
            plan,
            paths,
            options,
            checkpoint,
            resumed,
            restarted,
            batches_committed: 0,
            last_consistency_ok: true,
        })
    }

    pub fn checkpoint(&self) -> &MigrationCheckpoint {
        &self.checkpoint
    }

    pub fn plan(&self) -> &MigrationPlan {
        &self.plan
    }

    /// Process one durable batch (up to `batch_records` new source records).
    /// Returns `true` if work was done, `false` if the migration is complete.
    pub fn step(&mut self) -> Result<bool> {
        self.step_limited(None)
    }

    /// Process at most `max_new_records` new source records in a single batch.
    /// Used by the CLI `--limit` and by interruption tests.
    pub fn run_up_to(&mut self, max_new_records: usize) -> Result<MigrationReport> {
        self.step_limited(Some(max_new_records))?;
        Ok(self.report())
    }

    fn step_limited(&mut self, max_new: Option<usize>) -> Result<bool> {
        if self.checkpoint.complete
            || self.checkpoint.processed_records as usize >= self.plan.records.len()
        {
            self.checkpoint.complete = true;
            return Ok(false);
        }
        let start = self.checkpoint.processed_records as usize;
        let mut end = (start + self.options.batch_records).min(self.plan.records.len());
        if let Some(limit) = max_new {
            end = end.min(start + limit);
        }
        if end <= start {
            return Ok(false);
        }

        // Collect the deterministic receipt indices for records [start, end).
        let mut indices: Vec<usize> = Vec::new();
        for record_index in start..end {
            indices.extend_from_slice(&self.plan.record_outputs[record_index]);
        }
        // Indices are emitted in plan order; sort defensively (they already are).
        indices.sort_unstable();
        indices.dedup();

        let mut batch_bytes = Vec::new();
        for &index in &indices {
            batch_bytes.extend_from_slice(self.plan.receipts[index].line().as_bytes());
            batch_bytes.push(b'\n');
        }

        {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.paths.output)?;
            file.write_all(&batch_bytes)?;
            file.sync_data()?;
        }

        let new_sequence = self.checkpoint.output_last_sequence + indices.len() as u64;
        let new_prefix_len = self.checkpoint.output_prefix_len + batch_bytes.len() as u64;
        // The stored digest is the FNV state after the committed prefix; a
        // fresh checkpoint has no prefix yet, so seed from the offset basis by
        // hashing the first batch directly.
        let new_digest = if self.checkpoint.output_prefix_len == 0 {
            digest64(&batch_bytes)
        } else {
            extend_digest(self.checkpoint.output_prefix_digest, &batch_bytes)
        };
        let complete = end == self.plan.records.len();
        let new_checkpoint = self.checkpoint.with_progress(
            end as u64,
            new_sequence,
            new_prefix_len,
            new_digest,
            complete,
        );
        checkpoint::save_atomic(&self.paths.checkpoint, &new_checkpoint)?;
        self.checkpoint = new_checkpoint;
        self.batches_committed += 1;

        // Semantic cross-check of the durable committed prefix.
        let committed = &self.plan.receipts[..new_sequence as usize];
        let report = check_plan_prefix(&self.plan, end, committed)?;
        self.last_consistency_ok = report.is_consistent();
        if !report.is_consistent() {
            return Err(Error::Invariant(format!(
                "migration consistency check failed after records {start}..{end}: {}",
                report.summary()
            )));
        }
        Ok(true)
    }

    /// Run batches until every source record is migrated and write the manifest.
    pub fn run_to_completion(&mut self) -> Result<MigrationReport> {
        while self.step()? {}
        if self.checkpoint.processed_records as usize >= self.plan.records.len() {
            if !self.checkpoint.complete {
                let final_ckpt = self.checkpoint.with_progress(
                    self.plan.records.len() as u64,
                    self.plan.receipts.len() as u64,
                    self.plan
                        .prefix_bytes(self.plan.receipts.len() as u64)
                        .len() as u64,
                    self.plan.output_digest(),
                    true,
                );
                checkpoint::save_atomic(&self.paths.checkpoint, &final_ckpt)?;
                self.checkpoint = final_ckpt;
            }
            if self.options.write_manifest {
                write_manifest(
                    &self.paths.manifest,
                    &self.plan,
                    &self.plan.source_path.to_string_lossy(),
                )?;
            }
        }
        Ok(self.report())
    }

    pub fn report(&self) -> MigrationReport {
        MigrationReport {
            source_records: self.plan.records.len(),
            connections: self.plan.connections.len(),
            output_receipts: self.plan.receipts.len(),
            processed_records: self.checkpoint.processed_records as usize,
            output_sequence: self.checkpoint.output_last_sequence,
            complete: self.checkpoint.complete,
            resumed: self.resumed,
            restarted: self.restarted,
            batches_committed: self.batches_committed,
            consistency_ok: self.last_consistency_ok,
            paths: self.paths.clone(),
        }
    }
}

/// One-call migration used by tests and the CLI when no `--limit` is given.
pub fn migrate_files(
    source: &Path,
    paths: MigrationPaths,
    options: MigrationOptions,
) -> Result<MigrationReport> {
    let (bytes, records) = super::source::read_legacy_source(source)?;
    let plan = MigrationPlan::build(
        records,
        bytes.len() as u64,
        digest64(&bytes),
        options.namespace,
        source.to_path_buf(),
    )?;
    let mut session = MigrationSession::start(plan, paths, options)?;
    session.run_to_completion()
}

fn validate_checkpoint(ckpt: &MigrationCheckpoint, plan: &MigrationPlan) -> Result<()> {
    if ckpt.namespace != plan.namespace {
        return Err(Error::Invariant(format!(
            "checkpoint namespace 0x{:016x} does not match migration namespace 0x{:016x}; \
             use --restart to start a new migration",
            ckpt.namespace, plan.namespace
        )));
    }
    if ckpt.source_len != plan.source_len || ckpt.source_digest != plan.source_digest {
        return Err(Error::Invariant(
            "checkpoint source fingerprint does not match the current v1 file; the source \
             changed since the migration started; use --restart"
                .into(),
        ));
    }
    if ckpt.output_last_sequence as usize > plan.receipts.len() {
        return Err(Error::Invariant(
            "checkpoint references more receipts than the plan".into(),
        ));
    }
    let expected_len = plan.prefix_len(ckpt.output_last_sequence);
    if ckpt.output_prefix_len as usize != expected_len {
        return Err(Error::Invariant(format!(
            "checkpoint prefix length {} disagrees with plan prefix length {expected_len}",
            ckpt.output_prefix_len
        )));
    }
    Ok(())
}

/// Continue FNV-1a from an existing state (the same recurrence as
/// [`crate::digest64`]).
fn extend_digest(state: u64, bytes: &[u8]) -> u64 {
    let mut hash = state;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Reconcile an output file with a checkpoint whose prefix is trusted.
fn reconcile_with_checkpoint(
    plan: &MigrationPlan,
    out_path: &Path,
    ckpt_path: &Path,
    ckpt: MigrationCheckpoint,
) -> Result<MigrationCheckpoint> {
    let bytes = fs::read(out_path)?;
    let prefix_len = ckpt.output_prefix_len as usize;
    if bytes.len() < prefix_len {
        return Err(Error::Invariant(format!(
            "output file {} is shorter than the checkpointed prefix ({prefix_len} bytes); \
             restore the output or use --restart",
            out_path.display()
        )));
    }
    if digest64(&bytes[..prefix_len]) != ckpt.output_prefix_digest {
        return Err(Error::Invariant(
            "checkpointed output prefix digest mismatch; the output was modified".into(),
        ));
    }

    let mut adopted_sequence = ckpt.output_last_sequence as usize;
    let mut adopted_len = prefix_len;
    let mut cursor = prefix_len;
    // Adopt complete deterministic lines written after the checkpoint.
    loop {
        let relative_newline = match bytes[cursor..].iter().position(|b| *b == b'\n') {
            Some(position) => position,
            None => break,
        };
        let newline_index = cursor + relative_newline;
        let line = &bytes[cursor..newline_index];
        if adopted_sequence >= plan.receipts.len() {
            return Err(Error::Invariant(
                "output tail contains more receipt lines than the migration plan".into(),
            ));
        }
        let expected = plan.receipts[adopted_sequence].line();
        if line != expected.as_bytes() {
            return Err(Error::Invariant(format!(
                "output tail line {} diverges from the deterministic migration plan; \
                 refusing to continue (use --restart to redo)",
                adopted_sequence + 1
            )));
        }
        adopted_sequence += 1;
        adopted_len = newline_index + 1;
        cursor = adopted_len;
    }

    // Drop a half-written final line (no trailing newline).
    if adopted_len < bytes.len() {
        let file = OpenOptions::new().write(true).open(out_path)?;
        file.set_len(adopted_len as u64)?;
        file.sync_all()?;
    }

    let processed = plan.records_covered(adopted_sequence as u64) as u64;
    let complete = adopted_sequence == plan.receipts.len();
    let reconciled = ckpt.with_progress(
        processed.max(ckpt.processed_records),
        adopted_sequence as u64,
        adopted_len as u64,
        digest64(&bytes[..adopted_len]),
        complete,
    );
    if reconciled != ckpt {
        checkpoint::save_atomic(ckpt_path, &reconciled)?;
    }
    Ok(reconciled)
}

/// Reconcile an output file that exists without a checkpoint (checkpoint lost
/// or a previous run wrote output before checkpointing).  Accept the longest
/// line-for-line matching prefix of the deterministic plan.
fn reconcile_without_checkpoint(
    plan: &MigrationPlan,
    out_path: &Path,
    ckpt_path: &Path,
) -> Result<MigrationCheckpoint> {
    let bytes = fs::read(out_path)?;
    let mut adopted_sequence = 0usize;
    let mut adopted_len = 0usize;
    let mut cursor = 0usize;
    loop {
        let relative_newline = match bytes[cursor..].iter().position(|b| *b == b'\n') {
            Some(position) => position,
            None => break,
        };
        let newline_index = cursor + relative_newline;
        let line = &bytes[cursor..newline_index];
        if adopted_sequence >= plan.receipts.len() {
            break;
        }
        if line != plan.receipts[adopted_sequence].line().as_bytes() {
            if adopted_sequence == 0 {
                return Err(Error::Invariant(format!(
                    "existing output {} does not match the v1 migration plan; use --restart \
                     to replace it",
                    out_path.display()
                )));
            }
            break;
        }
        adopted_sequence += 1;
        adopted_len = newline_index + 1;
        cursor = adopted_len;
    }
    if adopted_len < bytes.len() {
        let file = OpenOptions::new().write(true).open(out_path)?;
        file.set_len(adopted_len as u64)?;
        file.sync_all()?;
    }
    let processed = plan.records_covered(adopted_sequence as u64) as u64;
    let complete = adopted_sequence == plan.receipts.len();
    let ckpt = MigrationCheckpoint::fresh(plan.namespace, plan.source_len, plan.source_digest)
        .with_progress(
            processed,
            adopted_sequence as u64,
            adopted_len as u64,
            digest64(&bytes[..adopted_len]),
            complete,
        );
    checkpoint::save_atomic(ckpt_path, &ckpt)?;
    Ok(ckpt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::source::LegacyRecord;

    fn sample_records() -> Vec<LegacyRecord> {
        vec![
            LegacyRecord {
                physical_line: 2,
                sequence: 1,
                generation: 7,
                socket_cookie: 0xabc,
                worker: "old".into(),
                outcome: "claimed".into(),
            },
            LegacyRecord {
                physical_line: 3,
                sequence: 2,
                generation: 7,
                socket_cookie: 0xabc,
                worker: "old".into(),
                outcome: "delivered:12".into(),
            },
            LegacyRecord {
                physical_line: 4,
                sequence: 3,
                generation: 8,
                socket_cookie: 0xdef,
                worker: "next".into(),
                outcome: "closed".into(),
            },
        ]
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "handlemux-mig-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_source(dir: &Path, records: &[LegacyRecord]) -> PathBuf {
        let path = dir.join("receipts-v1.tsv");
        let mut text = "# test v1\n".to_string();
        for record in records {
            text.push_str(&format!(
                "1\t{}\t{}\t{:016x}\t{}\t{}\n",
                record.sequence,
                record.generation,
                record.socket_cookie,
                record.worker,
                record.outcome
            ));
        }
        fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn one_shot_migration_is_complete_and_idempotent() {
        let dir = temp_dir("oneshot");
        let source = write_source(&dir, &sample_records());
        let paths = MigrationPaths::for_output(dir.join("v2.log"));
        let report = migrate_files(&source, paths.clone(), MigrationOptions::default()).unwrap();
        assert!(report.complete);
        assert_eq!(report.source_records, 3);
        assert_eq!(report.connections, 2);
        assert_eq!(report.output_receipts, 5);
        assert!(report.consistency_ok);
        assert!(paths.checkpoint.exists());
        assert!(paths.manifest.exists());
        let out_bytes = fs::read(&paths.output).unwrap();

        // Re-running reopens the completed checkpoint and changes nothing.
        let again = migrate_files(&source, paths.clone(), MigrationOptions::default()).unwrap();
        assert!(again.complete);
        assert!(again.resumed);
        assert_eq!(fs::read(&paths.output).unwrap(), out_bytes);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn batch_limit_then_resume_matches_one_shot_bytes() {
        let dir_a = temp_dir("resume-a");
        let source_a = write_source(&dir_a, &sample_records());
        let paths_a = MigrationPaths::for_output(dir_a.join("v2.log"));
        let opts = MigrationOptions {
            batch_records: 2,
            ..MigrationOptions::default()
        };
        let (bytes, records) = super::super::source::read_legacy_source(&source_a).unwrap();
        let plan = MigrationPlan::build(
            records,
            bytes.len() as u64,
            digest64(&bytes),
            opts.namespace,
            source_a.clone(),
        )
        .unwrap();
        let mut session =
            MigrationSession::start(plan.clone(), paths_a.clone(), opts.clone()).unwrap();
        let partial = session.run_up_to(2).unwrap();
        assert!(!partial.complete);
        assert_eq!(partial.processed_records, 2);
        let partial_bytes = fs::read(&paths_a.output).unwrap();
        assert_eq!(partial_bytes.len(), plan.prefix_len(3)); // accepted+claimed+delivered

        // Resume to completion in a fresh session.
        let report = migrate_files(&source_a, paths_a.clone(), opts).unwrap();
        assert!(report.complete);
        assert!(report.resumed);
        let resumed_bytes = fs::read(&paths_a.output).unwrap();

        // Reference one-shot into a second directory.
        let dir_b = temp_dir("resume-b");
        let source_b = dir_b.join("receipts-v1.tsv");
        fs::copy(&source_a, &source_b).unwrap();
        let paths_b = MigrationPaths::for_output(dir_b.join("v2.log"));
        let reference =
            migrate_files(&source_b, paths_b.clone(), MigrationOptions::default()).unwrap();
        assert!(reference.complete);
        assert_eq!(resumed_bytes, fs::read(paths_a.output).unwrap());
        assert_eq!(resumed_bytes, fs::read(&paths_b.output).unwrap());
        assert!(partial_bytes.starts_with(&resumed_bytes[..partial_bytes.len()]));
        fs::remove_dir_all(&dir_a).ok();
        fs::remove_dir_all(&dir_b).ok();
    }

    #[test]
    fn crash_after_append_before_checkpoint_is_adopted() {
        let dir = temp_dir("crash-adopt");
        let source = write_source(&dir, &sample_records());
        let paths = MigrationPaths::for_output(dir.join("v2.log"));
        let opts = MigrationOptions::default();
        let (bytes, records) = super::super::source::read_legacy_source(&source).unwrap();
        let plan = MigrationPlan::build(
            records,
            bytes.len() as u64,
            digest64(&bytes),
            opts.namespace,
            source.clone(),
        )
        .unwrap();

        // Simulate a clean checkpoint after the first two records...
        let mut session =
            MigrationSession::start(plan.clone(), paths.clone(), opts.clone()).unwrap();
        session.run_up_to(2).unwrap();
        // ...then simulate a crash that appended the remaining two lines
        // (accepted def + closed) but never updated the checkpoint.
        let tail = plan.prefix_bytes(plan.receipts.len() as u64)[plan.prefix_len(3)..].to_vec();
        {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&paths.output)
                .unwrap();
            file.write_all(&tail).unwrap();
            file.sync_data().unwrap();
        }
        // Reopen: the complete tail is adopted, migration is already complete.
        let report = migrate_files(&source, paths.clone(), opts).unwrap();
        assert!(report.complete);
        assert!(report.resumed);
        assert_eq!(
            fs::read(&paths.output).unwrap(),
            plan.prefix_bytes(plan.receipts.len() as u64)
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn half_written_tail_line_is_truncated_and_rewritten() {
        let dir = temp_dir("crash-partial");
        let source = write_source(&dir, &sample_records());
        let paths = MigrationPaths::for_output(dir.join("v2.log"));
        let opts = MigrationOptions::default();
        let (bytes, records) = super::super::source::read_legacy_source(&source).unwrap();
        let plan = MigrationPlan::build(
            records,
            bytes.len() as u64,
            digest64(&bytes),
            opts.namespace,
            source.clone(),
        )
        .unwrap();
        let mut session =
            MigrationSession::start(plan.clone(), paths.clone(), opts.clone()).unwrap();
        session.run_up_to(2).unwrap();
        // Append a fragment of the next line with no newline.
        let next_line = format!("{}\n", plan.receipts[3].line());
        let fragment = &next_line.as_bytes()[..next_line.len() - 5];
        {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&paths.output)
                .unwrap();
            file.write_all(fragment).unwrap();
            file.sync_data().unwrap();
        }
        let report = migrate_files(&source, paths.clone(), opts).unwrap();
        assert!(report.complete);
        assert_eq!(
            fs::read(&paths.output).unwrap(),
            plan.prefix_bytes(plan.receipts.len() as u64)
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn changed_source_is_rejected_by_resume() {
        let dir = temp_dir("changed");
        let source = write_source(&dir, &sample_records());
        let paths = MigrationPaths::for_output(dir.join("v2.log"));
        migrate_files(&source, paths.clone(), MigrationOptions::default()).unwrap();
        fs::write(
            &source,
            "# changed\n1\t9\t9\t0000000000000001\tw\tdelivered:1\n",
        )
        .unwrap();
        let error = migrate_files(&source, paths, MigrationOptions::default());
        assert!(error.is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restart_replaces_previous_output() {
        let dir = temp_dir("restart");
        let source = write_source(&dir, &sample_records());
        let paths = MigrationPaths::for_output(dir.join("v2.log"));
        migrate_files(&source, paths.clone(), MigrationOptions::default()).unwrap();
        let opts = MigrationOptions {
            restart: true,
            ..MigrationOptions::default()
        };
        let report = migrate_files(&source, paths.clone(), opts).unwrap();
        assert!(report.complete);
        assert!(report.restarted);
        assert!(!report.resumed);
        fs::remove_dir_all(&dir).ok();
    }
}

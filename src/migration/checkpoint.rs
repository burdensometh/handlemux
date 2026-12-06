//! Checksummed migration checkpoint: the resumability marker.
//!
//! The checkpoint is a fixed-layout, digest-trailed binary record in the same
//! style as [`crate::verify::checkpoint::VerificationCheckpoint`].  It records
//! exactly how much of the v1 source has been durably migrated and the exact
//! byte/digest prefix of the v2 output, so a restart can detect a changed
//! source, adopt a batch that was appended but not yet checkpointed, and
//! truncate a half-written tail line.

use crate::{digest64, Error, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub const MIGRATION_CHECKPOINT_VERSION: u8 = 1;

/// Durable migration progress.  All integer fields are big-endian.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MigrationCheckpoint {
    pub version: u8,
    /// Migration namespace boot nonce used for assigned identities.
    pub namespace: u64,
    /// Length of the v1 source bytes at plan time.
    pub source_len: u64,
    /// FNV digest of the v1 source bytes.
    pub source_digest: u64,
    /// Number of v1 data records durably covered by the output prefix.
    pub processed_records: u64,
    /// Number of v2 receipt lines in the durable output prefix.
    pub output_last_sequence: u64,
    /// Byte length of the durable output prefix.
    pub output_prefix_len: u64,
    /// FNV digest of the output prefix bytes.
    pub output_prefix_digest: u64,
    /// Whether every source record has been migrated.
    pub complete: bool,
}

impl MigrationCheckpoint {
    pub fn fresh(namespace: u64, source_len: u64, source_digest: u64) -> Self {
        Self {
            version: MIGRATION_CHECKPOINT_VERSION,
            namespace,
            source_len,
            source_digest,
            processed_records: 0,
            output_last_sequence: 0,
            output_prefix_len: 0,
            output_prefix_digest: 0,
            complete: false,
        }
    }

    pub fn with_progress(
        &self,
        processed_records: u64,
        output_last_sequence: u64,
        output_prefix_len: u64,
        output_prefix_digest: u64,
        complete: bool,
    ) -> Self {
        Self {
            version: self.version,
            namespace: self.namespace,
            source_len: self.source_len,
            source_digest: self.source_digest,
            processed_records,
            output_last_sequence,
            output_prefix_len,
            output_prefix_digest,
            complete,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(58);
        body.push(self.version);
        body.extend_from_slice(&self.namespace.to_be_bytes());
        body.extend_from_slice(&self.source_len.to_be_bytes());
        body.extend_from_slice(&self.source_digest.to_be_bytes());
        body.extend_from_slice(&self.processed_records.to_be_bytes());
        body.extend_from_slice(&self.output_last_sequence.to_be_bytes());
        body.extend_from_slice(&self.output_prefix_len.to_be_bytes());
        body.extend_from_slice(&self.output_prefix_digest.to_be_bytes());
        body.push(u8::from(self.complete));
        let digest = digest64(&body);
        let mut output = body;
        output.extend_from_slice(&digest.to_be_bytes());
        output
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const BODY_LEN: usize = 1 + 8 * 7 + 1;
        if bytes.len() < BODY_LEN + 8 {
            return Err(Error::Invariant("truncated migration checkpoint".into()));
        }
        let body_len = bytes.len() - 8;
        let mut digest_raw = [0u8; 8];
        digest_raw.copy_from_slice(&bytes[body_len..]);
        if digest64(&bytes[..body_len]) != u64::from_be_bytes(digest_raw) {
            return Err(Error::Invariant(
                "migration checkpoint digest mismatch".into(),
            ));
        }
        let mut cursor = 0;
        let version = bytes[cursor];
        cursor += 1;
        if version != MIGRATION_CHECKPOINT_VERSION {
            return Err(Error::Invariant(format!(
                "unsupported migration checkpoint version {version}"
            )));
        }
        let take = |cursor: &mut usize| -> u64 {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[*cursor..*cursor + 8]);
            *cursor += 8;
            u64::from_be_bytes(raw)
        };
        let namespace = take(&mut cursor);
        let source_len = take(&mut cursor);
        let source_digest = take(&mut cursor);
        let processed_records = take(&mut cursor);
        let output_last_sequence = take(&mut cursor);
        let output_prefix_len = take(&mut cursor);
        let output_prefix_digest = take(&mut cursor);
        let complete = match bytes[cursor] {
            0 => false,
            1 => true,
            value => {
                return Err(Error::Invariant(format!(
                    "invalid migration checkpoint complete flag {value}"
                )))
            }
        };
        cursor += 1;
        if cursor != body_len {
            return Err(Error::Invariant(
                "migration checkpoint trailing bytes".into(),
            ));
        }
        Ok(Self {
            version,
            namespace,
            source_len,
            source_digest,
            processed_records,
            output_last_sequence,
            output_prefix_len,
            output_prefix_digest,
            complete,
        })
    }
}

/// Load and validate a checkpoint file.  A missing file is reported as
/// `Ok(None)` so the engine can start a fresh migration.
pub fn load(path: &Path) -> Result<Option<MigrationCheckpoint>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(MigrationCheckpoint::decode(&bytes)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Atomically persist a checkpoint: write a sibling temp file, fsync it,
/// rename over the target, then fsync the containing directory.
pub fn save_atomic(path: &Path, checkpoint: &MigrationCheckpoint) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp = path.with_file_name(format!(
        ".{}.tmp",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "checkpoint".into())
    ));
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&temp)?;
        file.write_all(&checkpoint.encode())?;
        file.sync_data()?;
    }
    fs::rename(&temp, path)?;
    sync_parent(path)?;
    Ok(())
}

fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        if let Some(parent) = path.parent() {
            if let Ok(dir) = OpenOptions::new().read(true).open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_round_trip() {
        let ckpt = MigrationCheckpoint::fresh(0x1234, 42, 0xdead_beef);
        let updated = ckpt.with_progress(7, 11, 900, 0x1234_5678, false);
        assert_eq!(
            MigrationCheckpoint::decode(&updated.encode()).unwrap(),
            updated
        );
    }

    #[test]
    fn checkpoint_detects_corruption() {
        let ckpt = MigrationCheckpoint::fresh(1, 2, 3).with_progress(1, 2, 3, 4, true);
        let mut bytes = ckpt.encode();
        bytes[10] ^= 0xff;
        assert!(MigrationCheckpoint::decode(&bytes).is_err());
    }

    #[test]
    fn atomic_save_and_load() {
        let dir = std::env::temp_dir().join(format!(
            "handlemux-ckpt-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mig.ckpt");
        let ckpt = MigrationCheckpoint::fresh(9, 100, 100);
        save_atomic(&path, &ckpt).unwrap();
        assert_eq!(load(&path).unwrap(), Some(ckpt));
        fs::remove_dir_all(&dir).ok();
    }
}

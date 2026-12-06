//! Parsing of the authentic v1 receipt TSV.
//!
//! v1 rows have exactly six tab-separated fields:
//! `1 \t sequence \t accept_generation \t socket_cookie_hex \t worker \t outcome`.
//! Lines beginning with `#` and blank lines are ignored, exactly as the
//! baseline `read_legacy_v1` compatibility reader does.  This module keeps the
//! physical source line number so a migrated receipt can carry its provenance
//! back to the exact historical row.

use crate::{Error, Result};
use std::fs;
use std::io::{BufRead, BufReader, Cursor};
use std::path::Path;

/// One parsed v1 receipt row with its physical line in the source file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyRecord {
    /// 1-based physical line number in the source file (comments count).
    pub physical_line: usize,
    /// v1-local sequence number (not the migration output sequence).
    pub sequence: u64,
    /// Accept generation recorded by the v1 writer ("接入代").
    pub generation: u64,
    /// Linux `SO_COOKIE` value, preserved verbatim.
    pub socket_cookie: u64,
    /// Worker name recorded on the row.
    pub worker: String,
    /// Free-form v1 outcome, e.g. `claimed` or `delivered:12`.
    pub outcome: String,
}

/// Read a v1 source file together with its raw bytes (the bytes are hashed
/// into the migration checkpoint so a changed source can never be resumed
/// against stale progress).
pub fn read_legacy_source(path: &Path) -> Result<(Vec<u8>, Vec<LegacyRecord>)> {
    let bytes = fs::read(path)?;
    let records = parse_legacy_bytes(&bytes)?;
    Ok((bytes, records))
}

/// Parse v1 TSV bytes.
pub fn parse_legacy_bytes(bytes: &[u8]) -> Result<Vec<LegacyRecord>> {
    let reader = BufReader::new(Cursor::new(bytes));
    let mut records = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        let physical_line = index + 1;
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split('\t').collect();
        if fields.len() != 6 || fields[0] != "1" {
            return Err(Error::Invariant(format!(
                "invalid v1 receipt at source line {physical_line}: expected 6 fields with version 1"
            )));
        }
        let sequence = fields[1].parse().map_err(|_| {
            Error::Invariant(format!("invalid v1 sequence at line {physical_line}"))
        })?;
        let generation = fields[2].parse().map_err(|_| {
            Error::Invariant(format!("invalid v1 generation at line {physical_line}"))
        })?;
        let socket_cookie = u64::from_str_radix(fields[3], 16).map_err(|_| {
            Error::Invariant(format!("invalid v1 socket cookie at line {physical_line}"))
        })?;
        records.push(LegacyRecord {
            physical_line,
            sequence,
            generation,
            socket_cookie,
            worker: fields[4].to_owned(),
            outcome: fields[5].to_owned(),
        });
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../../fixtures/legacy/receipts-v1.tsv");

    #[test]
    fn parses_authentic_fixture_with_line_numbers() {
        let records = parse_legacy_bytes(FIXTURE).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].physical_line, 2);
        assert_eq!(records[0].generation, 7);
        assert_eq!(records[0].socket_cookie, 0xabc);
        assert_eq!(records[0].worker, "worker-old");
        assert_eq!(records[0].outcome, "claimed");
        assert_eq!(records[2].physical_line, 4);
        assert_eq!(records[2].generation, 8);
        assert_eq!(records[2].socket_cookie, 0xdef);
    }

    #[test]
    fn rejects_wrong_field_count() {
        let bad = b"1\t1\t7\tabc\tworker\n";
        assert!(parse_legacy_bytes(bad).is_err());
    }
}

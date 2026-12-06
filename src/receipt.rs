//! Append-only receipts and legacy v1 sample compatibility.

use crate::identity::ConnectionId;
use crate::{digest64, Error, Result};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiptKind {
    Accepted,
    Queued,
    Offered,
    /// Durable publish intent: the proof that will be claimed, written
    /// before the descriptor may leave the coordinator.
    ClaimIntent,
    Claimed,
    Delivered,
    Closed,
    Rejected,
    Revoked,
}

impl fmt::Display for ReceiptKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            ReceiptKind::Accepted => "accepted",
            ReceiptKind::Queued => "queued",
            ReceiptKind::Offered => "offered",
            ReceiptKind::ClaimIntent => "intent",
            ReceiptKind::Claimed => "claimed",
            ReceiptKind::Delivered => "delivered",
            ReceiptKind::Closed => "closed",
            ReceiptKind::Rejected => "rejected",
            ReceiptKind::Revoked => "revoked",
        };
        f.write_str(text)
    }
}

impl FromStr for ReceiptKind {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "accepted" => Ok(Self::Accepted),
            "queued" => Ok(Self::Queued),
            "offered" => Ok(Self::Offered),
            "intent" => Ok(Self::ClaimIntent),
            "claimed" => Ok(Self::Claimed),
            "delivered" => Ok(Self::Delivered),
            "closed" => Ok(Self::Closed),
            "rejected" => Ok(Self::Rejected),
            "revoked" => Ok(Self::Revoked),
            _ => Err(Error::Invariant(format!("unknown receipt kind {value}"))),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub sequence: u64,
    pub unix_nanos: u128,
    pub kind: ReceiptKind,
    pub connection: ConnectionId,
    pub lease_epoch: u64,
    pub worker: String,
    pub delivered_bytes: u64,
    pub detail: String,
}

impl Receipt {
    fn body(&self) -> String {
        format!(
            "2\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.sequence,
            self.unix_nanos,
            self.kind,
            self.connection,
            self.lease_epoch,
            escape(&self.worker),
            self.delivered_bytes,
            escape(&self.detail)
        )
    }

    pub fn line(&self) -> String {
        let body = self.body();
        format!("{body}\t{:016x}", digest64(body.as_bytes()))
    }

    pub fn parse(line: &str) -> Result<Self> {
        let fields: Vec<_> = line.trim_end().split('\t').collect();
        if fields.len() != 10 || fields[0] != "2" {
            return Err(Error::Invariant("invalid v2 receipt field count".into()));
        }
        let body = fields[..9].join("\t");
        let expected = u64::from_str_radix(fields[9], 16)
            .map_err(|_| Error::Invariant("invalid receipt digest".into()))?;
        if digest64(body.as_bytes()) != expected {
            return Err(Error::Invariant("receipt digest mismatch".into()));
        }
        Ok(Self {
            sequence: fields[1]
                .parse()
                .map_err(|_| Error::Invariant("invalid receipt sequence".into()))?,
            unix_nanos: fields[2]
                .parse()
                .map_err(|_| Error::Invariant("invalid receipt timestamp".into()))?,
            kind: fields[3].parse()?,
            connection: fields[4].parse()?,
            lease_epoch: fields[5]
                .parse()
                .map_err(|_| Error::Invariant("invalid receipt lease epoch".into()))?,
            worker: unescape(fields[6])?,
            delivered_bytes: fields[7]
                .parse()
                .map_err(|_| Error::Invariant("invalid delivered byte count".into()))?,
            detail: unescape(fields[8])?,
        })
    }
}

fn escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'%' | b'\t' | b'\n' | b'\r' => output.push_str(&format!("%{byte:02X}")),
            _ => output.push(byte as char),
        }
    }
    output
}

fn unescape(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut cursor = 0;
    while cursor < bytes.len() {
        if bytes[cursor] != b'%' {
            output.push(bytes[cursor]);
            cursor += 1;
            continue;
        }
        if cursor + 2 >= bytes.len() {
            return Err(Error::Invariant("truncated receipt escape".into()));
        }
        let hex = std::str::from_utf8(&bytes[cursor + 1..cursor + 3])
            .map_err(|_| Error::Invariant("invalid receipt escape".into()))?;
        output.push(
            u8::from_str_radix(hex, 16)
                .map_err(|_| Error::Invariant("invalid receipt escape".into()))?,
        );
        cursor += 3;
    }
    String::from_utf8(output).map_err(|_| Error::Invariant("receipt text not UTF-8".into()))
}

#[derive(Debug)]
pub struct ReceiptLog {
    path: PathBuf,
    next_sequence: u64,
}

impl ReceiptLog {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let entries = if path.exists() {
            read_all(&path)?
        } else {
            Vec::new()
        };
        let next_sequence = entries.last().map(|entry| entry.sequence + 1).unwrap_or(1);
        Ok(Self { path, next_sequence })
    }

    pub fn append(
        &mut self,
        kind: ReceiptKind,
        connection: ConnectionId,
        lease_epoch: u64,
        worker: impl Into<String>,
        delivered_bytes: u64,
        detail: impl Into<String>,
    ) -> Result<Receipt> {
        let receipt = Receipt {
            sequence: self.next_sequence,
            unix_nanos: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Invariant("clock before Unix epoch".into()))?
                .as_nanos(),
            kind,
            connection,
            lease_epoch,
            worker: worker.into(),
            delivered_bytes,
            detail: detail.into(),
        };
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{}", receipt.line())?;
        file.sync_data()?;
        self.next_sequence += 1;
        Ok(receipt)
    }

    pub fn read(&self) -> Result<Vec<Receipt>> {
        read_all(&self.path)
    }
}

fn read_all(path: &Path) -> Result<Vec<Receipt>> {
    let file = match File::open(path) {
        Ok(file) => file,
        // A log that has not been created yet is simply empty.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut output = Vec::new();
    for (index, line) in BufReader::new(file).lines().enumerate() {
        let line = line?;
        let receipt = Receipt::parse(&line).map_err(|error| {
            Error::Invariant(format!("{} at receipt line {}", error, index + 1))
        })?;
        let expected = output.last().map(|entry: &Receipt| entry.sequence + 1).unwrap_or(1);
        if receipt.sequence != expected {
            return Err(Error::Invariant(format!(
                "receipt sequence {} follows {}",
                receipt.sequence,
                expected.saturating_sub(1)
            )));
        }
        output.push(receipt);
    }
    Ok(output)
}

/// Read a real v1 sample generated by the legacy writer.  It intentionally
/// yields a compatibility view rather than fabricating v2 lease facts.
pub fn read_legacy_v1(path: &Path) -> Result<Vec<LegacyReceipt>> {
    let file = File::open(path)?;
    let mut output = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line?;
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split('\t').collect();
        if fields.len() != 6 || fields[0] != "1" {
            return Err(Error::Invariant("invalid v1 receipt".into()));
        }
        output.push(LegacyReceipt {
            sequence: fields[1]
                .parse()
                .map_err(|_| Error::Invariant("invalid v1 sequence".into()))?,
            generation: fields[2]
                .parse()
                .map_err(|_| Error::Invariant("invalid v1 generation".into()))?,
            socket_cookie: u64::from_str_radix(fields[3], 16)
                .map_err(|_| Error::Invariant("invalid v1 cookie".into()))?,
            worker: fields[4].to_owned(),
            outcome: fields[5].to_owned(),
        });
    }
    Ok(output)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyReceipt {
    pub sequence: u64,
    pub generation: u64,
    pub socket_cookie: u64,
    pub worker: String,
    pub outcome: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_round_trip_and_digest() {
        let receipt = Receipt {
            sequence: 1,
            unix_nanos: 2,
            kind: ReceiptKind::Delivered,
            connection: ConnectionId::new(1, 2, 3, 4).unwrap(),
            lease_epoch: 5,
            worker: "worker\t1".into(),
            delivered_bytes: 8,
            detail: "ok\nnext".into(),
        };
        assert_eq!(Receipt::parse(&receipt.line()).unwrap(), receipt);
    }
}

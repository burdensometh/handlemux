//! Text control messages carried beside descriptor envelopes.

use crate::identity::ConnectionId;
use crate::{Error, Result};
use std::str::FromStr;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlMessage {
    Ack {
        connection: ConnectionId,
        lease_epoch: u64,
        worker: String,
        token: u64,
    },
    Progress {
        connection: ConnectionId,
        lease_epoch: u64,
        delivered_bytes: u64,
    },
    Complete {
        connection: ConnectionId,
        lease_epoch: u64,
        frames: u64,
        delivered_bytes: u64,
        digest: u64,
    },
    Reject {
        connection: ConnectionId,
        lease_epoch: u64,
        code: String,
    },
}

impl ControlMessage {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ack { .. } => "ACK",
            Self::Progress { .. } => "PROGRESS",
            Self::Complete { .. } => "COMPLETE",
            Self::Reject { .. } => "REJECT",
        }
    }

    pub fn line(&self) -> String {
        match self {
            Self::Ack {
                connection,
                lease_epoch,
                worker,
                token,
            } => format!(
                "ACK\t{connection}\t{lease_epoch}\t{}\t{token:016x}",
                escape(worker)
            ),
            Self::Progress {
                connection,
                lease_epoch,
                delivered_bytes,
            } => format!("PROGRESS\t{connection}\t{lease_epoch}\t{delivered_bytes}"),
            Self::Complete {
                connection,
                lease_epoch,
                frames,
                delivered_bytes,
                digest,
            } => format!(
                "COMPLETE\t{connection}\t{lease_epoch}\t{frames}\t{delivered_bytes}\t{digest:016x}"
            ),
            Self::Reject {
                connection,
                lease_epoch,
                code,
            } => format!("REJECT\t{connection}\t{lease_epoch}\t{}", escape(code)),
        }
    }

    pub fn parse(line: &str) -> Result<Self> {
        let fields: Vec<_> = line.trim_end().split('\t').collect();
        let field = |index: usize| {
            fields
                .get(index)
                .copied()
                .ok_or_else(|| Error::InvalidEnvelope("control message missing field".into()))
        };
        let connection = || ConnectionId::from_str(field(1)?) ;
        let epoch = || {
            field(2)?
                .parse::<u64>()
                .map_err(|_| Error::InvalidEnvelope("invalid control epoch".into()))
        };
        match field(0)? {
            "ACK" if fields.len() == 5 => Ok(Self::Ack {
                connection: connection()?,
                lease_epoch: epoch()?,
                worker: unescape(field(3)?)?,
                token: u64::from_str_radix(field(4)?, 16)
                    .map_err(|_| Error::InvalidEnvelope("invalid ack token".into()))?,
            }),
            "PROGRESS" if fields.len() == 4 => Ok(Self::Progress {
                connection: connection()?,
                lease_epoch: epoch()?,
                delivered_bytes: field(3)?
                    .parse()
                    .map_err(|_| Error::InvalidEnvelope("invalid progress bytes".into()))?,
            }),
            "COMPLETE" if fields.len() == 6 => Ok(Self::Complete {
                connection: connection()?,
                lease_epoch: epoch()?,
                frames: field(3)?
                    .parse()
                    .map_err(|_| Error::InvalidEnvelope("invalid completed frames".into()))?,
                delivered_bytes: field(4)?
                    .parse()
                    .map_err(|_| Error::InvalidEnvelope("invalid completed bytes".into()))?,
                digest: u64::from_str_radix(field(5)?, 16)
                    .map_err(|_| Error::InvalidEnvelope("invalid completion digest".into()))?,
            }),
            "REJECT" if fields.len() == 4 => Ok(Self::Reject {
                connection: connection()?,
                lease_epoch: epoch()?,
                code: unescape(field(3)?)?,
            }),
            kind => Err(Error::InvalidEnvelope(format!(
                "invalid {kind} control message"
            ))),
        }
    }
}

fn escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'%' | b'\t' | b'\r' | b'\n' => output.push_str(&format!("%{byte:02X}")),
            _ => output.push(byte as char),
        }
    }
    output
}

fn unescape(value: &str) -> Result<String> {
    let mut output = Vec::new();
    let bytes = value.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        if bytes[cursor] != b'%' {
            output.push(bytes[cursor]);
            cursor += 1;
        } else {
            if cursor + 2 >= bytes.len() {
                return Err(Error::InvalidEnvelope("truncated control escape".into()));
            }
            let text = std::str::from_utf8(&bytes[cursor + 1..cursor + 3])
                .map_err(|_| Error::InvalidEnvelope("invalid control escape".into()))?;
            output.push(
                u8::from_str_radix(text, 16)
                    .map_err(|_| Error::InvalidEnvelope("invalid control escape".into()))?,
            );
            cursor += 3;
        }
    }
    String::from_utf8(output)
        .map_err(|_| Error::InvalidEnvelope("control field is not UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_round_trip() {
        let message = ControlMessage::Ack {
            connection: ConnectionId::new(1, 2, 3, 4).unwrap(),
            lease_epoch: 8,
            worker: "worker\tone".into(),
            token: 9,
        };
        assert_eq!(ControlMessage::parse(&message.line()).unwrap(), message);
    }
}

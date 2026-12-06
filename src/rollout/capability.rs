//! Mixed-version protocol capability handshake.
//!
//! Before any descriptor is transferred, daemon and worker exchange text
//! `HELLO` lines describing the wire protocol, envelope versions and optional
//! capabilities each side implements.  Negotiation is a pure function so the
//! rollout decision can be unit-tested without processes or sockets.

use crate::handoff::ENVELOPE_VERSION;
use crate::{Error, Result};
use std::collections::BTreeSet;

/// Wire protocol revision for the text control channel plus `SCM_RIGHTS`
/// framing.  Bumped only when an on-the-wire incompatibility is introduced.
pub const PROTOCOL_VERSION: u32 = 1;

/// Capability tokens understood by this build.
pub const CAP_SCM_RIGHTS: &str = "scm-rights";
pub const CAP_FRAMED_ECHO: &str = "framed-echo";
pub const CAP_ENVELOPE_REJECT: &str = "envelope-reject";
pub const CAP_ROLLOUT_HANDSHAKE: &str = "rollout-handshake";

/// Capabilities a worker must offer before it may own a live descriptor.
pub const REQUIRED_CAPABILITIES: &[&str] = &[
    CAP_SCM_RIGHTS,
    CAP_FRAMED_ECHO,
    CAP_ENVELOPE_REJECT,
    CAP_ROLLOUT_HANDSHAKE,
];

/// One side's self description, exchanged before the first envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityAdvertisement {
    pub role: String,
    pub identity: String,
    pub protocol_version: u32,
    pub envelope_versions: BTreeSet<u8>,
    pub capabilities: BTreeSet<String>,
}

impl CapabilityAdvertisement {
    /// Advertisement emitted by this daemon build.
    pub fn daemon(identity: impl Into<String>) -> Self {
        Self {
            role: "daemon".into(),
            identity: identity.into(),
            protocol_version: PROTOCOL_VERSION,
            envelope_versions: BTreeSet::from([ENVELOPE_VERSION]),
            capabilities: REQUIRED_CAPABILITIES.iter().map(|item| (*item).to_owned()).collect(),
        }
    }

    /// Advertisement emitted by this worker build.  `software` lets a
    /// mixed-version rollout carry a distinct candidate binary version.
    pub fn worker(identity: impl Into<String>, software: impl Into<String>) -> Self {
        Self {
            role: "worker".into(),
            identity: identity.into(),
            protocol_version: PROTOCOL_VERSION,
            envelope_versions: BTreeSet::from([ENVELOPE_VERSION]),
            capabilities: REQUIRED_CAPABILITIES
                .iter()
                .map(|item| (*item).to_owned())
                .chain(std::iter::once(format!("software={}", software.into())))
                .collect(),
        }
    }

    /// `HELLO\trole\tidentity\tprotocol\tenvelopes\tcaps`
    pub fn line(&self) -> String {
        let envelopes = self
            .envelope_versions
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let caps = self
            .capabilities
            .iter()
            .map(|capability| escape(capability))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "HELLO\t{}\t{}\t{}\t{}\t{}",
            escape(&self.role),
            escape(&self.identity),
            self.protocol_version,
            envelopes,
            caps
        )
    }

    pub fn parse(line: &str) -> Result<Self> {
        let fields: Vec<_> = line.trim_end().split('\t').collect();
        if fields.len() != 6 || fields[0] != "HELLO" {
            return Err(Error::InvalidEnvelope(format!(
                "malformed capability handshake {line:?}"
            )));
        }
        let role = unescape(fields[1])?;
        if role.is_empty() {
            return Err(Error::InvalidEnvelope("empty handshake role".into()));
        }
        let identity = unescape(fields[2])?;
        if identity.is_empty() {
            return Err(Error::InvalidEnvelope("empty handshake identity".into()));
        }
        let protocol_version = fields[3]
            .parse::<u32>()
            .map_err(|_| Error::InvalidEnvelope("invalid handshake protocol version".into()))?;
        let envelope_versions = parse_csv(fields[4])?
            .into_iter()
            .map(|value| {
                value
                    .parse::<u8>()
                    .map_err(|_| Error::InvalidEnvelope("invalid envelope version".into()))
            })
            .collect::<Result<BTreeSet<u8>>>()?;
        if envelope_versions.is_empty() {
            return Err(Error::InvalidEnvelope(
                "handshake offers no envelope versions".into(),
            ));
        }
        // Each capability is escaped individually on the wire; the field
        // itself is a plain comma-separated list and must not be pre-unescaped.
        let capabilities = fields[5]
            .split(',')
            .filter(|value| !value.is_empty())
            .map(unescape)
            .collect::<Result<BTreeSet<String>>>()?;
        Ok(Self {
            role,
            identity,
            protocol_version,
            envelope_versions,
            capabilities,
        })
    }
}

/// The negotiated contract recorded as rollout evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiatedContract {
    pub protocol_version: u32,
    pub envelope_version: u8,
    pub capabilities: BTreeSet<String>,
}

/// Why a candidate handshake could not be admitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NegotiationError {
    RoleMismatch { expected: String, actual: String },
    ProtocolMismatch { daemon: u32, candidate: u32 },
    NoCommonEnvelope { daemon: Vec<u8>, candidate: Vec<u8> },
    MissingCapabilities(Vec<String>),
}

impl NegotiationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::RoleMismatch { .. } => "role_mismatch",
            Self::ProtocolMismatch { .. } => "protocol_mismatch",
            Self::NoCommonEnvelope { .. } => "no_common_envelope",
            Self::MissingCapabilities(_) => "missing_capability",
        }
    }
}

impl std::fmt::Display for NegotiationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RoleMismatch { expected, actual } => {
                write!(f, "expected {expected} advertisement, got {actual}")
            }
            Self::ProtocolMismatch { daemon, candidate } => write!(
                f,
                "protocol version mismatch: daemon {daemon}, candidate {candidate}"
            ),
            Self::NoCommonEnvelope { daemon, candidate } => write!(
                f,
                "no common envelope version: daemon {daemon:?}, candidate {candidate:?}"
            ),
            Self::MissingCapabilities(caps) => {
                write!(f, "candidate missing required capabilities: {}", caps.join(","))
            }
        }
    }
}

/// Pure negotiation: the daemon only admits a candidate speaking the same
/// control protocol, sharing at least one envelope version, and implementing
/// every required capability.
pub fn negotiate(
    daemon: &CapabilityAdvertisement,
    candidate: &CapabilityAdvertisement,
) -> std::result::Result<NegotiatedContract, NegotiationError> {
    if candidate.role != "worker" {
        return Err(NegotiationError::RoleMismatch {
            expected: "worker".into(),
            actual: candidate.role.clone(),
        });
    }
    if candidate.protocol_version != daemon.protocol_version {
        return Err(NegotiationError::ProtocolMismatch {
            daemon: daemon.protocol_version,
            candidate: candidate.protocol_version,
        });
    }
    let common_envelope = daemon
        .envelope_versions
        .intersection(&candidate.envelope_versions)
        .next()
        .copied();
    let Some(envelope_version) = common_envelope else {
        return Err(NegotiationError::NoCommonEnvelope {
            daemon: daemon.envelope_versions.iter().copied().collect(),
            candidate: candidate.envelope_versions.iter().copied().collect(),
        });
    };
    let missing: Vec<String> = REQUIRED_CAPABILITIES
        .iter()
        .map(|item| (*item).to_owned())
        .filter(|required| !candidate.capabilities.contains(required))
        .collect();
    if !missing.is_empty() {
        return Err(NegotiationError::MissingCapabilities(missing));
    }
    let capabilities = daemon
        .capabilities
        .intersection(&candidate.capabilities)
        .cloned()
        .collect();
    Ok(NegotiatedContract {
        protocol_version: daemon.protocol_version,
        envelope_version,
        capabilities,
    })
}

fn parse_csv(text: &str) -> Result<Vec<String>> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    text.split(',')
        .map(|value| unescape(value))
        .collect()
}

fn escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'%' | b'\t' | b'\r' | b'\n' | b',' => output.push_str(&format!("%{byte:02X}")),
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
            return Err(Error::InvalidEnvelope("truncated handshake escape".into()));
        }
        let text = std::str::from_utf8(&bytes[cursor + 1..cursor + 3])
            .map_err(|_| Error::InvalidEnvelope("invalid handshake escape".into()))?;
        output.push(
            u8::from_str_radix(text, 16)
                .map_err(|_| Error::InvalidEnvelope("invalid handshake escape".into()))?,
        );
        cursor += 3;
    }
    String::from_utf8(output).map_err(|_| Error::InvalidEnvelope("handshake field not UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_advertisements_negotiate() {
        let daemon = CapabilityAdvertisement::daemon("daemon-1");
        let worker = CapabilityAdvertisement::worker("worker-2", "2.1.0");
        let contract = negotiate(&daemon, &worker).unwrap();
        assert_eq!(contract.protocol_version, PROTOCOL_VERSION);
        assert_eq!(contract.envelope_version, ENVELOPE_VERSION);
        assert!(contract.capabilities.contains(CAP_ROLLOUT_HANDSHAKE));
    }

    #[test]
    fn older_protocol_is_rejected() {
        let daemon = CapabilityAdvertisement::daemon("daemon-1");
        let mut worker = CapabilityAdvertisement::worker("worker-2", "1.0.0");
        worker.protocol_version = PROTOCOL_VERSION - 1;
        let error = negotiate(&daemon, &worker).unwrap_err();
        assert_eq!(error.code(), "protocol_mismatch");
    }

    #[test]
    fn incompatible_envelope_is_rejected() {
        let daemon = CapabilityAdvertisement::daemon("daemon-1");
        let mut worker = CapabilityAdvertisement::worker("worker-2", "3.0.0");
        worker.envelope_versions = BTreeSet::from([ENVELOPE_VERSION + 9]);
        let error = negotiate(&daemon, &worker).unwrap_err();
        assert_eq!(error.code(), "no_common_envelope");
    }

    #[test]
    fn missing_capability_is_rejected() {
        let daemon = CapabilityAdvertisement::daemon("daemon-1");
        let mut worker = CapabilityAdvertisement::worker("worker-2", "1.0.0");
        worker.capabilities.remove(CAP_ENVELOPE_REJECT);
        let error = negotiate(&daemon, &worker).unwrap_err();
        assert_eq!(error.code(), "missing_capability");
        let NegotiationError::MissingCapabilities(missing) = error else {
            panic!("wrong error variant");
        };
        assert_eq!(missing, vec![CAP_ENVELOPE_REJECT.to_owned()]);
    }

    #[test]
    fn handshake_line_round_trips_escaped_fields() {
        let advert = CapabilityAdvertisement::worker("worker,1", "2.0\tbeta");
        let parsed = CapabilityAdvertisement::parse(&advert.line()).unwrap();
        assert_eq!(parsed, advert);
    }
}

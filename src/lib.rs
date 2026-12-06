//! HandleMux coordinates the identity and ownership of loopback TCP streams.
//!
//! The crate deliberately uses no third-party dependencies.  The Linux
//! `SCM_RIGHTS` adapter is kept in one module while the rest of the state
//! machine is ordinary safe Rust and can be tested deterministically.

pub mod controller;
pub mod generation;
pub mod handoff;
pub mod identity;
pub mod listener;
pub mod queue;
pub mod receipt;
pub mod verify;
pub mod worker;

use std::fmt;
use std::io;

/// Product-level result type.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors are classified at module boundaries so callers can make an
/// ownership decision without parsing operating-system strings.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    InvalidIdentity(String),
    InvalidEnvelope(String),
    QueueFull { capacity: usize },
    DuplicateConnection(String),
    UnknownConnection(String),
    StaleLease { expected: u64, actual: u64 },
    WrongWorker { expected: String, actual: String },
    GenerationClosed(u64),
    LateAcknowledgement { connection: String, generation: u64 },
    Invariant(String),
    Unsupported(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "io error: {err}"),
            Error::InvalidIdentity(msg) => write!(f, "invalid identity: {msg}"),
            Error::InvalidEnvelope(msg) => write!(f, "invalid handoff envelope: {msg}"),
            Error::QueueFull { capacity } => write!(f, "pending queue is full ({capacity})"),
            Error::DuplicateConnection(id) => write!(f, "duplicate connection {id}"),
            Error::UnknownConnection(id) => write!(f, "unknown connection {id}"),
            Error::StaleLease { expected, actual } => {
                write!(f, "stale lease epoch {actual}; expected {expected}")
            }
            Error::WrongWorker { expected, actual } => {
                write!(f, "worker {actual} does not own lease for {expected}")
            }
            Error::GenerationClosed(generation) => {
                write!(f, "accept generation {generation} no longer accepts claims")
            }
            Error::LateAcknowledgement {
                connection,
                generation,
            } => write!(
                f,
                "late acknowledgement for {connection} in generation {generation} cannot claim"
            ),
            Error::Invariant(msg) => write!(f, "invariant violated: {msg}"),
            Error::Unsupported(msg) => write!(f, "unsupported operation: {msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(value: io::Error) -> Self {
        Error::Io(value)
    }
}

/// Stable non-cryptographic digest used for accidental-corruption detection.
/// Security does not depend on this value: ownership is also checked against
/// the live lease, socket cookie and Unix peer credentials.
pub fn digest64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Encode bytes without pulling a formatting or serialization dependency.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

/// Decode lower- or upper-case hexadecimal text.
pub fn unhex(text: &str) -> Result<Vec<u8>> {
    if text.len() % 2 != 0 {
        return Err(Error::InvalidIdentity("odd-length hexadecimal text".into()));
    }
    fn nibble(value: u8) -> Option<u8> {
        match value {
            b'0'..=b'9' => Some(value - b'0'),
            b'a'..=b'f' => Some(value - b'a' + 10),
            b'A'..=b'F' => Some(value - b'A' + 10),
            _ => None,
        }
    }
    let input = text.as_bytes();
    let mut output = Vec::with_capacity(input.len() / 2);
    for pair in input.chunks_exact(2) {
        let high = nibble(pair[0])
            .ok_or_else(|| Error::InvalidIdentity("invalid hexadecimal digit".into()))?;
        let low = nibble(pair[1])
            .ok_or_else(|| Error::InvalidIdentity("invalid hexadecimal digit".into()))?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

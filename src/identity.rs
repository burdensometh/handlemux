//! Stable connection identity and endpoint fingerprints.

pub mod registry;

use crate::{digest64, hex, unhex, Error, Result};
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

/// Identity version written into receipts and handoff envelopes.
pub const IDENTITY_VERSION: u8 = 2;

/// A stable identity for one accepted open file description.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ConnectionId {
    pub boot_nonce: u64,
    pub accept_generation: u64,
    pub sequence: u64,
    pub socket_cookie: u64,
}

impl ConnectionId {
    pub const ENCODED_LEN: usize = 33;

    pub fn new(
        boot_nonce: u64,
        accept_generation: u64,
        sequence: u64,
        socket_cookie: u64,
    ) -> Result<Self> {
        if boot_nonce == 0 {
            return Err(Error::InvalidIdentity("boot nonce must be non-zero".into()));
        }
        if accept_generation == 0 {
            return Err(Error::InvalidIdentity(
                "accept generation must be non-zero".into(),
            ));
        }
        if sequence == 0 {
            return Err(Error::InvalidIdentity("sequence must be non-zero".into()));
        }
        if socket_cookie == 0 {
            return Err(Error::InvalidIdentity("socket cookie must be non-zero".into()));
        }
        Ok(Self {
            boot_nonce,
            accept_generation,
            sequence,
            socket_cookie,
        })
    }

    pub fn encode(self) -> [u8; Self::ENCODED_LEN] {
        let mut output = [0u8; Self::ENCODED_LEN];
        output[0] = IDENTITY_VERSION;
        output[1..9].copy_from_slice(&self.boot_nonce.to_be_bytes());
        output[9..17].copy_from_slice(&self.accept_generation.to_be_bytes());
        output[17..25].copy_from_slice(&self.sequence.to_be_bytes());
        output[25..33].copy_from_slice(&self.socket_cookie.to_be_bytes());
        output
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(Error::InvalidIdentity(format!(
                "expected {} bytes, got {}",
                Self::ENCODED_LEN,
                bytes.len()
            )));
        }
        if bytes[0] != IDENTITY_VERSION {
            return Err(Error::InvalidIdentity(format!(
                "unsupported version {}",
                bytes[0]
            )));
        }
        fn word(bytes: &[u8]) -> u64 {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(bytes);
            u64::from_be_bytes(raw)
        }
        Self::new(
            word(&bytes[1..9]),
            word(&bytes[9..17]),
            word(&bytes[17..25]),
            word(&bytes[25..33]),
        )
    }

    pub fn short(self) -> String {
        format!(
            "g{}-s{}-{:016x}",
            self.accept_generation, self.sequence, self.socket_cookie
        )
    }

    pub fn digest(self) -> u64 {
        digest64(&self.encode())
    }
}

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "hmx2_{}", hex(&self.encode()))
    }
}

impl FromStr for ConnectionId {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let encoded = value
            .strip_prefix("hmx2_")
            .ok_or_else(|| Error::InvalidIdentity("missing hmx2_ prefix".into()))?;
        Self::decode(&unhex(encoded)?)
    }
}

/// Addresses are kept alongside the kernel cookie.  They are not unique by
/// themselves, but are valuable evidence when a receipt is inspected later.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointFingerprint {
    pub local: SocketAddr,
    pub peer: SocketAddr,
}

impl EndpointFingerprint {
    pub fn new(local: SocketAddr, peer: SocketAddr) -> Result<Self> {
        if !local.ip().is_loopback() || !peer.ip().is_loopback() {
            return Err(Error::InvalidIdentity(
                "HandleMux only accepts loopback endpoint fingerprints".into(),
            ));
        }
        Ok(Self { local, peer })
    }

    pub fn canonical(&self) -> String {
        format!("{}>{}", self.peer, self.local)
    }

    pub fn digest(&self) -> u64 {
        digest64(self.canonical().as_bytes())
    }
}

/// Monotonic identity allocator for one coordinator boot.
#[derive(Debug)]
pub struct IdentityAllocator {
    boot_nonce: u64,
    generation: u64,
    next_sequence: u64,
}

impl IdentityAllocator {
    pub fn new(boot_nonce: u64, generation: u64) -> Result<Self> {
        if boot_nonce == 0 || generation == 0 {
            return Err(Error::InvalidIdentity(
                "allocator nonce and generation must be non-zero".into(),
            ));
        }
        Ok(Self {
            boot_nonce,
            generation,
            next_sequence: 1,
        })
    }

    pub fn for_process(generation: u64) -> Result<Self> {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::InvalidIdentity("clock before Unix epoch".into()))?;
        let pid = u64::from(std::process::id());
        let mixed = digest64(&[
            &time.as_nanos().to_be_bytes()[..],
            &pid.to_be_bytes()[..],
        ]
        .concat());
        Self::new(mixed.max(1), generation)
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn next(&mut self, socket_cookie: u64) -> Result<ConnectionId> {
        let sequence = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| Error::Invariant("connection sequence exhausted".into()))?;
        ConnectionId::new(
            self.boot_nonce,
            self.generation,
            sequence,
            socket_cookie,
        )
    }

    pub fn advance_generation(&mut self, generation: u64) -> Result<()> {
        if generation <= self.generation {
            return Err(Error::InvalidIdentity(format!(
                "generation must advance beyond {}",
                self.generation
            )));
        }
        self.generation = generation;
        self.next_sequence = 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_round_trip() {
        let id = ConnectionId::new(1, 2, 3, 4).unwrap();
        assert_eq!(id.to_string().parse::<ConnectionId>().unwrap(), id);
        assert_eq!(ConnectionId::decode(&id.encode()).unwrap(), id);
    }

    #[test]
    fn allocator_resets_sequence_on_generation() {
        let mut allocator = IdentityAllocator::new(7, 1).unwrap();
        assert_eq!(allocator.next(11).unwrap().sequence, 1);
        assert_eq!(allocator.next(12).unwrap().sequence, 2);
        allocator.advance_generation(2).unwrap();
        let id = allocator.next(13).unwrap();
        assert_eq!((id.accept_generation, id.sequence), (2, 1));
    }
}

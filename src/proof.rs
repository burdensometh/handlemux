//! Replayable claim proofs.
//!
//! A proof binds the five facts that make an ownership decision replayable:
//! the stable connection identity, the worker, the lease epoch, the ACK token
//! presented for that offer and the delivered-byte watermark observed when the
//! claim was published.  The textual form is embedded in the receipt detail
//! column, so the receipt checksum covers the proof as well as the mirror
//! columns (`connection`, `worker`, `lease_epoch`, `delivered_bytes`).

use crate::handoff::HandoffEnvelope;
use crate::identity::ConnectionId;
use crate::receipt::Receipt;
use crate::{digest64, hex, unhex, Error, Result};
use std::str::FromStr;

pub const PROOF_VERSION: u8 = 2;
pub const PROOF_PREFIX: &str = "proof2_";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimProof {
    pub connection: ConnectionId,
    pub worker: String,
    pub lease_epoch: u64,
    pub ack_token: u64,
    pub delivered_watermark: u64,
}

impl ClaimProof {
    pub fn new(
        connection: ConnectionId,
        worker: impl Into<String>,
        lease_epoch: u64,
        ack_token: u64,
        delivered_watermark: u64,
    ) -> Result<Self> {
        let worker = worker.into();
        if lease_epoch == 0 {
            return Err(Error::Invariant("claim proof needs a non-zero lease epoch".into()));
        }
        if ack_token == 0 {
            return Err(Error::Invariant("claim proof needs a non-zero ACK token".into()));
        }
        if worker.is_empty() || worker.len() > u16::MAX as usize {
            return Err(Error::Invariant("claim proof has an invalid worker name".into()));
        }
        Ok(Self {
            connection,
            worker,
            lease_epoch,
            ack_token,
            delivered_watermark,
        })
    }

    /// Build the proof the coordinator is allowed to publish for an offer.
    /// The ACK token is the one carried by the envelope, so a worker cannot
    /// substitute a different token for the same offer.
    pub fn for_envelope(envelope: &HandoffEnvelope) -> Result<Self> {
        Self::new(
            envelope.connection,
            envelope.worker.clone(),
            envelope.lease_epoch,
            envelope.ack_token(),
            envelope.delivered_watermark,
        )
    }

    fn body(&self) -> Vec<u8> {
        let worker = self.worker.as_bytes();
        let mut output = Vec::with_capacity(1 + ConnectionId::ENCODED_LEN + 26 + worker.len());
        output.push(PROOF_VERSION);
        output.extend_from_slice(&self.connection.encode());
        output.extend_from_slice(&self.lease_epoch.to_be_bytes());
        output.extend_from_slice(&self.ack_token.to_be_bytes());
        output.extend_from_slice(&self.delivered_watermark.to_be_bytes());
        output.extend_from_slice(&(worker.len() as u16).to_be_bytes());
        output.extend_from_slice(worker);
        output
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut output = self.body();
        output.extend_from_slice(&digest64(&output).to_be_bytes());
        output
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const FIXED: usize = 1 + ConnectionId::ENCODED_LEN + 8 + 8 + 8 + 2;
        if bytes.len() < FIXED + 8 {
            return Err(Error::Invariant("truncated claim proof".into()));
        }
        let split = bytes.len() - 8;
        let mut digest_raw = [0u8; 8];
        digest_raw.copy_from_slice(&bytes[split..]);
        if digest64(&bytes[..split]) != u64::from_be_bytes(digest_raw) {
            return Err(Error::Invariant("claim proof digest mismatch".into()));
        }
        if bytes[0] != PROOF_VERSION {
            return Err(Error::Invariant(format!(
                "unsupported claim proof version {}",
                bytes[0]
            )));
        }
        let mut cursor = 1;
        let connection = ConnectionId::decode(&bytes[cursor..cursor + ConnectionId::ENCODED_LEN])?;
        cursor += ConnectionId::ENCODED_LEN;
        fn take_u64(bytes: &[u8], cursor: &mut usize) -> u64 {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[*cursor..*cursor + 8]);
            *cursor += 8;
            u64::from_be_bytes(raw)
        }
        let lease_epoch = take_u64(bytes, &mut cursor);
        let ack_token = take_u64(bytes, &mut cursor);
        let delivered_watermark = take_u64(bytes, &mut cursor);
        let mut length_raw = [0u8; 2];
        length_raw.copy_from_slice(&bytes[cursor..cursor + 2]);
        cursor += 2;
        let worker_len = u16::from_be_bytes(length_raw) as usize;
        if cursor + worker_len != split {
            return Err(Error::Invariant("claim proof worker length mismatch".into()));
        }
        let worker = std::str::from_utf8(&bytes[cursor..split])
            .map_err(|_| Error::Invariant("claim proof worker is not UTF-8".into()))?
            .to_owned();
        Self::new(
            connection,
            worker,
            lease_epoch,
            ack_token,
            delivered_watermark,
        )
    }

    pub fn to_text(&self) -> String {
        format!("{PROOF_PREFIX}{}", hex(&self.encode()))
    }

    pub fn from_text(text: &str) -> Result<Self> {
        let encoded = text
            .strip_prefix(PROOF_PREFIX)
            .ok_or_else(|| Error::Invariant("claim proof lacks proof2_ prefix".into()))?;
        let bytes = unhex(encoded)
            .map_err(|_| Error::Invariant("claim proof is not hexadecimal".into()))?;
        Self::decode(&bytes)
    }

    /// Find the proof inside a receipt detail column.  The detail may carry
    /// additional human-readable fields after the proof.
    pub fn from_detail(detail: &str) -> Result<Self> {
        detail
            .split('\t')
            .find_map(|field| {
                field
                    .starts_with(PROOF_PREFIX)
                    .then(|| Self::from_text(field))
            })
            .ok_or_else(|| Error::Invariant("receipt detail lacks a claim proof".into()))?
    }

    /// Extract a proof and require the receipt mirror columns to agree with it.
    pub fn from_receipt(receipt: &Receipt) -> Result<Self> {
        let proof = Self::from_detail(&receipt.detail)?;
        if proof.connection != receipt.connection
            || proof.worker != receipt.worker
            || proof.lease_epoch != receipt.lease_epoch
            || proof.delivered_watermark != receipt.delivered_bytes
        {
            return Err(Error::Invariant(format!(
                "claim proof disagrees with receipt {}",
                receipt.sequence
            )));
        }
        Ok(proof)
    }

    pub fn digest(&self) -> u64 {
        digest64(&self.body())
    }

    /// True when the proof names exactly the facts of this offer envelope.
    pub fn binds(&self, envelope: &HandoffEnvelope) -> bool {
        self.connection == envelope.connection
            && self.worker == envelope.worker
            && self.lease_epoch == envelope.lease_epoch
            && self.ack_token == envelope.ack_token()
            && self.delivered_watermark == envelope.delivered_watermark
    }

    pub fn check_envelope(&self, envelope: &HandoffEnvelope) -> Result<()> {
        if self.binds(envelope) {
            Ok(())
        } else {
            Err(Error::InvalidEnvelope(format!(
                "claim proof does not bind offer {}",
                envelope.connection
            )))
        }
    }

    /// Detail column value written for `intent` and `claimed` receipts.
    pub fn detail(&self) -> String {
        format!("claim\t{}", self.to_text())
    }
}

impl FromStr for ClaimProof {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::from_text(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt::ReceiptKind;

    fn envelope() -> HandoffEnvelope {
        HandoffEnvelope::new(
            ConnectionId::new(7, 3, 9, 0xabc).unwrap(),
            4,
            "worker-1",
            12,
            0x55,
        )
        .unwrap()
    }

    #[test]
    fn proof_round_trips_and_binds_envelope() {
        let envelope = envelope();
        let proof = ClaimProof::for_envelope(&envelope).unwrap();
        assert!(proof.binds(&envelope));
        assert_eq!(ClaimProof::decode(&proof.encode()).unwrap(), proof);
        assert_eq!(ClaimProof::from_text(&proof.to_text()).unwrap(), proof);
        assert_eq!(ClaimProof::from_detail(&proof.detail()).unwrap(), proof);
    }

    #[test]
    fn tampered_proof_is_rejected() {
        let proof = ClaimProof::for_envelope(&envelope()).unwrap();
        let mut bytes = proof.encode();
        bytes[40] ^= 0x01;
        assert!(ClaimProof::decode(&bytes).is_err());
    }

    #[test]
    fn fields_that_differ_from_the_offer_do_not_bind() {
        let envelope = envelope();
        let wrong_worker = ClaimProof::new(
            envelope.connection,
            "worker-2",
            envelope.lease_epoch,
            envelope.ack_token(),
            12,
        )
        .unwrap();
        assert!(!wrong_worker.binds(&envelope));
        let wrong_token = ClaimProof::new(
            envelope.connection,
            "worker-1",
            envelope.lease_epoch,
            envelope.ack_token() ^ 1,
            12,
        )
        .unwrap();
        assert!(!wrong_token.binds(&envelope));
        let wrong_watermark = ClaimProof::new(
            envelope.connection,
            "worker-1",
            envelope.lease_epoch,
            envelope.ack_token(),
            13,
        )
        .unwrap();
        assert!(!wrong_watermark.binds(&envelope));
    }

    #[test]
    fn receipt_mirror_columns_must_match_the_proof() {
        let proof = ClaimProof::for_envelope(&envelope()).unwrap();
        let receipt = Receipt {
            sequence: 1,
            unix_nanos: 1,
            kind: ReceiptKind::Claimed,
            connection: proof.connection,
            lease_epoch: proof.lease_epoch,
            worker: proof.worker.clone(),
            delivered_bytes: proof.delivered_watermark,
            detail: proof.detail(),
        };
        assert_eq!(ClaimProof::from_receipt(&receipt).unwrap(), proof);
        let mut tampered = receipt.clone();
        tampered.worker = "worker-2".into();
        assert!(ClaimProof::from_receipt(&tampered).is_err());
        let mut tampered = receipt;
        tampered.delivered_bytes += 1;
        assert!(ClaimProof::from_receipt(&tampered).is_err());
    }
}

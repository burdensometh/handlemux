//! Independent receipt, ownership and byte-integrity checks.

pub mod replay;
pub mod workload;
pub mod checkpoint;
pub mod owner_graph;

use crate::handoff::{LeaseBook, LeaseState};
use crate::identity::ConnectionId;
use crate::receipt::{Receipt, ReceiptKind};
use crate::{digest64, Error, Result};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationFinding {
    pub connection: Option<ConnectionId>,
    pub code: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VerificationReport {
    pub checked_receipts: usize,
    pub checked_connections: usize,
    pub findings: Vec<VerificationFinding>,
}

impl VerificationReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

pub fn verify_receipts(receipts: &[Receipt]) -> VerificationReport {
    let mut report = VerificationReport {
        checked_receipts: receipts.len(),
        ..VerificationReport::default()
    };
    let mut by_connection: BTreeMap<ConnectionId, Vec<&Receipt>> = BTreeMap::new();
    for receipt in receipts {
        by_connection
            .entry(receipt.connection)
            .or_default()
            .push(receipt);
    }
    report.checked_connections = by_connection.len();
    for (connection, entries) in by_connection {
        let mut accepted = false;
        let mut offer_epoch: u64 = 0;
        let mut intent: Option<crate::proof::ClaimProof> = None;
        let mut owner: Option<(&str, u64)> = None;
        let mut last_watermark = 0;
        let mut closed = false;
        for entry in entries {
            if closed {
                report.findings.push(VerificationFinding {
                    connection: Some(connection),
                    code: "event_after_close",
                    detail: format!("{} follows terminal receipt", entry.kind),
                });
            }
            match entry.kind {
                ReceiptKind::Accepted => {
                    if accepted {
                        report.findings.push(VerificationFinding {
                            connection: Some(connection),
                            code: "duplicate_accept",
                            detail: "multiple accepted receipts".into(),
                        });
                    }
                    accepted = true;
                }
                ReceiptKind::Offered => {
                    offer_epoch = entry.lease_epoch;
                }
                ReceiptKind::ClaimIntent => match crate::proof::ClaimProof::from_receipt(entry) {
                    Ok(proof) => {
                        if owner.is_some() {
                            report.findings.push(VerificationFinding {
                                connection: Some(connection),
                                code: "intent_after_owner",
                                detail: "claim intent follows an existing owner".into(),
                            });
                        }
                        if proof.lease_epoch != offer_epoch {
                            report.findings.push(VerificationFinding {
                                connection: Some(connection),
                                code: "intent_without_offer",
                                detail: format!(
                                    "intent epoch {} disagrees with offered epoch {}",
                                    proof.lease_epoch, offer_epoch
                                ),
                            });
                        }
                        intent = Some(proof);
                    }
                    Err(error) => report.findings.push(VerificationFinding {
                        connection: Some(connection),
                        code: "malformed_claim_proof",
                        detail: error.to_string(),
                    }),
                },
                ReceiptKind::Claimed => {
                    let proof = crate::proof::ClaimProof::from_receipt(entry).ok();
                    if let Some(proof) = &proof {
                        if proof.lease_epoch != offer_epoch {
                            report.findings.push(VerificationFinding {
                                connection: Some(connection),
                                code: "claim_without_offer",
                                detail: format!(
                                    "claim epoch {} disagrees with offered epoch {}",
                                    proof.lease_epoch, offer_epoch
                                ),
                            });
                        }
                        if let Some(intent) = &intent {
                            if intent != proof {
                                report.findings.push(VerificationFinding {
                                    connection: Some(connection),
                                    code: "claim_proof_mismatch",
                                    detail: "claim proof differs from the published intent".into(),
                                });
                            }
                        }
                    } else {
                        report.findings.push(VerificationFinding {
                            connection: Some(connection),
                            code: "malformed_claim_proof",
                            detail: "claimed receipt lacks a valid claim proof".into(),
                        });
                    }
                    if let Some(existing) = owner {
                        if existing != (entry.worker.as_str(), entry.lease_epoch) {
                            report.findings.push(VerificationFinding {
                                connection: Some(connection),
                                code: "multiple_owner",
                                detail: format!(
                                    "{}:{} follows {}:{}",
                                    entry.worker, entry.lease_epoch, existing.0, existing.1
                                ),
                            });
                        }
                    } else {
                        owner = Some((&entry.worker, entry.lease_epoch));
                    }
                }
                ReceiptKind::Delivered => {
                    if entry.delivered_bytes < last_watermark {
                        report.findings.push(VerificationFinding {
                            connection: Some(connection),
                            code: "watermark_regression",
                            detail: format!(
                                "{} follows {}",
                                entry.delivered_bytes, last_watermark
                            ),
                        });
                    }
                    last_watermark = entry.delivered_bytes;
                }
                ReceiptKind::Closed | ReceiptKind::Rejected => closed = true,
                _ => {}
            }
        }
        if !accepted {
            report.findings.push(VerificationFinding {
                connection: Some(connection),
                code: "missing_accept",
                detail: "connection has receipts without accepted state".into(),
            });
        }
    }
    report
}

pub fn verify_claims_against_leases(
    receipts: &[Receipt],
    leases: &LeaseBook,
) -> VerificationReport {
    let mut report = verify_receipts(receipts);
    for receipt in receipts
        .iter()
        .filter(|receipt| receipt.kind == ReceiptKind::Claimed)
    {
        match leases.lease(receipt.connection) {
            Some(lease)
                if lease.state == LeaseState::Claimed
                    && lease.envelope.worker == receipt.worker
                    && lease.envelope.lease_epoch == receipt.lease_epoch => {}
            _ => report.findings.push(VerificationFinding {
                connection: Some(receipt.connection),
                code: "receipt_lease_mismatch",
                detail: format!(
                    "receipt says {}:{} but no matching claimed lease exists",
                    receipt.worker, receipt.lease_epoch
                ),
            }),
        }
    }
    report
}

#[derive(Clone, Debug, Default)]
pub struct ByteOracle {
    expected: HashMap<ConnectionId, Vec<u8>>,
}

impl ByteOracle {
    pub fn record(&mut self, connection: ConnectionId, payload: &[u8]) {
        self.expected
            .entry(connection)
            .or_default()
            .extend_from_slice(payload);
    }

    pub fn verify(&self, connection: ConnectionId, observed: &[u8]) -> Result<()> {
        let expected = self
            .expected
            .get(&connection)
            .ok_or_else(|| Error::UnknownConnection(connection.to_string()))?;
        if expected != observed {
            return Err(Error::Invariant(format!(
                "byte oracle mismatch: expected {} bytes/{:016x}, got {} bytes/{:016x}",
                expected.len(),
                digest64(expected),
                observed.len(),
                digest64(observed)
            )));
        }
        Ok(())
    }

    pub fn reference(&self, connection: ConnectionId) -> Option<(usize, u64)> {
        self.expected
            .get(&connection)
            .map(|bytes| (bytes.len(), digest64(bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_two_owners() {
        let id = ConnectionId::new(1, 2, 3, 4).unwrap();
        let receipt = |sequence, worker: &str, epoch, kind| Receipt {
            sequence,
            unix_nanos: sequence as u128,
            kind,
            connection: id,
            lease_epoch: epoch,
            worker: worker.into(),
            delivered_bytes: 0,
            detail: String::new(),
        };
        let report = verify_receipts(&[
            receipt(1, "", 0, ReceiptKind::Accepted),
            receipt(2, "a", 1, ReceiptKind::Claimed),
            receipt(3, "b", 2, ReceiptKind::Claimed),
        ]);
        assert!(report.findings.iter().any(|item| item.code == "multiple_owner"));
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;
    use crate::proof::ClaimProof;

    fn id(cookie: u64) -> ConnectionId {
        ConnectionId::new(1, 1, cookie, cookie + 30).unwrap()
    }

    fn receipt(sequence: u64, kind: ReceiptKind, connection: ConnectionId, epoch: u64, worker: &str, bytes: u64, detail: String) -> Receipt {
        Receipt {
            sequence,
            unix_nanos: sequence as u128,
            kind,
            connection,
            lease_epoch: epoch,
            worker: worker.into(),
            delivered_bytes: bytes,
            detail,
        }
    }

    fn clean_pair() -> (Receipt, Receipt) {
        let connection = id(1);
        let proof = ClaimProof::new(connection, "worker-1", 1, 0xaa, 0).unwrap();
        (
            receipt(1, ReceiptKind::ClaimIntent, connection, 1, "worker-1", 0, proof.detail()),
            receipt(2, ReceiptKind::Claimed, connection, 1, "worker-1", 0, proof.detail()),
        )
    }

    #[test]
    fn intent_and_matching_claim_are_clean() {
        let (intent, claim) = clean_pair();
        let connection = intent.connection;
        let report = verify_receipts(&[
            receipt(0, ReceiptKind::Accepted, connection, 0, "", 0, String::new()),
            receipt(1, ReceiptKind::Offered, connection, 1, "worker-1", 0, String::new()),
            receipt(2, ReceiptKind::ClaimIntent, connection, 1, "worker-1", 0, intent.detail),
            receipt(3, ReceiptKind::Claimed, connection, 1, "worker-1", 0, claim.detail),
        ]);
        assert!(report.is_clean(), "{:?}", report.findings);
    }

    #[test]
    fn claim_that_disagrees_with_intent_is_reported() {
        let (_, claim) = clean_pair();
        let connection = claim.connection;
        let other = ClaimProof::new(connection, "worker-2", 1, 0xbb, 0).unwrap();
        let report = verify_receipts(&[
            receipt(0, ReceiptKind::Accepted, connection, 0, "", 0, String::new()),
            receipt(1, ReceiptKind::Offered, connection, 1, "worker-1", 0, String::new()),
            receipt(2, ReceiptKind::ClaimIntent, connection, 1, "worker-2", 0, other.detail()),
            receipt(3, ReceiptKind::Claimed, connection, 1, "worker-1", 0, claim.detail),
        ]);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.code == "claim_proof_mismatch"));
    }

    #[test]
    fn claimed_receipt_without_a_proof_is_reported() {
        let connection = id(2);
        let report = verify_receipts(&[
            receipt(0, ReceiptKind::Accepted, connection, 0, "", 0, String::new()),
            receipt(1, ReceiptKind::Claimed, connection, 1, "worker-1", 0, "legacy text".into()),
        ]);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.code == "malformed_claim_proof"));
    }

    #[test]
    fn intent_at_the_wrong_epoch_is_reported() {
        let connection = id(3);
        let proof = ClaimProof::new(connection, "worker-1", 2, 0xcc, 0).unwrap();
        let report = verify_receipts(&[
            receipt(0, ReceiptKind::Accepted, connection, 0, "", 0, String::new()),
            receipt(1, ReceiptKind::Offered, connection, 1, "worker-1", 0, String::new()),
            receipt(2, ReceiptKind::ClaimIntent, connection, 2, "worker-1", 0, proof.detail()),
        ]);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.code == "intent_without_offer"));
    }
}

//! Deterministic replay model independent of the live controller.

use crate::identity::ConnectionId;
use crate::receipt::{Receipt, ReceiptKind};
use crate::{Error, Result};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReplayedConnection {
    pub accepted: bool,
    pub offered_epoch: u64,
    pub owner: Option<(String, u64)>,
    pub pending_proof: Option<crate::proof::ClaimProof>,
    pub delivered_watermark: u64,
    pub terminal: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReplayState {
    pub last_sequence: u64,
    pub connections: BTreeMap<ConnectionId, ReplayedConnection>,
}

impl ReplayState {
    pub fn apply(&mut self, receipt: &Receipt) -> Result<()> {
        let expected = self.last_sequence.saturating_add(1);
        if receipt.sequence != expected {
            return Err(Error::Invariant(format!(
                "replay expected receipt {expected}, got {}",
                receipt.sequence
            )));
        }
        let state = self.connections.entry(receipt.connection).or_default();
        if state.terminal {
            return Err(Error::Invariant(format!(
                "receipt {} follows terminal state for {}",
                receipt.sequence, receipt.connection
            )));
        }
        match receipt.kind {
            ReceiptKind::Accepted => {
                if state.accepted {
                    return Err(Error::Invariant("duplicate accepted receipt".into()));
                }
                state.accepted = true;
            }
            ReceiptKind::Queued => ensure_accepted(state)?,
            ReceiptKind::Offered => {
                ensure_accepted(state)?;
                if receipt.lease_epoch <= state.offered_epoch {
                    return Err(Error::StaleLease {
                        expected: state.offered_epoch.saturating_add(1),
                        actual: receipt.lease_epoch,
                    });
                }
                state.offered_epoch = receipt.lease_epoch;
            }
            ReceiptKind::Claimed => {
                ensure_accepted(state)?;
                let claimed = crate::proof::ClaimProof::from_receipt(receipt)?;
                if claimed.lease_epoch != state.offered_epoch {
                    return Err(Error::StaleLease {
                        expected: state.offered_epoch,
                        actual: claimed.lease_epoch,
                    });
                }
                match &state.owner {
                    Some(owner) if owner != &(claimed.worker.clone(), claimed.lease_epoch) => {
                        return Err(Error::DuplicateConnection(claimed.connection.to_string()))
                    }
                    None => state.owner = Some((claimed.worker.clone(), claimed.lease_epoch)),
                    _ => {}
                }
                if let Some(proof) = &state.pending_proof {
                    if proof != &claimed {
                        return Err(Error::Invariant(
                            "claim disagrees with the published intent proof".into(),
                        ));
                    }
                }
                // The claim inherits the watermark the worker observed.
                if claimed.delivered_watermark > state.delivered_watermark {
                    state.delivered_watermark = claimed.delivered_watermark;
                }
                state.pending_proof = None;
            }
            ReceiptKind::ClaimIntent => {
                ensure_accepted(state)?;
                if receipt.lease_epoch != state.offered_epoch {
                    return Err(Error::StaleLease {
                        expected: state.offered_epoch,
                        actual: receipt.lease_epoch,
                    });
                }
                if state.owner.is_some() {
                    return Err(Error::Invariant(
                        "claim intent follows an existing owner".into(),
                    ));
                }
                let proof = crate::proof::ClaimProof::from_receipt(receipt)?;
                if let Some(existing) = &state.pending_proof {
                    if existing != &proof {
                        return Err(Error::Invariant(
                            "claim intent disagrees with the pending proof".into(),
                        ));
                    }
                }
                state.pending_proof = Some(proof);
            }
            ReceiptKind::Delivered => {
                let owner = state
                    .owner
                    .as_ref()
                    .ok_or_else(|| Error::Invariant("delivery before claim".into()))?;
                if owner != &(receipt.worker.clone(), receipt.lease_epoch) {
                    return Err(Error::WrongWorker {
                        expected: owner.0.clone(),
                        actual: receipt.worker.clone(),
                    });
                }
                if receipt.delivered_bytes < state.delivered_watermark {
                    return Err(Error::Invariant("delivered watermark regressed".into()));
                }
                state.delivered_watermark = receipt.delivered_bytes;
            }
            ReceiptKind::Closed => {
                if state.owner.is_none() {
                    return Err(Error::Invariant("close before claim".into()));
                }
                state.terminal = true;
            }
            ReceiptKind::Rejected => {
                ensure_accepted(state)?;
                if state.owner.is_some() {
                    return Err(Error::Invariant("rejected connection already has owner".into()));
                }
                state.terminal = true;
            }
            ReceiptKind::Revoked => {
                if receipt.lease_epoch != state.offered_epoch || state.owner.is_some() {
                    return Err(Error::Invariant("cannot revoke current replay state".into()));
                }
            }
        }
        self.last_sequence = receipt.sequence;
        Ok(())
    }

    pub fn replay(receipts: &[Receipt]) -> Result<Self> {
        let mut state = Self::default();
        for receipt in receipts {
            state.apply(receipt)?;
        }
        Ok(state)
    }

    pub fn owned_by(&self, worker: &str) -> Vec<ConnectionId> {
        self.connections
            .iter()
            .filter_map(|(id, state)| {
                state
                    .owner
                    .as_ref()
                    .is_some_and(|owner| owner.0 == worker && !state.terminal)
                    .then_some(*id)
            })
            .collect()
    }
}

fn ensure_accepted(state: &ReplayedConnection) -> Result<()> {
    if !state.accepted {
        return Err(Error::Invariant("receipt precedes accepted state".into()));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplayDiff {
    pub connection: ConnectionId,
    pub left: Option<ReplayedConnection>,
    pub right: Option<ReplayedConnection>,
}

pub fn compare(left: &ReplayState, right: &ReplayState) -> Vec<ReplayDiff> {
    let mut ids: Vec<_> = left
        .connections
        .keys()
        .chain(right.connections.keys())
        .copied()
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids.into_iter()
        .filter_map(|id| {
            let left_state = left.connections.get(&id).cloned();
            let right_state = right.connections.get(&id).cloned();
            (left_state != right_state).then_some(ReplayDiff {
                connection: id,
                left: left_state,
                right: right_state,
            })
        })
        .collect()
}

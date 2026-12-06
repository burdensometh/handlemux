//! Acceptance reconciliation across listen entries and accept generations.
//!
//! The on-duty path has to answer two questions at any moment: which listen
//! entry queued a given connection, and which terminal state each accepted
//! connection eventually reached.  The ledger records exactly one acceptance
//! fact per connection identity, then at most one handover and one terminal
//! fact, and rolls the facts up by listen entry and by accept generation at
//! the same time.  Counters are cumulative: switching the accept generation
//! or reopening an entry starts a new cell but never erases an old one, so
//! `active + terminal == registered` can be checked per entry, per
//! generation, and against the live identity registry.

use crate::identity::registry::{IdentityRegistry, RegistryState};
use crate::identity::ConnectionId;
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;

/// Which terminal state one accepted connection reached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalKind {
    /// The connection was closed after its worker finished (or was cancelled).
    Closed,
    /// The connection was rejected before any worker claimed it.
    Rejected,
}

/// The single terminal explanation recorded for one acceptance.
#[derive(Clone, Debug)]
pub struct TerminalFact {
    pub kind: TerminalKind,
    pub detail: String,
    pub at: Instant,
}

/// Where one registered connection stands in the acceptance pipeline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerPhase {
    /// Accepted and still in the active queue: queued, offered or retrying.
    Pending,
    /// Handed over to a worker but not yet terminal.
    HandedOver,
    /// Reached a terminal state; the kind says which one.
    Terminal(TerminalKind),
}

/// The one acceptance fact kept per connection identity.
#[derive(Clone, Debug)]
pub struct AcceptanceFact {
    pub id: ConnectionId,
    pub entry: String,
    pub accepted_at: Instant,
    pub handed_over_at: Option<Instant>,
    pub terminal: Option<TerminalFact>,
}

impl AcceptanceFact {
    pub fn phase(&self) -> LedgerPhase {
        if let Some(terminal) = &self.terminal {
            LedgerPhase::Terminal(terminal.kind)
        } else if self.handed_over_at.is_some() {
            LedgerPhase::HandedOver
        } else {
            LedgerPhase::Pending
        }
    }
}

/// Whether a recording call moved the cumulative counters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordOutcome {
    /// First time this fact was seen; counters moved.
    Recorded,
    /// Retry of an identical fact; the original fact stands unchanged.
    Duplicate,
}

/// Cumulative counters for one reconciliation bucket.  `active` is derived:
/// every registered identity is either still active or has reached exactly
/// one terminal state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AcceptanceCounts {
    pub accepted: u64,
    pub handed_over: u64,
    pub closed: u64,
    pub rejected: u64,
}

impl AcceptanceCounts {
    /// Terminal facts recorded, both kinds together.
    pub fn terminal(&self) -> u64 {
        self.closed.saturating_add(self.rejected)
    }

    /// Registered identities that have not reached a terminal state.
    pub fn active(&self) -> u64 {
        self.accepted.saturating_sub(self.terminal())
    }

    /// The reconciliation identity: active queue plus terminal counts must
    /// account for every registered identity.
    pub fn balanced(&self) -> bool {
        self.active().saturating_add(self.terminal()) == self.accepted
    }

    fn absorb(&mut self, other: &Self) {
        self.accepted = self.accepted.saturating_add(other.accepted);
        self.handed_over = self.handed_over.saturating_add(other.handed_over);
        self.closed = self.closed.saturating_add(other.closed);
        self.rejected = self.rejected.saturating_add(other.rejected);
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct CellKey {
    entry: String,
    generation: u64,
}

#[derive(Clone, Debug)]
struct EntryMeta {
    opened_epochs: u64,
    last_reopened_at: Option<Instant>,
}

/// Per-connection disagreement between the ledger and the identity registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateMismatch {
    pub connection: ConnectionId,
    pub registry: RegistryState,
    pub ledger: LedgerPhase,
}

/// Per-generation disagreement between `active + terminal` and the number of
/// registered identities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CountMismatch {
    pub generation: u64,
    pub active: u64,
    pub terminal: u64,
    pub registered: u64,
}

/// Outcome of reconciling the ledger against the identity registry.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Reconciliation {
    pub registered: u64,
    pub matched: u64,
    pub missing_facts: Vec<ConnectionId>,
    pub unexpected_facts: Vec<ConnectionId>,
    pub mismatches: Vec<StateMismatch>,
    pub count_mismatches: Vec<CountMismatch>,
}

impl Reconciliation {
    pub fn is_balanced(&self) -> bool {
        self.missing_facts.is_empty()
            && self.unexpected_facts.is_empty()
            && self.mismatches.is_empty()
            && self.count_mismatches.is_empty()
    }
}

/// Cumulative acceptance ledger keyed by connection identity.
///
/// There is deliberately no reset or removal operation: generation switches
/// and entry reopens only ever add cells, so old entry totals survive.
#[derive(Debug, Default)]
pub struct AcceptanceLedger {
    facts: HashMap<ConnectionId, AcceptanceFact>,
    cells: BTreeMap<CellKey, AcceptanceCounts>,
    entries: BTreeMap<String, EntryMeta>,
}

impl AcceptanceLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the acceptance fact for a connection, attributed to the listen
    /// entry that queued it.  Retries of the same connection keep the single
    /// original fact and report [`RecordOutcome::Duplicate`].
    pub fn record_accepted(
        &mut self,
        entry: &str,
        id: ConnectionId,
        now: Instant,
    ) -> Result<RecordOutcome> {
        let entry = validated_entry(entry)?;
        if let Some(fact) = self.facts.get(&id) {
            if fact.entry == entry {
                return Ok(RecordOutcome::Duplicate);
            }
            return Err(Error::Invariant(format!(
                "{id} already attributed to entry {}, not {entry}",
                fact.entry
            )));
        }
        self.facts.insert(
            id,
            AcceptanceFact {
                id,
                entry: entry.clone(),
                accepted_at: now,
                handed_over_at: None,
                terminal: None,
            },
        );
        self.ensure_entry(&entry);
        self.cell_mut(&entry, id.accept_generation).accepted += 1;
        Ok(RecordOutcome::Recorded)
    }

    /// Record that the connection's descriptor was handed over to a worker.
    /// Counted once; later identical reports are duplicates.
    pub fn record_handed_over(&mut self, id: ConnectionId, now: Instant) -> Result<RecordOutcome> {
        let (entry, generation) = {
            let fact = self
                .facts
                .get_mut(&id)
                .ok_or_else(|| Error::UnknownConnection(id.to_string()))?;
            if fact.terminal.is_some() {
                return Err(Error::Invariant(format!(
                    "{id} already reached a terminal state, cannot hand over"
                )));
            }
            if fact.handed_over_at.is_some() {
                return Ok(RecordOutcome::Duplicate);
            }
            fact.handed_over_at = Some(now);
            (fact.entry.clone(), fact.id.accept_generation)
        };
        self.cell_mut(&entry, generation).handed_over += 1;
        Ok(RecordOutcome::Recorded)
    }

    /// Record the terminal state the acceptance reached, exactly once.  The
    /// detail explains the outcome for later inspection.
    pub fn record_terminal(
        &mut self,
        id: ConnectionId,
        kind: TerminalKind,
        detail: impl Into<String>,
        now: Instant,
    ) -> Result<RecordOutcome> {
        let detail = detail.into();
        let (entry, generation) = {
            let fact = self
                .facts
                .get_mut(&id)
                .ok_or_else(|| Error::UnknownConnection(id.to_string()))?;
            if let Some(terminal) = &fact.terminal {
                if terminal.kind == kind {
                    return Ok(RecordOutcome::Duplicate);
                }
                return Err(Error::Invariant(format!(
                    "{id} already terminal as {:?}, cannot also be {kind:?}",
                    terminal.kind
                )));
            }
            fact.terminal = Some(TerminalFact {
                kind,
                detail,
                at: now,
            });
            (fact.entry.clone(), fact.id.accept_generation)
        };
        let counts = self.cell_mut(&entry, generation);
        match kind {
            TerminalKind::Closed => counts.closed += 1,
            TerminalKind::Rejected => counts.rejected += 1,
        }
        Ok(RecordOutcome::Recorded)
    }

    /// Note that a listen entry was reopened.  Only the open epoch advances;
    /// the entry's cumulative counts are left untouched.
    pub fn note_entry_reopened(&mut self, entry: &str, now: Instant) -> Result<()> {
        let entry = validated_entry(entry)?;
        let meta = self.entries.entry(entry).or_insert(EntryMeta {
            opened_epochs: 0,
            last_reopened_at: None,
        });
        meta.opened_epochs = meta.opened_epochs.saturating_add(1);
        meta.last_reopened_at = Some(now);
        Ok(())
    }

    pub fn fact(&self, id: ConnectionId) -> Option<&AcceptanceFact> {
        self.facts.get(&id)
    }

    /// Cumulative counts for one entry/generation cell.
    pub fn cell(&self, entry: &str, generation: u64) -> AcceptanceCounts {
        self.cells
            .get(&CellKey {
                entry: entry.to_owned(),
                generation,
            })
            .copied()
            .unwrap_or_default()
    }

    /// Cumulative counts for one listen entry across all of its generations.
    pub fn entry_counts(&self, entry: &str) -> AcceptanceCounts {
        let mut total = AcceptanceCounts::default();
        for (key, counts) in &self.cells {
            if key.entry == entry {
                total.absorb(counts);
            }
        }
        total
    }

    /// Cumulative counts for one accept generation across all entries.
    pub fn generation_counts(&self, generation: u64) -> AcceptanceCounts {
        let mut total = AcceptanceCounts::default();
        for (key, counts) in &self.cells {
            if key.generation == generation {
                total.absorb(counts);
            }
        }
        total
    }

    /// Global cumulative counts across every entry and generation.
    pub fn counts(&self) -> AcceptanceCounts {
        let mut total = AcceptanceCounts::default();
        for counts in self.cells.values() {
            total.absorb(counts);
        }
        total
    }

    /// How many open epochs an entry has observed; the first sighting of an
    /// entry counts as its initial open.
    pub fn entry_opens(&self, entry: &str) -> u64 {
        self.entries
            .get(entry)
            .map(|meta| meta.opened_epochs)
            .unwrap_or(0)
    }

    /// Recompute every counter from the recorded facts and confirm the
    /// cumulative bookkeeping agrees with them.
    pub fn check_invariants(&self) -> Result<()> {
        let mut expected: BTreeMap<CellKey, AcceptanceCounts> = BTreeMap::new();
        for fact in self.facts.values() {
            let counts = expected
                .entry(CellKey {
                    entry: fact.entry.clone(),
                    generation: fact.id.accept_generation,
                })
                .or_default();
            counts.accepted += 1;
            if fact.handed_over_at.is_some() {
                counts.handed_over += 1;
            }
            if let Some(terminal) = &fact.terminal {
                match terminal.kind {
                    TerminalKind::Closed => counts.closed += 1,
                    TerminalKind::Rejected => counts.rejected += 1,
                }
                if let Some(handed_over_at) = fact.handed_over_at {
                    if terminal.at < handed_over_at {
                        return Err(Error::Invariant(format!(
                            "{} reached a terminal state before its handover",
                            fact.id
                        )));
                    }
                }
            }
        }
        if expected != self.cells {
            return Err(Error::Invariant(
                "cumulative entry/generation counts disagree with acceptance facts".into(),
            ));
        }
        for (key, counts) in &self.cells {
            if !self.entries.contains_key(&key.entry) {
                return Err(Error::Invariant(format!(
                    "entry {} has counts but no open record",
                    key.entry
                )));
            }
            if !counts.balanced() {
                return Err(Error::Invariant(format!(
                    "entry {} generation {} active plus terminal differs from registered",
                    key.entry, key.generation
                )));
            }
        }
        Ok(())
    }

    /// Reconcile the ledger against the live identity registry: every
    /// registered identity must have a fact in a matching phase, and per
    /// generation `active + terminal` must equal the registered count.
    pub fn reconcile_registry(&self, registry: &IdentityRegistry) -> Reconciliation {
        let mut reconciliation = Reconciliation::default();
        let mut registered_ids = BTreeSet::new();
        let mut registered_per_generation: BTreeMap<u64, u64> = BTreeMap::new();
        for entry in registry.entries() {
            registered_ids.insert(entry.id);
            *registered_per_generation
                .entry(entry.id.accept_generation)
                .or_insert(0) += 1;
            reconciliation.registered += 1;
            match self.facts.get(&entry.id) {
                None => reconciliation.missing_facts.push(entry.id),
                Some(fact) => {
                    let phase = fact.phase();
                    let agrees = match entry.state {
                        RegistryState::Open => phase == LedgerPhase::Pending,
                        RegistryState::Transferred => phase == LedgerPhase::HandedOver,
                        RegistryState::Closed => matches!(phase, LedgerPhase::Terminal(_)),
                    };
                    if agrees {
                        reconciliation.matched += 1;
                    } else {
                        reconciliation.mismatches.push(StateMismatch {
                            connection: entry.id,
                            registry: entry.state,
                            ledger: phase,
                        });
                    }
                }
            }
        }
        for id in self.facts.keys() {
            if !registered_ids.contains(id) {
                reconciliation.unexpected_facts.push(*id);
            }
        }
        let mut generations: BTreeSet<u64> =
            registered_per_generation.keys().copied().collect();
        generations.extend(self.cells.keys().map(|key| key.generation));
        for generation in generations {
            let counts = self.generation_counts(generation);
            let registered = registered_per_generation
                .get(&generation)
                .copied()
                .unwrap_or(0);
            if counts.active().saturating_add(counts.terminal()) != registered {
                reconciliation.count_mismatches.push(CountMismatch {
                    generation,
                    active: counts.active(),
                    terminal: counts.terminal(),
                    registered,
                });
            }
        }
        reconciliation.missing_facts.sort_unstable();
        reconciliation.unexpected_facts.sort_unstable();
        reconciliation
            .mismatches
            .sort_by_key(|mismatch| mismatch.connection);
        reconciliation
    }

    fn ensure_entry(&mut self, entry: &str) {
        self.entries.entry(entry.to_owned()).or_insert(EntryMeta {
            opened_epochs: 1,
            last_reopened_at: None,
        });
    }

    fn cell_mut(&mut self, entry: &str, generation: u64) -> &mut AcceptanceCounts {
        self.cells
            .entry(CellKey {
                entry: entry.to_owned(),
                generation,
            })
            .or_default()
    }
}

fn validated_entry(entry: &str) -> Result<String> {
    if entry.trim().is_empty() {
        return Err(Error::Invariant(
            "listen entry name must be non-empty".into(),
        ));
    }
    Ok(entry.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::EndpointFingerprint;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn id(generation: u64, sequence: u64) -> ConnectionId {
        ConnectionId::new(1, generation, sequence, 1000 + generation * 1000 + sequence).unwrap()
    }

    fn endpoints() -> EndpointFingerprint {
        EndpointFingerprint::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000),
        )
        .unwrap()
    }

    #[test]
    fn retry_records_one_acceptance_fact() {
        let mut ledger = AcceptanceLedger::new();
        let now = Instant::now();
        let connection = id(1, 1);
        assert_eq!(
            ledger.record_accepted("entry-a", connection, now).unwrap(),
            RecordOutcome::Recorded
        );
        for _ in 0..3 {
            assert_eq!(
                ledger.record_accepted("entry-a", connection, now).unwrap(),
                RecordOutcome::Duplicate
            );
        }
        assert_eq!(ledger.counts().accepted, 1);
        assert_eq!(ledger.counts().active(), 1);
        // A retry claiming a different entry is a conflict, not a new fact.
        assert!(ledger.record_accepted("entry-b", connection, now).is_err());
        assert_eq!(ledger.counts().accepted, 1);
        assert!(ledger.record_accepted(" ", id(1, 2), now).is_err());
        ledger.check_invariants().unwrap();
    }

    #[test]
    fn handover_and_terminal_each_count_once() {
        let mut ledger = AcceptanceLedger::new();
        let now = Instant::now();
        let connection = id(1, 1);
        ledger.record_accepted("entry-a", connection, now).unwrap();
        assert_eq!(
            ledger.record_handed_over(connection, now).unwrap(),
            RecordOutcome::Recorded
        );
        assert_eq!(
            ledger.record_handed_over(connection, now).unwrap(),
            RecordOutcome::Duplicate
        );
        assert_eq!(
            ledger
                .record_terminal(connection, TerminalKind::Closed, "echo complete", now)
                .unwrap(),
            RecordOutcome::Recorded
        );
        assert_eq!(
            ledger
                .record_terminal(connection, TerminalKind::Closed, "echo complete", now)
                .unwrap(),
            RecordOutcome::Duplicate
        );
        // A late accept retry must not resurrect the terminal connection.
        assert_eq!(
            ledger.record_accepted("entry-a", connection, now).unwrap(),
            RecordOutcome::Duplicate
        );
        let counts = ledger.counts();
        assert_eq!(counts.accepted, 1);
        assert_eq!(counts.handed_over, 1);
        assert_eq!(counts.closed, 1);
        assert_eq!(counts.terminal(), 1);
        assert_eq!(counts.active(), 0);
        assert!(counts.balanced());
        assert_eq!(
            ledger.fact(connection).unwrap().phase(),
            LedgerPhase::Terminal(TerminalKind::Closed)
        );
        assert_eq!(
            ledger.fact(connection).unwrap().terminal.as_ref().unwrap().detail,
            "echo complete"
        );
        ledger.check_invariants().unwrap();
    }

    #[test]
    fn terminal_kind_conflict_and_unknown_connection_are_rejected() {
        let mut ledger = AcceptanceLedger::new();
        let now = Instant::now();
        let connection = id(1, 1);
        assert!(matches!(
            ledger.record_handed_over(connection, now),
            Err(Error::UnknownConnection(_))
        ));
        assert!(matches!(
            ledger.record_terminal(connection, TerminalKind::Closed, "x", now),
            Err(Error::UnknownConnection(_))
        ));
        ledger.record_accepted("entry-a", connection, now).unwrap();
        ledger
            .record_terminal(connection, TerminalKind::Rejected, "queue full", now)
            .unwrap();
        assert!(ledger
            .record_terminal(connection, TerminalKind::Closed, "late close", now)
            .is_err());
        assert!(ledger.record_handed_over(connection, now).is_err());
        let counts = ledger.counts();
        assert_eq!(counts.rejected, 1);
        assert_eq!(counts.closed, 0);
        assert_eq!(counts.handed_over, 0);
        assert_eq!(counts.active(), 0);
        ledger.check_invariants().unwrap();
    }

    #[test]
    fn generation_switch_keeps_old_entry_cumulative() {
        let mut ledger = AcceptanceLedger::new();
        let now = Instant::now();
        // Generation 1 on one entry: one handed over and closed, one pending.
        ledger.record_accepted("main", id(1, 1), now).unwrap();
        ledger.record_accepted("main", id(1, 2), now).unwrap();
        ledger.record_handed_over(id(1, 1), now).unwrap();
        ledger
            .record_terminal(id(1, 1), TerminalKind::Closed, "done", now)
            .unwrap();
        let old_cell = ledger.cell("main", 1);
        let old_generation = ledger.generation_counts(1);
        // The accept generation switches; new accepts land in a new cell.
        ledger.record_accepted("main", id(2, 1), now).unwrap();
        ledger.record_accepted("main", id(2, 2), now).unwrap();
        ledger.record_handed_over(id(2, 1), now).unwrap();
        ledger.record_handed_over(id(2, 2), now).unwrap();
        ledger
            .record_terminal(id(2, 2), TerminalKind::Closed, "done", now)
            .unwrap();
        // The old entry's cumulative counts are not erased by the switch.
        assert_eq!(ledger.cell("main", 1), old_cell);
        assert_eq!(ledger.generation_counts(1), old_generation);
        assert_eq!(old_cell.accepted, 2);
        assert_eq!(old_cell.handed_over, 1);
        assert_eq!(old_cell.closed, 1);
        assert_eq!(old_cell.active(), 1);
        let new_cell = ledger.cell("main", 2);
        assert_eq!(new_cell.accepted, 2);
        assert_eq!(new_cell.handed_over, 2);
        assert_eq!(new_cell.closed, 1);
        // Both dimensions reconcile at once.
        let entry = ledger.entry_counts("main");
        assert_eq!(entry.accepted, 4);
        assert_eq!(entry.handed_over, 3);
        assert_eq!(entry.closed, 2);
        assert_eq!(entry.active(), 2);
        let mut across_generations = ledger.generation_counts(1);
        across_generations.absorb(&ledger.generation_counts(2));
        assert_eq!(entry, across_generations);
        ledger.check_invariants().unwrap();
    }

    #[test]
    fn reopen_keeps_old_entry_cumulative() {
        let mut ledger = AcceptanceLedger::new();
        let now = Instant::now();
        ledger.record_accepted("main", id(1, 1), now).unwrap();
        ledger.record_handed_over(id(1, 1), now).unwrap();
        ledger
            .record_terminal(id(1, 1), TerminalKind::Closed, "done", now)
            .unwrap();
        assert_eq!(ledger.entry_opens("main"), 1);
        ledger.note_entry_reopened("main", now).unwrap();
        assert_eq!(ledger.entry_opens("main"), 2);
        // The reopened entry keeps accumulating on top of the old totals.
        ledger.record_accepted("main", id(1, 2), now).unwrap();
        let counts = ledger.entry_counts("main");
        assert_eq!(counts.accepted, 2);
        assert_eq!(counts.handed_over, 1);
        assert_eq!(counts.closed, 1);
        assert_eq!(counts.active(), 1);
        assert!(counts.balanced());
        assert!(ledger.note_entry_reopened(" ", now).is_err());
        ledger.check_invariants().unwrap();
    }

    #[test]
    fn active_plus_terminal_matches_registered_identities() {
        let mut ledger = AcceptanceLedger::new();
        let mut registry = IdentityRegistry::default();
        let now = Instant::now();
        for sequence in 1..=3 {
            let connection = id(1, sequence);
            ledger.record_accepted("main", connection, now).unwrap();
            registry
                .register(connection, endpoints(), 10 + sequence as i32, now)
                .unwrap();
        }
        // One handed over then closed, one handed over and still open, one
        // still pending in the active queue.
        ledger.record_handed_over(id(1, 1), now).unwrap();
        registry.mark_transferred(id(1, 1), now).unwrap();
        ledger
            .record_terminal(id(1, 1), TerminalKind::Closed, "done", now)
            .unwrap();
        registry.close(id(1, 1), now).unwrap();
        ledger.record_handed_over(id(1, 2), now).unwrap();
        registry.mark_transferred(id(1, 2), now).unwrap();
        let reconciliation = ledger.reconcile_registry(&registry);
        assert!(reconciliation.is_balanced());
        assert_eq!(reconciliation.registered, 3);
        assert_eq!(reconciliation.matched, 3);
        let counts = ledger.generation_counts(1);
        assert_eq!(counts.active() + counts.terminal(), 3);
        ledger.check_invariants().unwrap();
        registry.check_invariants().unwrap();
    }

    #[test]
    fn reconciliation_reports_state_and_count_drift() {
        let mut ledger = AcceptanceLedger::new();
        let mut registry = IdentityRegistry::default();
        let now = Instant::now();
        // Registered with the ledger in lockstep, then the registry moves on.
        ledger.record_accepted("main", id(1, 1), now).unwrap();
        registry.register(id(1, 1), endpoints(), 11, now).unwrap();
        registry.mark_transferred(id(1, 1), now).unwrap();
        // Registered only in the registry: the ledger never saw it.
        registry.register(id(1, 2), endpoints(), 12, now).unwrap();
        // Recorded only in the ledger: never registered.
        ledger.record_accepted("main", id(1, 3), now).unwrap();
        let reconciliation = ledger.reconcile_registry(&registry);
        assert!(!reconciliation.is_balanced());
        assert_eq!(reconciliation.missing_facts, vec![id(1, 2)]);
        assert_eq!(reconciliation.unexpected_facts, vec![id(1, 3)]);
        assert_eq!(reconciliation.mismatches.len(), 1);
        assert_eq!(reconciliation.mismatches[0].connection, id(1, 1));
        assert_eq!(reconciliation.mismatches[0].registry, RegistryState::Transferred);
        assert_eq!(reconciliation.mismatches[0].ledger, LedgerPhase::Pending);
        // The drifted members cancel out numerically: ledger active+terminal
        // is 2 and generation 1 has 2 registered identities, so count-level
        // parity alone cannot see the per-connection drift.
        assert!(reconciliation.count_mismatches.is_empty());
        // One more registration the ledger never accepts breaks the parity.
        registry.register(id(1, 4), endpoints(), 14, now).unwrap();
        let reconciliation = ledger.reconcile_registry(&registry);
        assert_eq!(
            reconciliation.count_mismatches,
            vec![CountMismatch {
                generation: 1,
                active: 2,
                terminal: 0,
                registered: 3,
            }]
        );
        assert!(!reconciliation.is_balanced());
    }
}

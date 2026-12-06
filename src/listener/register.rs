//! Batch registration of accepted connections into the book and queue.
//!
//! [`register_batch`] consumes one [`AcceptBatch`] and commits every
//! connection into the [`ConnectionBook`] and the [`PendingQueue`] in accept
//! order.  The batch is never all-or-nothing: the caller receives one
//! [`BatchItemRecord`] per connection stating whether it was registered, was
//! already registered, was refused admission, was found closed, or failed.
//!
//! Descriptor contract: only [`BatchItemOutcome::Registered`] records keep
//! their stream.  Every other outcome closes the descriptor before the record
//! is produced, so a refused or failed item can never leak a live FD, and one
//! item's failure never closes connections that were already registered or
//! handed over.  Re-running a batch (or an overlapping one) reports
//! [`BatchItemOutcome::AlreadyRegistered`] instead of enqueueing the
//! connection twice.
//!
//! Every record carries the full [`ConnectionId`], so when a listener
//! generation switch lands inside a batch the accept generation and sequence
//! of each connection remain auditable through
//! [`BatchRegistration::verify_order`] and
//! [`BatchRegistration::generation_switches`].

use super::batch::AcceptBatch;
use super::AcceptedConnection;
use crate::controller::ConnectionBook;
use crate::identity::ConnectionId;
use crate::queue::{AdmissionDecision, PendingConnection, PendingQueue, Priority};
use crate::{Error, Result};
use std::time::{Duration, Instant};

/// Outcome of registering one accepted connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BatchItemOutcome {
    /// Newly committed to the book and the pending queue.  The record keeps
    /// the live stream for the subsequent handoff.
    Registered,
    /// The connection was already known to the book from an earlier attempt
    /// (pending, offered or claimed).  It is not enqueued again and the
    /// duplicate descriptor presented with this batch is closed.
    AlreadyRegistered,
    /// The pending queue refused admission.  The descriptor is closed.
    NotAdmitted { reason: String },
    /// The connection was already closed before registration: either the
    /// book holds a terminal record for it or the socket reported a pending
    /// error.  The descriptor is closed.
    Closed { reason: String },
    /// Registration failed.  The descriptor is closed and the book record,
    /// if one was created, is rejected so it cannot be mistaken for a live
    /// connection.
    Failed { reason: String },
}

/// One connection's registration record, in batch order.
#[derive(Debug)]
pub struct BatchItemRecord {
    /// Position of the connection inside the accepted batch.
    pub ordinal: usize,
    /// Stable identity; carries the accept generation and sequence.
    pub id: ConnectionId,
    /// What happened to the connection.
    pub outcome: BatchItemOutcome,
    connection: Option<AcceptedConnection>,
}

impl BatchItemRecord {
    fn new(ordinal: usize, id: ConnectionId, outcome: BatchItemOutcome) -> Self {
        Self {
            ordinal,
            id,
            outcome,
            connection: None,
        }
    }

    fn registered(ordinal: usize, id: ConnectionId, connection: AcceptedConnection) -> Self {
        Self {
            ordinal,
            id,
            outcome: BatchItemOutcome::Registered,
            connection: Some(connection),
        }
    }

    /// True when this batch committed the connection to the pending queue.
    pub fn is_registered(&self) -> bool {
        matches!(self.outcome, BatchItemOutcome::Registered)
    }

    /// Take the live stream of a [`BatchItemOutcome::Registered`] record.
    /// Every other outcome returns `None`: its descriptor was closed during
    /// registration.
    pub fn take_connection(&mut self) -> Option<AcceptedConnection> {
        self.connection.take()
    }
}

/// A pending connection displaced from the queue by a batch admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvictedConnection {
    pub id: ConnectionId,
    /// Whether the evicted connection's book record was rejected.  The queue
    /// is the authority on pending membership; the book update is a
    /// best-effort reconciliation reported here.
    pub book_closed: bool,
}

/// A listener generation switch observed inside one batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GenerationSwitch {
    /// Ordinal of the first connection accepted under the new generation.
    pub ordinal: usize,
    pub from: u64,
    pub to: u64,
}

/// Tally of one batch's per-connection outcomes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BatchRegistrationSummary {
    pub registered: usize,
    pub already_registered: usize,
    pub not_admitted: usize,
    pub closed: usize,
    pub failed: usize,
}

impl BatchRegistrationSummary {
    pub fn total(&self) -> usize {
        self.registered + self.already_registered + self.not_admitted + self.closed + self.failed
    }
}

/// Per-connection result of committing one accept batch.
#[derive(Debug)]
pub struct BatchRegistration {
    /// Listener generation captured when the batch was collected.
    pub batch_generation: u64,
    /// One record per accepted connection, in accept order.
    pub records: Vec<BatchItemRecord>,
    /// Pending connections displaced by this batch's admissions.
    pub evicted: Vec<EvictedConnection>,
}

impl BatchRegistration {
    /// Audit the accept order: ordinals must be contiguous and the
    /// `(accept_generation, sequence)` pair must strictly increase.  A
    /// generation switch inside the batch therefore shows up as a generation
    /// step with the sequence restarting, never as a regression.
    pub fn verify_order(&self) -> Result<()> {
        let mut previous: Option<(u64, u64)> = None;
        for (expected, record) in self.records.iter().enumerate() {
            if record.ordinal != expected {
                return Err(Error::Invariant(format!(
                    "batch record ordinal {} sits at position {expected}",
                    record.ordinal
                )));
            }
            let key = (record.id.accept_generation, record.id.sequence);
            if let Some(prior) = previous {
                if key <= prior {
                    return Err(Error::Invariant(format!(
                        "connection {} breaks accept order after generation {} sequence {}",
                        record.id, prior.0, prior.1
                    )));
                }
            }
            previous = Some(key);
        }
        Ok(())
    }

    /// Locate every listener generation switch inside the batch.
    pub fn generation_switches(&self) -> Vec<GenerationSwitch> {
        let mut switches = Vec::new();
        let mut previous: Option<u64> = None;
        for record in &self.records {
            let generation = record.id.accept_generation;
            if let Some(from) = previous {
                if generation != from {
                    switches.push(GenerationSwitch {
                        ordinal: record.ordinal,
                        from,
                        to: generation,
                    });
                }
            }
            previous = Some(generation);
        }
        switches
    }

    /// Look up one connection's outcome.
    pub fn outcome_for(&self, id: ConnectionId) -> Option<&BatchItemOutcome> {
        self.records
            .iter()
            .find(|record| record.id == id)
            .map(|record| &record.outcome)
    }

    /// Tally the per-connection outcomes.
    pub fn summary(&self) -> BatchRegistrationSummary {
        let mut summary = BatchRegistrationSummary::default();
        for record in &self.records {
            match record.outcome {
                BatchItemOutcome::Registered => summary.registered += 1,
                BatchItemOutcome::AlreadyRegistered => summary.already_registered += 1,
                BatchItemOutcome::NotAdmitted { .. } => summary.not_admitted += 1,
                BatchItemOutcome::Closed { .. } => summary.closed += 1,
                BatchItemOutcome::Failed { .. } => summary.failed += 1,
            }
        }
        summary
    }

    /// Drain the live streams of every registered connection, in batch order.
    pub fn take_registered(self) -> Vec<AcceptedConnection> {
        self.records
            .into_iter()
            .filter_map(|mut record| record.take_connection())
            .collect()
    }
}

/// Commit one accept batch into the book and the pending queue.
///
/// `priority` and `ttl` apply to every fresh pending entry; `now` stamps the
/// book transitions.  The batch is consumed: registered streams are handed
/// back inside their records and every other descriptor is closed.  Items
/// are processed independently in accept order, so one failure neither
/// aborts the batch nor disturbs connections committed earlier.
pub fn register_batch(
    batch: AcceptBatch,
    book: &mut ConnectionBook,
    queue: &mut PendingQueue,
    priority: Priority,
    ttl: Duration,
    now: Instant,
) -> BatchRegistration {
    let mut records = Vec::with_capacity(batch.connections.len());
    let mut evicted = Vec::new();
    for (ordinal, connection) in batch.connections.into_iter().enumerate() {
        records.push(register_one(
            ordinal,
            connection,
            book,
            queue,
            priority,
            ttl,
            now,
            &mut evicted,
        ));
    }
    BatchRegistration {
        batch_generation: batch.generation,
        records,
        evicted,
    }
}

fn register_one(
    ordinal: usize,
    connection: AcceptedConnection,
    book: &mut ConnectionBook,
    queue: &mut PendingQueue,
    priority: Priority,
    ttl: Duration,
    now: Instant,
    evicted: &mut Vec<EvictedConnection>,
) -> BatchItemRecord {
    let id = connection.id;
    // A retry meets the record left by the earlier attempt.  Terminal
    // records mean the connection is already closed; live ones (pending,
    // offered or claimed) must not be enqueued or disturbed again.
    match book.record(id) {
        Ok(record) if record.phase.terminal() => {
            return BatchItemRecord::new(
                ordinal,
                id,
                BatchItemOutcome::Closed {
                    reason: format!("connection record is already {}", record.phase),
                },
            );
        }
        Ok(_) => return BatchItemRecord::new(ordinal, id, BatchItemOutcome::AlreadyRegistered),
        Err(_) => {}
    }
    // Refuse to register a connection the peer has already dropped.
    match connection.stream.take_error() {
        Ok(Some(error)) => {
            return BatchItemRecord::new(
                ordinal,
                id,
                BatchItemOutcome::Closed {
                    reason: format!("socket reports a pending error: {error}"),
                },
            );
        }
        Err(error) => {
            return BatchItemRecord::new(
                ordinal,
                id,
                BatchItemOutcome::Failed {
                    reason: format!("cannot query socket state: {error}"),
                },
            );
        }
        Ok(None) => {}
    }
    if let Err(error) = book.accept(id, connection.endpoints.clone(), now) {
        return BatchItemRecord::new(
            ordinal,
            id,
            BatchItemOutcome::Failed {
                reason: format!("connection book refused accept: {error}"),
            },
        );
    }
    let pending = match PendingConnection::new(id, connection.endpoints.clone(), priority, ttl) {
        Ok(pending) => pending,
        Err(error) => {
            return BatchItemRecord::new(
                ordinal,
                id,
                BatchItemOutcome::Failed {
                    reason: reject_recorded(
                        book,
                        id,
                        now,
                        format!("invalid pending entry: {error}"),
                    ),
                },
            );
        }
    };
    match queue.admit(pending) {
        Ok(AdmissionDecision::Accepted) => {}
        Ok(AdmissionDecision::Replaced(displaced)) => {
            let book_closed = book
                .reject(
                    displaced,
                    "displaced by higher-priority batch admission",
                    now,
                )
                .is_ok();
            evicted.push(EvictedConnection {
                id: displaced,
                book_closed,
            });
        }
        Ok(AdmissionDecision::RejectedFull) => {
            return BatchItemRecord::new(
                ordinal,
                id,
                BatchItemOutcome::NotAdmitted {
                    reason: reject_recorded(
                        book,
                        id,
                        now,
                        format!("pending queue is full (capacity {})", queue.capacity()),
                    ),
                },
            );
        }
        Err(error) => {
            return BatchItemRecord::new(
                ordinal,
                id,
                BatchItemOutcome::Failed {
                    reason: reject_recorded(
                        book,
                        id,
                        now,
                        format!("queue admission failed: {error}"),
                    ),
                },
            );
        }
    }
    if let Err(error) = book.enqueue(id, now) {
        // Roll the queue insertion back so a retry cannot meet a
        // half-registered connection or enqueue it twice.
        let _ = queue.cancel(&id);
        return BatchItemRecord::new(
            ordinal,
            id,
            BatchItemOutcome::Failed {
                reason: reject_recorded(
                    book,
                    id,
                    now,
                    format!("enqueue transition failed: {error}"),
                ),
            },
        );
    }
    BatchItemRecord::registered(ordinal, id, connection)
}

/// Reject the fresh book record of an item that cannot stay registered and
/// fold a cleanup failure into the reason so it is never dropped silently.
fn reject_recorded(
    book: &mut ConnectionBook,
    id: ConnectionId,
    now: Instant,
    reason: String,
) -> String {
    match book.reject(id, &reason, now) {
        Ok(()) => reason,
        Err(cleanup) => format!("{reason} (book cleanup failed: {cleanup})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::controller::ConnectionPhase;
    use crate::identity::{EndpointFingerprint, IdentityAllocator};
    use crate::listener::batch::{collect, BatchPolicy};
    use crate::listener::LoopbackListener;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};

    const TTL: Duration = Duration::from_secs(30);

    fn id(generation: u64, sequence: u64) -> ConnectionId {
        ConnectionId::new(9, generation, sequence, 1000 + generation * 100 + sequence).unwrap()
    }

    fn loopback_endpoints() -> EndpointFingerprint {
        EndpointFingerprint::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4001),
        )
        .unwrap()
    }

    /// One real loopback connection carrying a caller-chosen identity.  The
    /// client end is returned so the peer stays alive for the test.
    fn connection(id: ConnectionId) -> (AcceptedConnection, TcpStream) {
        let listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let endpoints =
            EndpointFingerprint::new(stream.local_addr().unwrap(), stream.peer_addr().unwrap())
                .unwrap();
        let accepted = AcceptedConnection {
            id,
            endpoints,
            accepted_at: Instant::now(),
            stream,
        };
        (accepted, client)
    }

    fn make_batch(generation: u64, connections: Vec<AcceptedConnection>) -> AcceptBatch {
        let now = Instant::now();
        AcceptBatch {
            generation,
            started_at: now,
            finished_at: now,
            connections,
            exhausted_budget: false,
        }
    }

    /// Accept `count` real loopback connections through the listener batch
    /// collector; the client ends are returned so the peers stay alive.
    fn collect_batch(count: usize) -> (AcceptBatch, Vec<TcpStream>) {
        let allocator = IdentityAllocator::new(7, 1).unwrap();
        let mut listener = LoopbackListener::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            allocator,
        )
        .unwrap();
        let address = listener.local_addr().unwrap();
        let clients: Vec<TcpStream> = (0..count)
            .map(|_| TcpStream::connect(address).unwrap())
            .collect();
        let policy = BatchPolicy {
            maximum: count,
            time_budget: Duration::from_secs(5),
        };
        let batch = collect(&mut listener, policy).unwrap();
        assert_eq!(batch.connections.len(), count);
        (batch, clients)
    }

    fn ids_of(batch: &AcceptBatch) -> Vec<ConnectionId> {
        batch
            .connections
            .iter()
            .map(|connection| connection.id)
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn fd_alive(fd: std::os::fd::RawFd) -> bool {
        std::fs::symlink_metadata(format!("/proc/self/fd/{fd}")).is_ok()
    }

    #[test]
    fn registers_batch_and_preserves_accept_order() {
        let (batch, _clients) = collect_batch(3);
        let ids = ids_of(&batch);
        let mut book = ConnectionBook::default();
        let mut queue = PendingQueue::new(8).unwrap();
        let registration = register_batch(
            batch,
            &mut book,
            &mut queue,
            Priority::Normal,
            TTL,
            Instant::now(),
        );
        assert_eq!(registration.records.len(), 3);
        assert!(registration
            .records
            .iter()
            .all(BatchItemRecord::is_registered));
        assert_eq!(
            registration.summary(),
            BatchRegistrationSummary {
                registered: 3,
                ..BatchRegistrationSummary::default()
            }
        );
        registration.verify_order().unwrap();
        assert_eq!(registration.generation_switches(), Vec::new());
        assert_eq!(queue.len(), 3);
        for id in ids {
            assert_eq!(book.record(id).unwrap().phase, ConnectionPhase::Pending);
            assert!(matches!(
                registration.outcome_for(id),
                Some(BatchItemOutcome::Registered)
            ));
        }
        let registered = registration.take_registered();
        assert_eq!(registered.len(), 3);
        book.check_invariants().unwrap();
        queue.check_invariants().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn full_queue_marks_not_admitted_and_closes_only_that_fd() {
        let (batch, _clients) = collect_batch(2);
        let ids = ids_of(&batch);
        let fds: Vec<_> = batch
            .connections
            .iter()
            .map(|connection| connection.raw_fd())
            .collect();
        let mut book = ConnectionBook::default();
        let mut queue = PendingQueue::new(1).unwrap();
        let registration = register_batch(
            batch,
            &mut book,
            &mut queue,
            Priority::Normal,
            TTL,
            Instant::now(),
        );
        assert!(registration.records[0].is_registered());
        assert!(matches!(
            registration.records[1].outcome,
            BatchItemOutcome::NotAdmitted { .. }
        ));
        assert_eq!(registration.summary().not_admitted, 1);
        // The registered connection keeps its descriptor; the refused one is
        // closed immediately.
        assert!(fd_alive(fds[0]));
        assert!(!fd_alive(fds[1]));
        assert_eq!(queue.len(), 1);
        assert!(queue.contains(&ids[0]));
        assert_eq!(book.record(ids[0]).unwrap().phase, ConnectionPhase::Pending);
        assert!(book.record(ids[1]).unwrap().phase.terminal());
        book.check_invariants().unwrap();
        queue.check_invariants().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retry_never_enqueues_a_registered_connection_twice() {
        let (batch, _clients) = collect_batch(2);
        let ids = ids_of(&batch);
        let mut book = ConnectionBook::default();
        let mut queue = PendingQueue::new(4).unwrap();
        let now = Instant::now();
        let first = register_batch(batch, &mut book, &mut queue, Priority::Normal, TTL, now);
        assert!(first.records.iter().all(BatchItemRecord::is_registered));
        let history_len = book.history().len();
        // The caller takes the registered streams for handoff.
        let handed_over = first.take_registered();
        let handed_over_fds: Vec<_> = handed_over
            .iter()
            .map(|connection| connection.raw_fd())
            .collect();
        // A retry presents the same identities again with fresh descriptors.
        let mut retry_connections = Vec::new();
        let mut retry_clients = Vec::new();
        let mut retry_fds = Vec::new();
        for id in ids.iter().copied() {
            let (connection, client) = connection(id);
            retry_fds.push(connection.raw_fd());
            retry_connections.push(connection);
            retry_clients.push(client);
        }
        let second = register_batch(
            make_batch(1, retry_connections),
            &mut book,
            &mut queue,
            Priority::Normal,
            TTL,
            now,
        );
        assert!(second
            .records
            .iter()
            .all(|record| record.outcome == BatchItemOutcome::AlreadyRegistered));
        assert_eq!(queue.len(), 2);
        assert_eq!(book.history().len(), history_len);
        // The retry's duplicate descriptors are closed; the descriptors that
        // were already handed over stay open.
        for fd in retry_fds {
            assert!(!fd_alive(fd));
        }
        for fd in handed_over_fds {
            assert!(fd_alive(fd));
        }
        drop(handed_over);
        drop(retry_clients);
        book.check_invariants().unwrap();
        queue.check_invariants().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn terminal_record_is_reported_closed() {
        let (batch, _clients) = collect_batch(1);
        let id = ids_of(&batch)[0];
        let mut book = ConnectionBook::default();
        let mut queue = PendingQueue::new(2).unwrap();
        let now = Instant::now();
        let first = register_batch(batch, &mut book, &mut queue, Priority::Normal, TTL, now);
        assert!(first.records[0].is_registered());
        // The connection leaves the pending state and is later closed.
        drop(queue.cancel(&id));
        book.reject(id, "handoff abandoned", now).unwrap();
        // A retry now meets the terminal record.
        let (connection, _client) = connection(id);
        let fd = connection.raw_fd();
        let second = register_batch(
            make_batch(1, vec![connection]),
            &mut book,
            &mut queue,
            Priority::Normal,
            TTL,
            now,
        );
        assert!(matches!(
            second.records[0].outcome,
            BatchItemOutcome::Closed { .. }
        ));
        assert!(!fd_alive(fd));
        assert!(queue.is_empty());
        book.check_invariants().unwrap();
        queue.check_invariants().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_failure_closes_only_its_own_fd() {
        let mut book = ConnectionBook::default();
        let mut queue = PendingQueue::new(4).unwrap();
        let now = Instant::now();
        // A queue-only entry with no book record makes the middle item's
        // admission fail with a duplicate error.
        let clash = id(1, 2);
        queue
            .admit(
                PendingConnection::new(clash, loopback_endpoints(), Priority::Normal, TTL).unwrap(),
            )
            .unwrap();
        let mut connections = Vec::new();
        let mut clients = Vec::new();
        let mut fds = Vec::new();
        for sequence in 1..=3 {
            let (connection, client) = connection(id(1, sequence));
            fds.push(connection.raw_fd());
            connections.push(connection);
            clients.push(client);
        }
        let registration = register_batch(
            make_batch(1, connections),
            &mut book,
            &mut queue,
            Priority::Normal,
            TTL,
            now,
        );
        assert!(registration.records[0].is_registered());
        assert!(matches!(
            registration.records[1].outcome,
            BatchItemOutcome::Failed { .. }
        ));
        assert!(registration.records[2].is_registered());
        // Only the failed item's descriptor is gone.
        assert!(fd_alive(fds[0]));
        assert!(!fd_alive(fds[1]));
        assert!(fd_alive(fds[2]));
        // The pre-existing entry and both new registrations survive.
        assert_eq!(queue.len(), 3);
        assert!(queue.contains(&clash));
        assert!(queue.contains(&id(1, 1)));
        assert!(queue.contains(&id(1, 3)));
        // The failed item's book record is terminal, never pending.
        assert!(book.record(id(1, 2)).unwrap().phase.terminal());
        drop(clients);
        book.check_invariants().unwrap();
        queue.check_invariants().unwrap();
    }

    #[test]
    fn invalid_ttl_fails_every_item_without_touching_the_queue() {
        let (batch, _clients) = collect_batch(2);
        let ids = ids_of(&batch);
        let mut book = ConnectionBook::default();
        let mut queue = PendingQueue::new(2).unwrap();
        let registration = register_batch(
            batch,
            &mut book,
            &mut queue,
            Priority::Normal,
            Duration::ZERO,
            Instant::now(),
        );
        assert!(registration
            .records
            .iter()
            .all(|record| matches!(record.outcome, BatchItemOutcome::Failed { .. })));
        assert_eq!(registration.summary().failed, 2);
        assert!(queue.is_empty());
        for id in ids {
            assert!(book.record(id).unwrap().phase.terminal());
        }
        book.check_invariants().unwrap();
        queue.check_invariants().unwrap();
    }

    #[test]
    fn generation_switch_inside_batch_stays_auditable() {
        let mut book = ConnectionBook::default();
        let mut queue = PendingQueue::new(8).unwrap();
        let mut connections = Vec::new();
        let mut clients = Vec::new();
        for (generation, sequence) in [(1, 1), (1, 2), (2, 1), (2, 2)] {
            let (connection, client) = connection(id(generation, sequence));
            connections.push(connection);
            clients.push(client);
        }
        let registration = register_batch(
            make_batch(1, connections),
            &mut book,
            &mut queue,
            Priority::Normal,
            TTL,
            Instant::now(),
        );
        assert_eq!(registration.summary().registered, 4);
        registration.verify_order().unwrap();
        assert_eq!(
            registration.generation_switches(),
            vec![GenerationSwitch {
                ordinal: 2,
                from: 1,
                to: 2
            }]
        );
        // Each record carries its own accept generation and sequence.
        let keys: Vec<_> = registration
            .records
            .iter()
            .map(|record| (record.id.accept_generation, record.id.sequence))
            .collect();
        assert_eq!(keys, vec![(1, 1), (1, 2), (2, 1), (2, 2)]);
        assert_eq!(queue.generation_depth(1), 2);
        assert_eq!(queue.generation_depth(2), 2);
        drop(clients);
        book.check_invariants().unwrap();
        queue.check_invariants().unwrap();
    }

    #[test]
    fn verify_order_rejects_regressions_and_duplicates() {
        let mut book = ConnectionBook::default();
        let mut queue = PendingQueue::new(8).unwrap();
        let now = Instant::now();
        // A generation regression inside one batch.
        let mut connections = Vec::new();
        let mut clients = Vec::new();
        for key in [(2, 1), (1, 1)] {
            let (connection, client) = connection(id(key.0, key.1));
            connections.push(connection);
            clients.push(client);
        }
        let regressed = register_batch(
            make_batch(2, connections),
            &mut book,
            &mut queue,
            Priority::Normal,
            TTL,
            now,
        );
        assert!(regressed.verify_order().is_err());
        // A duplicate identity appears twice: the retry is not enqueued, but
        // the order audit still flags the repeated (generation, sequence).
        let (first_connection, first_client) = connection(id(3, 1));
        let (second_connection, second_client) = connection(id(3, 1));
        let duplicated = register_batch(
            make_batch(3, vec![first_connection, second_connection]),
            &mut book,
            &mut queue,
            Priority::Normal,
            TTL,
            now,
        );
        assert!(matches!(
            duplicated.records[1].outcome,
            BatchItemOutcome::AlreadyRegistered
        ));
        assert!(duplicated.verify_order().is_err());
        drop(clients);
        drop(first_client);
        drop(second_client);
        book.check_invariants().unwrap();
        queue.check_invariants().unwrap();
    }

    #[test]
    fn higher_priority_batch_evicts_and_reports() {
        let mut book = ConnectionBook::default();
        let mut queue = PendingQueue::new(1).unwrap();
        let now = Instant::now();
        let (bulk, _bulk_client) = connection(id(1, 1));
        let first = register_batch(
            make_batch(1, vec![bulk]),
            &mut book,
            &mut queue,
            Priority::Bulk,
            TTL,
            now,
        );
        assert!(first.records[0].is_registered());
        let (urgent, _urgent_client) = connection(id(1, 2));
        let second = register_batch(
            make_batch(1, vec![urgent]),
            &mut book,
            &mut queue,
            Priority::Urgent,
            TTL,
            now,
        );
        assert!(second.records[0].is_registered());
        assert_eq!(
            second.evicted,
            vec![EvictedConnection {
                id: id(1, 1),
                book_closed: true
            }]
        );
        assert!(book.record(id(1, 1)).unwrap().phase.terminal());
        assert_eq!(
            book.record(id(1, 2)).unwrap().phase,
            ConnectionPhase::Pending
        );
        assert_eq!(queue.len(), 1);
        assert!(queue.contains(&id(1, 2)));
        book.check_invariants().unwrap();
        queue.check_invariants().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reset_peer_is_reported_closed() {
        use std::os::fd::AsRawFd;
        use std::os::raw::{c_int, c_void};
        const SOL_SOCKET: c_int = 1;
        const SO_LINGER: c_int = 13;
        #[repr(C)]
        struct Linger {
            l_onoff: c_int,
            l_linger: c_int,
        }
        extern "C" {
            fn setsockopt(
                fd: c_int,
                level: c_int,
                name: c_int,
                value: *const c_void,
                len: u32,
            ) -> c_int;
        }
        const POLLERR: i16 = 0x008;
        const POLLHUP: i16 = 0x010;
        #[repr(C)]
        struct PollFd {
            fd: c_int,
            events: i16,
            revents: i16,
        }
        extern "C" {
            fn poll(fds: *mut PollFd, count: u64, timeout_ms: c_int) -> c_int;
        }
        let (batch, clients) = collect_batch(1);
        let id = ids_of(&batch)[0];
        let fd = batch.connections[0].raw_fd();
        // RST the accepted socket: linger-zero close, then wait for the
        // error to become visible on the server side.  Poll reports the
        // error condition without clearing the pending socket error, which
        // registration must still be able to observe.
        let client = clients.into_iter().next().unwrap();
        let linger = Linger {
            l_onoff: 1,
            l_linger: 0,
        };
        let result = unsafe {
            setsockopt(
                client.as_raw_fd(),
                SOL_SOCKET,
                SO_LINGER,
                (&linger as *const Linger).cast(),
                std::mem::size_of::<Linger>() as u32,
            )
        };
        assert_eq!(result, 0);
        drop(client);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut polled = PollFd {
                fd,
                events: POLLERR | POLLHUP,
                revents: 0,
            };
            let ready = unsafe { poll(&mut polled, 1, 50) };
            assert!(ready >= 0, "poll failed");
            if ready > 0 && polled.revents & (POLLERR | POLLHUP) != 0 {
                break;
            }
            assert!(Instant::now() < deadline, "peer reset never surfaced");
        }
        let mut book = ConnectionBook::default();
        let mut queue = PendingQueue::new(2).unwrap();
        let registration = register_batch(
            batch,
            &mut book,
            &mut queue,
            Priority::Normal,
            TTL,
            Instant::now(),
        );
        assert!(matches!(
            registration.records[0].outcome,
            BatchItemOutcome::Closed { .. }
        ));
        assert!(!fd_alive(fd));
        assert!(queue.is_empty());
        // A connection closed before registration never enters the book.
        assert!(book.record(id).is_err());
        book.check_invariants().unwrap();
        queue.check_invariants().unwrap();
    }
}

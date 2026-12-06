//! Process and descriptor runtime for a local mixed-version rollout.
//!
//! The runtime is the only place that spawns worker processes, performs the
//! capability handshake over their control sockets, and moves TCP descriptors
//! with `SCM_RIGHTS`.  All *decisions* remain in the deterministic
//! [`super::coordinator::RolloutCoordinator`]; this module executes them and
//! records the outcomes in the [`super::journal::RolloutJournal`].

use super::capability::{negotiate, CapabilityAdvertisement, NegotiatedContract};
use super::coordinator::{
    FailureDecision, HandoffFailure, RollbackDecision, RolloutCoordinator,
};
use super::journal::{RolloutEventKind, RolloutJournal};
use crate::generation::GenerationManager;
use crate::handoff::{send_descriptor, HandoffEnvelope, LeaseBook};
use crate::handoff::protocol::ControlMessage;
use crate::identity::ConnectionId;
use crate::receipt::{ReceiptKind, ReceiptLog};
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Description of the candidate binary supplied by the operator.
#[derive(Clone, Debug)]
pub struct CandidateSpec {
    pub binary: PathBuf,
    pub name: String,
    pub generation: u64,
    pub env: Vec<(String, String)>,
}

/// One worker process plus its private `SCM_RIGHTS` control channel.
pub struct WorkerEndpoint {
    pub name: String,
    child: Option<Child>,
    control: UnixStream,
    lock: Arc<Mutex<()>>,
}

impl std::fmt::Debug for WorkerEndpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WorkerEndpoint")
            .field("name", &self.name)
            .field("pid", &self.pid())
            .finish()
    }
}

impl WorkerEndpoint {
    pub fn spawn(binary: &Path, name: &str, extra_env: Vec<(String, String)>) -> Result<Self> {
        let (parent, child) = UnixStream::pair()?;
        let fd = child.into_raw_fd();
        let mut command = Command::new(binary);
        command
            .arg(name)
            .arg(fd.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        for (key, value) in extra_env {
            command.env(key, value);
        }
        unsafe {
            command.pre_exec(move || {
                const F_SETFD: i32 = 2;
                extern "C" {
                    fn fcntl(fd: i32, command: i32, argument: i32) -> i32;
                }
                if fcntl(fd, F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let process = command.spawn()?;
        // Release the coordinator's duplicate of the child endpoint so the
        // worker observes EOF when the control channel closes.
        unsafe { drop(UnixStream::from_raw_fd(fd)) };
        Ok(Self {
            name: name.to_owned(),
            child: Some(process),
            control: parent,
            lock: Arc::new(Mutex::new(())),
        })
    }

    /// Endpoint placeholder when the candidate process never started.
    pub fn dead(name: &str) -> Result<Self> {
        let (parent, _peer) = UnixStream::pair()?;
        Ok(Self {
            name: name.to_owned(),
            child: None,
            control: parent,
            lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    pub fn set_control_timeout(&mut self, timeout: Duration) -> Result<()> {
        self.control.set_read_timeout(Some(timeout))?;
        self.control.set_write_timeout(Some(timeout))?;
        Ok(())
    }

    pub fn terminate(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Clone of the channel serialization lock.  Holding a guard on it across
    /// one complete transaction (sendmsg through delivery report) prevents
    /// concurrent connections interleaving frames on one control stream.
    pub fn channel_lock(&self) -> Arc<Mutex<()>> {
        self.lock.clone()
    }

    /// Best-effort observed process status.
    pub fn exit_status(&mut self) -> String {
        let Some(child) = self.child.as_mut() else {
            return "never-spawned".into();
        };
        match child.try_wait() {
            Ok(Some(status)) => status.to_string(),
            Ok(None) => "running".into(),
            Err(error) => format!("wait-error:{error}"),
        }
    }

    fn write_line(&mut self, line: &str) -> Result<()> {
        let _guard = self.lock.lock().expect("worker lock poisoned");
        writeln!(self.control, "{line}")?;
        self.control.flush()?;
        Ok(())
    }

    /// Read one newline-terminated line without any read buffering.  This is
    /// required on the control channel because a `BufReader` could prefetch
    /// bytes belonging to a later `SCM_RIGHTS` message delivered via recvmsg.
    fn read_line_unbuffered(&mut self) -> Result<String> {
        use std::io::Read;
        let mut line = String::new();
        let mut byte = [0u8; 1];
        loop {
            let count = self.control.read(&mut byte)?;
            if count == 0 {
                if line.is_empty() {
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "control channel closed",
                    )));
                }
                break;
            }
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0] as char);
        }
        Ok(line)
    }
}

impl Drop for WorkerEndpoint {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Why a candidate could not complete the capability handshake.
#[derive(Clone, Debug)]
pub struct HandshakeFailure {
    pub reason: String,
}

/// Result of warming a candidate.
#[derive(Debug)]
pub enum Warmup {
    Ready {
        endpoint: WorkerEndpoint,
        contract: NegotiatedContract,
    },
    Rejected {
        endpoint: WorkerEndpoint,
        decision: RollbackDecision,
        reason: String,
    },
}

/// The full mutable daemon runtime shared by connection worker threads.
pub struct RolloutRuntime {
    pub coordinator: RolloutCoordinator,
    pub generations: GenerationManager,
    pub leases: LeaseBook,
    pub journal: RolloutJournal,
    pub receipts: ReceiptLog,
    pub workers: BTreeMap<String, Arc<Mutex<WorkerEndpoint>>>,
}

impl RolloutRuntime {
    /// Construct the initial single-generation runtime around the spawned
    /// initial worker's bookkeeping.
    pub fn new(
        initial_worker: String,
        receipt_path: impl Into<PathBuf>,
        journal_path: impl Into<PathBuf>,
    ) -> Result<Self> {
        Ok(Self {
            coordinator: RolloutCoordinator::new(1, initial_worker.clone())?,
            generations: GenerationManager::new(1, initial_worker)?,
            leases: LeaseBook::default(),
            journal: RolloutJournal::open(journal_path)?,
            receipts: ReceiptLog::open(receipt_path)?,
            workers: BTreeMap::new(),
        })
    }

    pub fn active_worker(&self) -> String {
        self.coordinator.active_worker().to_owned()
    }

    pub fn active_generation(&self) -> u64 {
        self.coordinator.active_generation()
    }

    /// Admit the bootstrap worker by completing its capability handshake.
    /// Unlike a candidate there is no older generation to fall back to, so a
    /// handshake failure is fatal rather than a rollback event.
    pub fn admit_initial_worker(
        &mut self,
        mut endpoint: WorkerEndpoint,
        daemon_identity: &str,
        handshake_timeout: Duration,
    ) -> Result<NegotiatedContract> {
        let contract = self
            .handshake(&mut endpoint, daemon_identity, handshake_timeout)
            .map_err(|failure| Error::InvalidEnvelope(failure.reason))?;
        self.register_worker(endpoint);
        Ok(contract)
    }

    /// Spawn the candidate and complete the capability handshake.  New
    /// dispatch continues to the old generation throughout; any failure rolls
    /// back without ever cutting over.
    pub fn warm_candidate(
        &mut self,
        spec: &CandidateSpec,
        daemon_identity: &str,
        handshake_timeout: Duration,
    ) -> Result<Warmup> {
        self.coordinator
            .candidate_spawned(spec.generation, spec.name.clone())?;
        self.journal.append(
            RolloutEventKind::CandidateSpawned,
            spec.generation,
            spec.name.clone(),
            None,
            format!("binary={}", spec.binary.display()),
        )?;

        let mut endpoint = match WorkerEndpoint::spawn(&spec.binary, &spec.name, spec.env.clone()) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                let reason = format!("candidate_spawn_failed: {error}");
                let decision = self.pre_cutover_rollback(spec, reason.clone())?;
                return Ok(Warmup::Rejected {
                    endpoint: WorkerEndpoint::dead(&spec.name)?,
                    decision,
                    reason,
                });
            }
        };

        match self.handshake(&mut endpoint, daemon_identity, handshake_timeout) {
            Ok(contract) => {
                let summary = contract_summary(&contract);
                self.coordinator.handshake_accepted(summary.clone())?;
                self.journal.append(
                    RolloutEventKind::HandshakeAccepted,
                    spec.generation,
                    spec.name.clone(),
                    None,
                    summary,
                )?;
                Ok(Warmup::Ready { endpoint, contract })
            }
            Err(failure) => {
                endpoint.terminate();
                self.journal.append(
                    RolloutEventKind::HandshakeRejected,
                    spec.generation,
                    spec.name.clone(),
                    None,
                    failure.reason.clone(),
                )?;
                let decision = self.pre_cutover_rollback(spec, failure.reason.clone())?;
                Ok(Warmup::Rejected {
                    endpoint,
                    decision,
                    reason: failure.reason,
                })
            }
        }
    }

    fn handshake(
        &self,
        endpoint: &mut WorkerEndpoint,
        daemon_identity: &str,
        timeout: Duration,
    ) -> std::result::Result<NegotiatedContract, HandshakeFailure> {
        endpoint
            .set_control_timeout(timeout)
            .map_err(|error| HandshakeFailure {
                reason: format!("candidate_control_timeout: {error}"),
            })?;
        let daemon_advert = CapabilityAdvertisement::daemon(daemon_identity);
        endpoint
            .write_line(&daemon_advert.line())
            .map_err(|error| HandshakeFailure {
                reason: format!("candidate_unreachable: {error}"),
            })?;
        // Unbuffered read: never prefetch bytes belonging to a later
        // SCM_RIGHTS descriptor message on this same control stream.
        let line = match endpoint.read_line_unbuffered() {
            Ok(line) => line,
            Err(Error::Io(io_error))
                if io_error.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                return Err(HandshakeFailure {
                    reason: format!("candidate_exited status={}", endpoint.exit_status()),
                })
            }
            Err(error) => {
                return Err(HandshakeFailure {
                    reason: format!("candidate_handshake_io: {error}"),
                })
            }
        };
        if line.starts_with("HELLOERR\t") {
            return Err(HandshakeFailure {
                reason: format!("candidate_refused: {}", line.trim_end()),
            });
        }
        let candidate_advert =
            CapabilityAdvertisement::parse(line.trim_end()).map_err(|error| {
                HandshakeFailure {
                    reason: format!("malformed_handshake: {error}"),
                }
            })?;
        let contract = negotiate(&daemon_advert, &candidate_advert).map_err(|error| {
            HandshakeFailure {
                reason: format!("{}: {error}", error.code()),
            }
        })?;
        endpoint
            .write_line(&format!("HELLOACK\t{}", contract.envelope_version))
            .map_err(|error| HandshakeFailure {
                reason: format!("helloack_failed: {error}"),
            })?;
        Ok(contract)
    }

    /// Promote the warmed candidate; the old generation begins draining.
    pub fn cutover(
        &mut self,
        spec: &CandidateSpec,
        drain_timeout: Duration,
    ) -> Result<u64> {
        let previous_coordinator = self.coordinator.cutover(drain_timeout)?;
        self.generations.activate(spec.generation, spec.name.clone(), drain_timeout)?;
        self.journal.append(
            RolloutEventKind::Cutover,
            spec.generation,
            spec.name.clone(),
            None,
            format!(
                "previous_generation={previous_coordinator} drain_timeout={drain_timeout:?}"
            ),
        )?;
        Ok(previous_coordinator)
    }

    pub fn register_worker(&mut self, endpoint: WorkerEndpoint) -> Arc<Mutex<WorkerEndpoint>> {
        let name = endpoint.name.clone();
        let shared = Arc::new(Mutex::new(endpoint));
        self.workers.insert(name, shared.clone());
        shared
    }

    /// Record a committed candidate claim as a pinned, non-reassignable owner.
    pub fn record_pin(
        &mut self,
        generation: u64,
        worker: &str,
        connection: ConnectionId,
        lease_epoch: u64,
    ) -> Result<()> {
        self.coordinator
            .record_claim(generation, worker, connection)?;
        self.generations
            .record_claim(generation, worker, connection.to_string(), Instant::now())?;
        self.journal.append(
            RolloutEventKind::PinClaim,
            generation,
            worker,
            Some(connection),
            format!("lease_epoch={lease_epoch}"),
        )?;
        Ok(())
    }

    /// Execute one full descriptor transaction against the currently active
    /// worker and apply rollback/rollback semantics on failure.  The owned
    /// descriptor stays alive for the whole call, including any reoffer.
    pub fn dispatch(
        runtime: Arc<Mutex<Self>>,
        connection: ConnectionId,
        mut descriptor: OwnedFd,
        nonce: u64,
    ) -> Result<DispatchOutcome> {
        match Self::attempt(runtime.clone(), connection, &mut descriptor, nonce) {
            Ok(outcome) => Ok(outcome),
            Err(transaction) => Self::handle_failure(runtime, transaction, &mut descriptor),
        }
    }

    fn attempt(
        runtime: Arc<Mutex<Self>>,
        connection: ConnectionId,
        descriptor: &mut OwnedFd,
        nonce: u64,
    ) -> std::result::Result<DispatchOutcome, FailedTransaction> {
        let fd = descriptor.as_raw_fd();
        let (worker_name, generation, envelope) = {
            let mut runtime = runtime.lock().expect("runtime poisoned");
            let worker_name = runtime.coordinator.active_worker().to_owned();
            let generation = runtime.coordinator.active_generation();
            let envelope = runtime
                .leases
                .offer(connection, worker_name.clone(), 0, Duration::from_secs(5), nonce)
                .map_err(|error| FailedTransaction::fatal(connection, error.to_string()))?;
            runtime
                .receipts
                .append(
                    ReceiptKind::Offered,
                    connection,
                    envelope.lease_epoch,
                    worker_name.clone(),
                    0,
                    format!("ack={:016x}", envelope.ack_token()),
                )
                .map_err(|error| FailedTransaction::fatal(connection, error.to_string()))?;
            (worker_name, generation, envelope)
        };
        let endpoint = {
            let runtime = runtime.lock().expect("runtime poisoned");
            runtime
                .workers
                .get(&worker_name)
                .cloned()
                .ok_or_else(|| {
                    FailedTransaction::candidate(
                        connection,
                        generation,
                        envelope.lease_epoch,
                        false,
                        format!("worker {worker_name} has no control channel"),
                    )
                })?
        };
        let result = transact(endpoint, &envelope, fd);
        let mut runtime = runtime.lock().expect("runtime poisoned");
        match result {
            Ok(TransactionResult::Completed { bytes, frames, digest }) => {
                // Commit the claim before terminal receipts.  For a candidate
                // generation this also pins the connection in the journal.
                let claim = if let Some(candidate) = runtime.coordinator.candidate() {
                    if candidate.generation == generation {
                        runtime.record_pin(
                            generation,
                            &worker_name,
                            connection,
                            envelope.lease_epoch,
                        )
                    } else {
                        runtime.generations.record_claim(
                            generation,
                            &worker_name,
                            connection.to_string(),
                            Instant::now(),
                        )
                    }
                } else {
                    runtime.generations.record_claim(
                        generation,
                        &worker_name,
                        connection.to_string(),
                        Instant::now(),
                    )
                };
                claim.map_err(|error| {
                    FailedTransaction::fatal(connection, error.to_string())
                })?;
                runtime
                    .receipts
                    .append(
                        ReceiptKind::Claimed,
                        connection,
                        envelope.lease_epoch,
                        worker_name.clone(),
                        0,
                        "worker acknowledged descriptor identity",
                    )
                    .map_err(|error| FailedTransaction::fatal(connection, error.to_string()))?;
                runtime
                    .receipts
                    .append(
                        ReceiptKind::Delivered,
                        connection,
                        envelope.lease_epoch,
                        worker_name.clone(),
                        bytes,
                        format!("frames={frames} digest={digest}"),
                    )
                    .map_err(|error| FailedTransaction::fatal(connection, error.to_string()))?;
                runtime
                    .receipts
                    .append(
                        ReceiptKind::Closed,
                        connection,
                        envelope.lease_epoch,
                        worker_name,
                        bytes,
                        "peer half-closed and worker flushed echo",
                    )
                    .map_err(|error| FailedTransaction::fatal(connection, error.to_string()))?;
                runtime
                    .generations
                    .record_close(generation, &connection.to_string())
                    .ok();
                runtime.leases.finish(connection);
                Ok(DispatchOutcome::Completed { bytes })
            }
            Ok(TransactionResult::Rejected { reason }) => Err(FailedTransaction::candidate(
                connection,
                generation,
                envelope.lease_epoch,
                false,
                reason,
            )),
            Err(error) => Err(FailedTransaction::candidate(
                connection,
                generation,
                envelope.lease_epoch,
                error.claimed,
                error.reason,
            )),
        }
    }

    fn handle_failure(
        runtime: Arc<Mutex<Self>>,
        transaction: FailedTransaction,
        descriptor: &mut OwnedFd,
    ) -> Result<DispatchOutcome> {
        if !transaction.candidate_attributable {
            return Err(Error::Invariant(transaction.reason));
        }
        let mut runtime = runtime.lock().expect("runtime poisoned");
        let decision = runtime.apply_handoff_failure(HandoffFailure {
            target_generation: transaction.target_generation,
            connection: Some(transaction.connection),
            lease_epoch: transaction.lease_epoch,
            claimed: transaction.claimed,
            reason: transaction.reason.clone(),
        })?;

        for connection_decision in &decision.connection_decisions {
            match connection_decision {
                FailureDecision::PinnedClose { connection } => {
                    // The candidate had already committed a claim; record that
                    // owner truth first, then revoke the dead lease and finally
                    // emit the terminal rejected receipt.  The pinned owner is
                    // preserved in evidence and the connection is never
                    // re-offered to another worker.
                    runtime.receipts.append(
                        ReceiptKind::Claimed,
                        *connection,
                        transaction.lease_epoch,
                        decision.candidate_worker.clone(),
                        0,
                        "candidate claim committed before failure; owner pinned",
                    )?;
                    runtime.receipts.append(
                        ReceiptKind::Revoked,
                        *connection,
                        transaction.lease_epoch,
                        decision.candidate_worker.clone(),
                        0,
                        "candidate generation rolled back with pinned owner",
                    )?;
                    runtime.receipts.append(
                        ReceiptKind::Rejected,
                        *connection,
                        transaction.lease_epoch,
                        decision.candidate_worker.clone(),
                        0,
                        format!(
                            "pinned after candidate claim; not reassigned: {}",
                            transaction.reason
                        ),
                    )?;
                    return Ok(DispatchOutcome::PinnedAndClosed {
                        connection: *connection,
                    });
                }
                FailureDecision::ReofferToRestored { connection } => {
                    let restored_generation = decision.restored_generation;
                    let restored_worker = decision.restored_worker.clone();
                    runtime.receipts.append(
                        ReceiptKind::Revoked,
                        *connection,
                        transaction.lease_epoch,
                        decision.candidate_worker.clone(),
                        0,
                        format!("rollback reoffer to {restored_worker}"),
                    )?;
                    let nonce = connection.digest()
                        ^ transaction
                            .lease_epoch
                            .wrapping_add(0x9e3779b97f4a7c15);
                    let envelope = runtime.leases.offer(
                        *connection,
                        restored_worker.clone(),
                        0,
                        Duration::from_secs(5),
                        nonce,
                    )?;
                    runtime.receipts.append(
                        ReceiptKind::Offered,
                        *connection,
                        envelope.lease_epoch,
                        restored_worker.clone(),
                        0,
                        format!(
                            "rollback-reoffer ack={:016x}",
                            envelope.ack_token()
                        ),
                    )?;
                    let endpoint = runtime
                        .workers
                        .get(&restored_worker)
                        .cloned()
                        .ok_or_else(|| {
                            Error::Invariant(
                                "restored worker endpoint missing during reoffer".into(),
                            )
                        })?;
                    match transact(endpoint, &envelope, descriptor.as_raw_fd()) {
                        Ok(TransactionResult::Completed { bytes, frames, digest }) => {
                            runtime.receipts.append(
                                ReceiptKind::Claimed,
                                *connection,
                                envelope.lease_epoch,
                                restored_worker.clone(),
                                0,
                                "restored generation claimed rollback reoffer",
                            )?;
                            runtime.receipts.append(
                                ReceiptKind::Delivered,
                                *connection,
                                envelope.lease_epoch,
                                restored_worker.clone(),
                                bytes,
                                format!("frames={frames} digest={digest}"),
                            )?;
                            runtime.receipts.append(
                                ReceiptKind::Closed,
                                *connection,
                                envelope.lease_epoch,
                                restored_worker.clone(),
                                bytes,
                                "rollback reoffer completed on restored generation",
                            )?;
                            runtime
                                .generations
                                .record_claim(
                                    restored_generation,
                                    &restored_worker,
                                    connection.to_string(),
                                    Instant::now(),
                                )
                                .ok();
                            runtime
                                .generations
                                .record_close(
                                    restored_generation,
                                    &connection.to_string(),
                                )
                                .ok();
                            runtime.leases.finish(*connection);
                            return Ok(DispatchOutcome::ReofferedAndCompleted {
                                connection: *connection,
                                bytes,
                            });
                        }
                        Ok(TransactionResult::Rejected { reason })
                        | Err(TransactError { reason, .. }) => {
                            runtime.receipts.append(
                                ReceiptKind::Rejected,
                                *connection,
                                envelope.lease_epoch,
                                restored_worker,
                                0,
                                format!("restored generation could not recover: {reason}"),
                            )?;
                            return Ok(DispatchOutcome::Rejected {
                                connection: *connection,
                                reason,
                            });
                        }
                    }
                }
                FailureDecision::GenerationOnly => {}
            }
        }
        Err(Error::Invariant(format!(
            "rollback of generation {} produced no connection decision",
            decision.rolled_back_generation
        )))
    }

    /// Coordinator + generation-manager + journal rollback, then stop the
    /// dead candidate endpoint.
    fn apply_handoff_failure(
        &mut self,
        failure: HandoffFailure,
    ) -> Result<RollbackDecision> {
        // A post-claim failure means the candidate already owned the
        // descriptor.  Record the pin before the rollback so the durable
        // rollback receipt can prove the connection was never reassigned.
        if failure.claimed {
            if let Some(connection) = failure.connection {
                if let Some(candidate) = self.coordinator.candidate() {
                    if candidate.generation == failure.target_generation {
                        self.record_pin(
                            failure.target_generation,
                            &candidate.worker.clone(),
                            connection,
                            failure.lease_epoch,
                        )?;
                    }
                }
            }
        }
        let decision = {
            let mut driver = RolloutExecution {
                coordinator: &mut self.coordinator,
                journal: &mut self.journal,
            };
            driver.handoff_failed(failure)?
        };
        self.generations
            .rollback(decision.rolled_back_generation)?;
        if let Some(endpoint) = self.workers.get(&decision.candidate_worker) {
            endpoint.lock().expect("worker lock").terminate();
        }
        Ok(decision)
    }

    fn pre_cutover_rollback(
        &mut self,
        spec: &CandidateSpec,
        reason: String,
    ) -> Result<RollbackDecision> {
        let mut decision = self.coordinator.handshake_rejected(reason.clone())?;
        decision.connection_decisions = vec![FailureDecision::GenerationOnly];
        self.journal.append(
            RolloutEventKind::Rollback,
            decision.rolled_back_generation,
            spec.name.clone(),
            None,
            decision.detail.clone(),
        )?;
        Ok(decision)
    }
}

/// Journaling adapter around the deterministic coordinator.
struct RolloutExecution<'a> {
    coordinator: &'a mut RolloutCoordinator,
    journal: &'a mut RolloutJournal,
}

impl<'a> RolloutExecution<'a> {
    fn handoff_failed(&mut self, failure: HandoffFailure) -> Result<RollbackDecision> {
        let decision = self.coordinator.handoff_failed(failure.clone())?;
        self.journal.append(
            RolloutEventKind::Rollback,
            decision.rolled_back_generation,
            decision.candidate_worker.clone(),
            failure.connection,
            decision.detail.clone(),
        )?;
        Ok(decision)
    }
}

#[derive(Clone, Debug)]
pub enum DispatchOutcome {
    Completed { bytes: u64 },
    ReofferedAndCompleted { connection: ConnectionId, bytes: u64 },
    PinnedAndClosed { connection: ConnectionId },
    Rejected { connection: ConnectionId, reason: String },
}

struct FailedTransaction {
    connection: ConnectionId,
    target_generation: u64,
    lease_epoch: u64,
    claimed: bool,
    candidate_attributable: bool,
    reason: String,
}

impl FailedTransaction {
    fn fatal(connection: ConnectionId, reason: String) -> Self {
        Self {
            connection,
            target_generation: 0,
            lease_epoch: 0,
            claimed: false,
            candidate_attributable: false,
            reason,
        }
    }

    fn candidate(
        connection: ConnectionId,
        target_generation: u64,
        lease_epoch: u64,
        claimed: bool,
        reason: String,
    ) -> Self {
        Self {
            connection,
            target_generation,
            lease_epoch,
            claimed,
            candidate_attributable: true,
            reason,
        }
    }
}

struct TransactError {
    reason: String,
    claimed: bool,
}

enum TransactionResult {
    Completed { bytes: u64, frames: u64, digest: u64 },
    Rejected { reason: String },
}

/// Send envelope+descriptor and read ACK/REJECT plus the delivery report.
/// The worker channel lock is held for the whole transaction so frames from
/// concurrent connections cannot interleave on one Unix control stream.
fn transact(
    endpoint: Arc<Mutex<WorkerEndpoint>>,
    envelope: &HandoffEnvelope,
    fd: RawFd,
) -> std::result::Result<TransactionResult, TransactError> {
    let mut endpoint = endpoint.lock().expect("worker lock poisoned");
    // Hold the channel serialization guard until the transaction completes.
    let serial_lock = endpoint.channel_lock();
    let _serial = serial_lock.lock().expect("worker channel lock poisoned");
    send_descriptor(endpoint.control.as_raw_fd(), fd, envelope).map_err(|error| {
        TransactError {
            reason: format!("descriptor_send_failed: {error}"),
            claimed: false,
        }
    })?;
    // Unbuffered line reads so we never prefetch the next descriptor message.
    let line = match endpoint.read_line_unbuffered() {
        Ok(line) => line,
        Err(Error::Io(io_error))
            if io_error.kind() == std::io::ErrorKind::UnexpectedEof =>
        {
            return Err(TransactError {
                reason: format!("worker_exited status={}", endpoint.exit_status()),
                claimed: false,
            })
        }
        Err(error) => {
            return Err(TransactError {
                reason: format!("worker_ack_read_failed: {error}"),
                claimed: false,
            })
        }
    };
    let message = ControlMessage::parse(line.trim_end()).map_err(|error| TransactError {
        reason: format!("malformed_worker_message: {error}"),
        claimed: false,
    })?;
    match message {
        ControlMessage::Reject { code, .. } => {
            return Ok(TransactionResult::Rejected {
                reason: format!("worker_reject: {code}"),
            })
        }
        ControlMessage::Ack {
            connection,
            lease_epoch,
            worker,
            token,
        } => {
            if connection != envelope.connection
                || lease_epoch != envelope.lease_epoch
                || worker != envelope.worker
                || token != envelope.ack_token()
            {
                return Err(TransactError {
                    reason: "worker ack does not match offered envelope".into(),
                    claimed: false,
                });
            }
        }
        other => {
            return Err(TransactError {
                reason: format!("expected ACK/REJECT, got {}", other.label()),
                claimed: false,
            })
        }
    }
    // Ownership is committed after the ACK.  Any failure past this point pins
    // the connection to the candidate instead of reassigning it.
    let delivered = match endpoint.read_line_unbuffered() {
        Ok(line) => line,
        Err(Error::Io(io_error))
            if io_error.kind() == std::io::ErrorKind::UnexpectedEof =>
        {
            return Err(TransactError {
                reason: format!(
                    "worker_exited_after_claim status={}",
                    endpoint.exit_status()
                ),
                claimed: true,
            })
        }
        Err(error) => {
            return Err(TransactError {
                reason: format!("worker_delivery_read_failed: {error}"),
                claimed: true,
            })
        }
    };
    let fields: Vec<_> = delivered.trim_end().split('\t').collect();
    if fields.len() != 7 || fields[0] != "DELIVERED" {
        return Err(TransactError {
            reason: format!("bad delivery report {delivered:?}"),
            claimed: true,
        });
    }
    let frames = fields[3].parse().map_err(|error| TransactError {
        reason: format!("invalid frame count: {error}"),
        claimed: true,
    })?;
    let bytes = fields[5].parse().map_err(|error| TransactError {
        reason: format!("invalid delivered bytes: {error}"),
        claimed: true,
    })?;
    let digest = u64::from_str_radix(fields[6], 16).map_err(|error| TransactError {
        reason: format!("invalid delivery digest: {error}"),
        claimed: true,
    })?;
    Ok(TransactionResult::Completed {
        bytes,
        frames,
        digest,
    })
}

fn contract_summary(contract: &NegotiatedContract) -> String {
    let caps = contract
        .capabilities
        .iter()
        .cloned()
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "protocol={} envelope={} caps={}",
        contract.protocol_version, contract.envelope_version, caps
    )
}

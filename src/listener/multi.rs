//! Several loopback listeners sharing one generation/sequence space.
//!
//! [`ListenerSet`] owns any number of [`LoopbackListener`]s bound to loopback
//! addresses of different families (typically `127.0.0.1:0` and `[::1]:0`).
//! Every listener is constructed with clones of one
//! [`SharedIdentityAllocator`], so accepted connections from every family draw
//! from the same monotonic accept generation and connection sequence.  A
//! shared [`IdentityRegistry`] additionally binds each live identity to its
//! kernel socket cookie and numeric descriptor and rejects cookie/FD aliasing.
//!
//! Two acceptance styles are provided:
//!
//! * [`ListenerSet::spawn_accept_pump`] runs one blocking accept thread per
//!   listener and delivers [`AcceptedConnection`]s over a channel.  This is the
//!   concurrent path used by the daemon: both families can have handshakes
//!   completed and captured at the same time.
//! * [`ListenerSet::accept_any`] polls all listener descriptors and accepts
//!   from whichever family is readable first, for single-driver loops and
//!   deterministic tests.

use super::{AcceptedConnection, LoopbackListener};
use crate::identity::registry::IdentityRegistry;
use crate::identity::{AddressFamily, ConnectionId, SharedIdentityAllocator};
use crate::{Error, Result};
use std::net::SocketAddr;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Bound endpoint of one listener in a [`ListenerSet`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListenerEndpoint {
    /// Position of this listener in [`ListenerSet::endpoints`].
    pub index: usize,
    /// Address family the listener socket is bound to.
    pub family: AddressFamily,
    /// The actual bound local address (ephemeral port resolved after bind).
    pub address: SocketAddr,
}

/// A group of loopback listeners that share identity allocation and the live
/// identity registry.
#[derive(Debug)]
pub struct ListenerSet {
    endpoints: Vec<ListenerEndpoint>,
    listeners: Vec<Arc<Mutex<LoopbackListener>>>,
    sequence: SharedIdentityAllocator,
    registry: Arc<Mutex<IdentityRegistry>>,
}

impl ListenerSet {
    /// Bind the given loopback addresses with a fresh shared allocator.
    ///
    /// `addresses` may contain both `127.0.0.1:*` and `[::1]:*` entries; every
    /// address must be loopback.  Duplicate addresses are rejected by the
    /// kernel on bind, so pass distinct specs (use port `0` for ephemeral).
    pub fn bind(boot_nonce: u64, generation: u64, addresses: &[SocketAddr]) -> Result<Self> {
        let sequence = SharedIdentityAllocator::new(boot_nonce, generation)?;
        Self::bind_shared(sequence, addresses)
    }

    /// Bind with a process-derived boot nonce, like
    /// [`crate::identity::IdentityAllocator::for_process`].
    pub fn bind_process(generation: u64, addresses: &[SocketAddr]) -> Result<Self> {
        let sequence = SharedIdentityAllocator::for_process(generation)?;
        Self::bind_shared(sequence, addresses)
    }

    /// Bind both IPv4 and IPv6 loopback on ephemeral ports.
    pub fn bind_dual_loopback(boot_nonce: u64, generation: u64) -> Result<Self> {
        Self::bind(
            boot_nonce,
            generation,
            &[
                SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0),
                SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0),
            ],
        )
    }

    /// Bind listeners that all draw identities from `sequence`.
    ///
    /// The same handle may be retained elsewhere to advance the generation
    /// while accepts are in flight; the mutex inside the handle makes the
    /// switch atomic with every allocation.
    pub fn bind_shared(
        sequence: SharedIdentityAllocator,
        addresses: &[SocketAddr],
    ) -> Result<Self> {
        if addresses.is_empty() {
            return Err(Error::Invariant(
                "ListenerSet requires at least one listen address".into(),
            ));
        }
        let mut endpoints = Vec::with_capacity(addresses.len());
        let mut listeners = Vec::with_capacity(addresses.len());
        for (index, requested) in addresses.iter().enumerate() {
            let listener = LoopbackListener::bind_shared(*requested, sequence.clone())?;
            let address = listener.local_addr()?;
            let family = listener.family();
            endpoints.push(ListenerEndpoint {
                index,
                family,
                address,
            });
            listeners.push(Arc::new(Mutex::new(listener)));
        }
        Ok(Self {
            endpoints,
            listeners,
            sequence,
            registry: Arc::new(Mutex::new(IdentityRegistry::default())),
        })
    }

    /// Endpoint descriptors in bind order.
    pub fn endpoints(&self) -> &[ListenerEndpoint] {
        &self.endpoints
    }

    /// Number of listeners in the set.
    pub fn len(&self) -> usize {
        self.listeners.len()
    }

    /// Whether the set has no listeners (never true for a successfully bound
    /// set, but kept for parity with collection-style APIs).
    pub fn is_empty(&self) -> bool {
        self.listeners.is_empty()
    }

    /// Clone of the shared identity allocator handle.
    pub fn sequence(&self) -> SharedIdentityAllocator {
        self.sequence.clone()
    }

    /// Shared live identity registry (cookie/FD alias guards).
    pub fn registry(&self) -> Arc<Mutex<IdentityRegistry>> {
        Arc::clone(&self.registry)
    }

    /// Advance the shared accept generation for every listener at once.
    pub fn advance_generation(&self, generation: u64) -> Result<()> {
        self.sequence.advance_generation(generation)
    }

    /// Bound address of listener `index`.
    pub fn local_addr(&self, index: usize) -> Result<SocketAddr> {
        let endpoint = self
            .endpoints
            .get(index)
            .ok_or_else(|| Error::Invariant(format!("listener index {index} out of range")))?;
        Ok(endpoint.address)
    }

    /// Blocking accept on one specific listener.
    ///
    /// Only that listener's mutex is held; the shared allocator lock is taken
    /// briefly inside identity capture, so accepts on different families run
    /// in parallel threads.
    pub fn accept_on(&self, index: usize) -> Result<AcceptedConnection> {
        let listener = self.listener(index)?;
        let mut guard = listener
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.accept()
    }

    /// Non-blocking accept on one specific listener.  The listener must have
    /// been switched to non-blocking mode first (see
    /// [`LoopbackListener::set_nonblocking`]).
    pub fn try_accept_on(&self, index: usize) -> Result<Option<AcceptedConnection>> {
        let listener = self.listener(index)?;
        let mut guard = listener
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.try_accept()
    }

    /// Poll every listener and accept from the first readable one.
    ///
    /// `timeout` bounds the wait when no connection is pending.  Returns the
    /// accepted connection together with the index/family it arrived on.
    ///
    /// This is the single-driver path: like [`ListenerSet::accept_on`], it
    /// locks a listener while accepting.  Do not combine it with
    /// [`ListenerSet::spawn_accept_pump`] on the same set, since a pump thread
    /// holds a listener lock across its blocking accept; use the pump for
    /// concurrent multi-threaded acceptance and `accept_any` for one driver.
    pub fn accept_any_index(&self, timeout: Duration) -> Result<(usize, AcceptedConnection)> {
        #[cfg(target_os = "linux")]
        {
            let readable = poll_readable(&self.listeners, timeout)?;
            for index in readable {
                match self.accept_on(index) {
                    Ok(connection) => return Ok((index, connection)),
                    // A readable listener can report a stale/aborted connection;
                    // keep scanning the other listeners and retry on timeout.
                    Err(Error::Io(ref error))
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
            // Poll timed out or every readable accept failed transiently.
            if timeout.is_zero() {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "no listener is readable",
                )));
            }
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "no loopback connection arrived before accept timeout",
            )));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let deadline = Instant::now() + timeout;
            loop {
                for index in 0..self.listeners.len() {
                    let listener = self.listener(index)?;
                    {
                        let guard = listener
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        guard.set_nonblocking(true)?;
                    }
                    match self.try_accept_on(index)? {
                        Some(connection) => return Ok((index, connection)),
                        None => {}
                    }
                }
                if Instant::now() >= deadline {
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "no loopback connection arrived before accept timeout",
                    )));
                }
                thread::sleep(Duration::from_millis(2));
            }
        }
    }

    /// Poll every listener and accept from the first readable one.
    pub fn accept_any(&self, timeout: Duration) -> Result<AcceptedConnection> {
        self.accept_any_index(timeout)
            .map(|(_, connection)| connection)
    }

    /// Register an accepted connection in the shared cookie/FD registry.
    pub fn register_connection(&self, connection: &AcceptedConnection, now: Instant) -> Result<()> {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        registry.register(
            connection.id,
            connection.endpoints.clone(),
            connection.raw_fd(),
            now,
        )
    }

    /// Mark a registered connection as transferred to a worker.
    pub fn mark_transferred(&self, id: ConnectionId, now: Instant) -> Result<()> {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        registry.mark_transferred(id, now)
    }

    /// Close a registry entry, releasing its cookie and numeric FD indexes so
    /// a later connection may reuse the descriptor number.  The historical
    /// [`crate::identity::registry::IdentityEntry`] stays in `by_id` as
    /// terminal evidence, so old receipts still resolve to the old identity.
    pub fn close_connection(&self, id: ConnectionId, now: Instant) -> Result<()> {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        registry.close(id, now)
    }

    /// Start one blocking accept thread per listener.
    ///
    /// Each thread owns (via `Arc`) its listener and calls blocking
    /// [`LoopbackListener::accept`]; identity capture uses the shared
    /// allocator.  Accepted connections are delivered in arrival order over
    /// the pump channel.  When the receiver is dropped, pump threads exit after
    /// their next successful send fails; threads blocked in `accept` are
    /// released when the process exits (or when the listener is closed).
    pub fn spawn_accept_pump(&self) -> Result<AcceptPump> {
        let (tx, rx) = mpsc::channel::<Result<AcceptedConnection>>();
        let mut threads = Vec::with_capacity(self.listeners.len());
        for (index, listener) in self.listeners.iter().enumerate() {
            let tx = tx.clone();
            let listener = Arc::clone(listener);
            let handle = thread::Builder::new()
                .name(format!("handlemux-accept-{index}"))
                .spawn(move || accept_loop(listener, tx))?;
            threads.push(handle);
        }
        // The original sender lives only in the pump threads.
        drop(tx);
        Ok(AcceptPump { rx, threads })
    }

    fn listener(&self, index: usize) -> Result<&Arc<Mutex<LoopbackListener>>> {
        self.listeners
            .get(index)
            .ok_or_else(|| Error::Invariant(format!("listener index {index} out of range")))
    }
}

/// Channel handle for the per-listener accept pump.
#[derive(Debug)]
pub struct AcceptPump {
    rx: Receiver<Result<AcceptedConnection>>,
    #[allow(dead_code)]
    threads: Vec<JoinHandle<()>>,
}

/// Alias for [`ListenerSet`] for callers that think of the group as a single
/// multi-listener acceptor.
pub type MultiListener = ListenerSet;

impl AcceptPump {
    /// Wait for the next accepted connection (or the first pump error).
    pub fn recv(&self) -> Result<AcceptedConnection> {
        match self.rx.recv() {
            Ok(result) => result,
            Err(_) => Err(Error::Invariant("accept pump stopped".into())),
        }
    }

    /// Wait up to `timeout` for the next accepted connection.
    ///
    /// Returns `Ok(None)` on timeout.  A pump-side accept error is returned.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<Option<AcceptedConnection>> {
        match self.rx.recv_timeout(timeout) {
            Ok(Ok(connection)) => Ok(Some(connection)),
            Ok(Err(error)) => Err(error),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(Error::Invariant("accept pump stopped".into()))
            }
        }
    }

    /// Poll for an already-delivered connection without blocking.
    pub fn try_recv(&self) -> Result<Option<AcceptedConnection>> {
        match self.rx.try_recv() {
            Ok(Ok(connection)) => Ok(Some(connection)),
            Ok(Err(error)) => Err(error),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => {
                Err(Error::Invariant("accept pump stopped".into()))
            }
        }
    }
}

fn accept_loop(
    listener: Arc<Mutex<LoopbackListener>>,
    tx: mpsc::Sender<Result<AcceptedConnection>>,
) {
    loop {
        let accepted = {
            let mut guard = listener
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.accept()
        };
        match accepted {
            Ok(connection) => {
                if tx.send(Ok(connection)).is_err() {
                    // Receiver (coordinator) went away; stop accepting.
                    return;
                }
            }
            Err(error) => {
                // Report transport failures to the coordinator once and stop
                // this listener's pump rather than spinning on a dead socket.
                let _ = tx.send(Err(error));
                return;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn poll_readable(
    listeners: &[Arc<Mutex<LoopbackListener>>],
    timeout: Duration,
) -> Result<Vec<usize>> {
    use std::os::raw::{c_int, c_short, c_ulong};

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        revents: c_short,
    }

    extern "C" {
        fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    }

    const POLLIN: c_short = 0x0001;
    const POLLERR: c_short = 0x0008;
    const POLLHUP: c_short = 0x0010;
    const POLLNVAL: c_short = 0x0020;

    let mut poll_fds = Vec::with_capacity(listeners.len());
    for listener in listeners {
        let guard = listener
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        poll_fds.push(PollFd {
            fd: guard.raw_fd() as c_int,
            events: POLLIN,
            revents: 0,
        });
    }

    let timeout_ms = timeout.as_millis().min(c_int::MAX as u128) as c_int;
    let ready = unsafe { poll(poll_fds.as_mut_ptr(), poll_fds.len() as c_ulong, timeout_ms) };
    if ready < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut readable = Vec::new();
    for (index, pfd) in poll_fds.iter().enumerate() {
        if pfd.revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL) != 0 {
            readable.push(index);
        }
    }
    Ok(readable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream};

    fn dual_addresses() -> Vec<SocketAddr> {
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        ]
    }

    #[test]
    fn binds_both_families_with_shared_cursor() {
        let sequence = SharedIdentityAllocator::new(0x77, 1).unwrap();
        let set = ListenerSet::bind_shared(sequence.clone(), &dual_addresses()).unwrap();
        assert_eq!(set.len(), 2);
        assert_eq!(set.endpoints()[0].family, AddressFamily::Ipv4);
        assert_eq!(set.endpoints()[1].family, AddressFamily::Ipv6);
        assert_eq!(set.local_addr(0).unwrap(), set.endpoints()[0].address);
        assert!(set.local_addr(2).is_err());
        assert_eq!(sequence.cursor().generation, 1);
    }

    #[test]
    fn refuses_non_loopback_address() {
        let result =
            ListenerSet::bind(1, 1, &[SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 0)]);
        assert!(matches!(result, Err(Error::Unsupported(_))));
        assert!(ListenerSet::bind(1, 1, &[]).is_err());
    }

    #[test]
    fn accept_any_finds_each_family() {
        let set = ListenerSet::bind(0x78, 1, &dual_addresses()).unwrap();
        let v6 = set.endpoints()[1].address;
        let client = TcpStream::connect(v6).unwrap();
        let (index, connection) = set.accept_any_index(Duration::from_secs(5)).unwrap();
        drop(client);
        assert_eq!(index, 1);
        assert_eq!(connection.endpoints.family, AddressFamily::Ipv6);

        let v4 = set.endpoints()[0].address;
        let client = TcpStream::connect(v4).unwrap();
        let connection = set.accept_any(Duration::from_secs(5)).unwrap();
        drop(client);
        assert_eq!(connection.endpoints.family, AddressFamily::Ipv4);
    }

    #[test]
    fn accept_any_times_out_when_idle() {
        let set = ListenerSet::bind(0x79, 1, &dual_addresses()).unwrap();
        assert!(matches!(
            set.accept_any(Duration::from_millis(20)),
            Err(Error::Io(_))
        ));
    }

    #[test]
    fn pump_delivers_connections_from_both_listeners() {
        let set = ListenerSet::bind(0x7a, 1, &dual_addresses()).unwrap();
        let pump = set.spawn_accept_pump().unwrap();
        let v4 = set.endpoints()[0].address;
        let v6 = set.endpoints()[1].address;

        let c4 = TcpStream::connect(v4).unwrap();
        let conn4 = pump.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(conn4.endpoints.family, AddressFamily::Ipv4);
        drop(c4);

        let c6 = TcpStream::connect(v6).unwrap();
        let conn6 = pump.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(conn6.endpoints.family, AddressFamily::Ipv6);
        drop(c6);

        // The shared allocator handed out a single monotonic sequence space.
        assert_eq!(conn4.id.accept_generation, conn6.id.accept_generation);
        assert_ne!(conn4.id.sequence, conn6.id.sequence);
    }
}

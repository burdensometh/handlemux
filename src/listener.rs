//! Loopback listener ownership and accepted-stream capture.

pub mod admission;
pub mod batch;
pub mod multi;

pub use crate::identity::SharedIdentityAllocator;
pub use multi::{AcceptPump, ListenerEndpoint, ListenerSet, MultiListener};

use crate::identity::{AddressFamily, ConnectionId, EndpointFingerprint, IdentityAllocator};
use crate::{digest64, Error, Result};
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
mod linux {
    use std::os::raw::{c_int, c_void};

    pub const SOL_SOCKET: c_int = 1;
    pub const SO_COOKIE: c_int = 57;

    extern "C" {
        pub fn getsockopt(
            fd: c_int,
            level: c_int,
            option_name: c_int,
            option_value: *mut c_void,
            option_len: *mut u32,
        ) -> c_int;
    }
}

/// Captured metadata and the still-open accepted stream.
#[derive(Debug)]
pub struct AcceptedConnection {
    pub id: ConnectionId,
    pub endpoints: EndpointFingerprint,
    pub accepted_at: Instant,
    pub stream: TcpStream,
}

impl AcceptedConnection {
    pub fn raw_fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    pub fn set_io_timeout(&self, timeout: Duration) -> Result<()> {
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.set_write_timeout(Some(timeout))?;
        Ok(())
    }
}

/// Listener restricted to loopback addresses.
#[derive(Debug)]
pub struct LoopbackListener {
    socket: TcpListener,
    allocator: SharedIdentityAllocator,
    family: AddressFamily,
    accepted: u64,
}

impl LoopbackListener {
    /// Bind a loopback listener with a private allocator.
    ///
    /// This preserves the original single-listener flow.  For several
    /// listeners that must share one generation/sequence space, use
    /// [`LoopbackListener::bind_shared`] with a cloned
    /// [`SharedIdentityAllocator`].
    pub fn bind(address: SocketAddr, allocator: IdentityAllocator) -> Result<Self> {
        Self::bind_shared(address, SharedIdentityAllocator::from_allocator(allocator))
    }

    /// Bind a loopback listener that draws identities from a shared allocator.
    ///
    /// Every listener constructed with clones of the same handle shares the
    /// monotonic accept generation and connection sequence; allocation and
    /// generation advance are serialized inside the handle.
    pub fn bind_shared(address: SocketAddr, allocator: SharedIdentityAllocator) -> Result<Self> {
        if !address.ip().is_loopback() {
            return Err(Error::Unsupported(format!(
                "refusing non-loopback listener {address}"
            )));
        }
        let socket = TcpListener::bind(address)?;
        socket.set_nonblocking(false)?;
        let local = socket.local_addr()?;
        Ok(Self {
            socket,
            allocator,
            family: AddressFamily::of_socket_addr(&local),
            accepted: 0,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    /// Endpoint family this listener is bound to (`ipv4` for `127.0.0.1`,
    /// `ipv6` for `::1`).
    pub fn family(&self) -> AddressFamily {
        self.family
    }

    /// Raw listening socket descriptor, used by multi-listener polling.
    pub fn raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }

    pub fn generation(&self) -> u64 {
        self.allocator.generation()
    }

    pub fn accepted_count(&self) -> u64 {
        self.accepted
    }

    pub fn set_nonblocking(&self, enabled: bool) -> Result<()> {
        self.socket.set_nonblocking(enabled)?;
        Ok(())
    }

    pub fn switch_generation(&mut self, generation: u64) -> Result<()> {
        self.allocator.advance_generation(generation)
    }

    pub fn accept(&mut self) -> Result<AcceptedConnection> {
        let (stream, peer) = self.socket.accept()?;
        self.capture(stream, peer)
    }

    pub fn try_accept(&mut self) -> Result<Option<AcceptedConnection>> {
        match self.socket.accept() {
            Ok((stream, peer)) => self.capture(stream, peer).map(Some),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    fn capture(&mut self, stream: TcpStream, peer: SocketAddr) -> Result<AcceptedConnection> {
        let local = stream.local_addr()?;
        let endpoints = EndpointFingerprint::new(local, peer)?;
        let cookie = socket_cookie(&stream, &endpoints)?;
        let id = self.allocator.next(cookie)?;
        self.accepted = self.accepted.saturating_add(1);
        Ok(AcceptedConnection {
            id,
            endpoints,
            accepted_at: Instant::now(),
            stream,
        })
    }
}

/// Obtain the Linux socket cookie.  Non-Linux builds use an endpoint/fd
/// digest so the state-machine tests remain portable, but production handoff
/// is Linux-only.
pub fn socket_cookie(stream: &TcpStream, endpoints: &EndpointFingerprint) -> Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut cookie = 0u64;
        let mut length = std::mem::size_of::<u64>() as u32;
        let result = unsafe {
            linux::getsockopt(
                stream.as_raw_fd(),
                linux::SOL_SOCKET,
                linux::SO_COOKIE,
                (&mut cookie as *mut u64).cast(),
                &mut length,
            )
        };
        if result == 0 && length as usize == std::mem::size_of::<u64>() && cookie != 0 {
            return Ok(cookie);
        }
        let error = io::Error::last_os_error();
        if !matches!(error.raw_os_error(), Some(92 | 95)) {
            return Err(error.into());
        }
    }

    let mut material = endpoints.canonical().into_bytes();
    material.extend_from_slice(&stream.as_raw_fd().to_be_bytes());
    let cookie = digest64(&material);
    Ok(cookie.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::thread;

    #[test]
    fn accepts_loopback_and_assigns_cookie() {
        let allocator = IdentityAllocator::new(1, 4).unwrap();
        let mut listener = LoopbackListener::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            allocator,
        )
        .unwrap();
        let address = listener.local_addr().unwrap();
        let client = thread::spawn(move || TcpStream::connect(address).unwrap());
        let accepted = listener.accept().unwrap();
        client.join().unwrap();
        assert_eq!(accepted.id.accept_generation, 4);
        assert_ne!(accepted.id.socket_cookie, 0);
        assert!(accepted.endpoints.peer.ip().is_loopback());
    }
}

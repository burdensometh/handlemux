//! Lease protocol and Linux `SCM_RIGHTS` transport.

pub mod protocol;
pub mod coordinator;
pub mod window;

use crate::identity::ConnectionId;
use crate::{digest64, Error, Result};
use std::collections::HashMap;
use std::io;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

pub const ENVELOPE_VERSION: u8 = 2;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandoffEnvelope {
    pub connection: ConnectionId,
    pub lease_epoch: u64,
    pub worker: String,
    pub descriptor_count: u16,
    pub delivered_watermark: u64,
    pub nonce: u64,
}

impl HandoffEnvelope {
    pub fn new(
        connection: ConnectionId,
        lease_epoch: u64,
        worker: impl Into<String>,
        delivered_watermark: u64,
        nonce: u64,
    ) -> Result<Self> {
        let worker = worker.into();
        if lease_epoch == 0 || nonce == 0 {
            return Err(Error::InvalidEnvelope(
                "lease epoch and nonce must be non-zero".into(),
            ));
        }
        if worker.is_empty() || worker.len() > u16::MAX as usize {
            return Err(Error::InvalidEnvelope("invalid worker name length".into()));
        }
        Ok(Self {
            connection,
            lease_epoch,
            worker,
            descriptor_count: 1,
            delivered_watermark,
            nonce,
        })
    }

    fn payload(&self) -> Vec<u8> {
        let worker = self.worker.as_bytes();
        let mut output = Vec::with_capacity(64 + worker.len());
        output.push(ENVELOPE_VERSION);
        output.extend_from_slice(&self.connection.encode());
        output.extend_from_slice(&self.lease_epoch.to_be_bytes());
        output.extend_from_slice(&self.descriptor_count.to_be_bytes());
        output.extend_from_slice(&self.delivered_watermark.to_be_bytes());
        output.extend_from_slice(&self.nonce.to_be_bytes());
        output.extend_from_slice(&(worker.len() as u16).to_be_bytes());
        output.extend_from_slice(worker);
        output
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut output = self.payload();
        output.extend_from_slice(&digest64(&output).to_be_bytes());
        output
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        const FIXED: usize = 1 + ConnectionId::ENCODED_LEN + 8 + 2 + 8 + 8 + 2;
        if bytes.len() < FIXED + 8 {
            return Err(Error::InvalidEnvelope("truncated envelope".into()));
        }
        let split = bytes.len() - 8;
        let mut digest_raw = [0u8; 8];
        digest_raw.copy_from_slice(&bytes[split..]);
        if digest64(&bytes[..split]) != u64::from_be_bytes(digest_raw) {
            return Err(Error::InvalidEnvelope("digest mismatch".into()));
        }
        if bytes[0] != ENVELOPE_VERSION {
            return Err(Error::InvalidEnvelope(format!(
                "unsupported envelope version {}",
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
        let mut count_raw = [0u8; 2];
        count_raw.copy_from_slice(&bytes[cursor..cursor + 2]);
        cursor += 2;
        let descriptor_count = u16::from_be_bytes(count_raw);
        let delivered_watermark = take_u64(bytes, &mut cursor);
        let nonce = take_u64(bytes, &mut cursor);
        let mut worker_len_raw = [0u8; 2];
        worker_len_raw.copy_from_slice(&bytes[cursor..cursor + 2]);
        cursor += 2;
        let worker_len = u16::from_be_bytes(worker_len_raw) as usize;
        if cursor + worker_len != split {
            return Err(Error::InvalidEnvelope("worker length mismatch".into()));
        }
        let worker = std::str::from_utf8(&bytes[cursor..split])
            .map_err(|_| Error::InvalidEnvelope("worker is not UTF-8".into()))?
            .to_owned();
        if descriptor_count != 1 {
            return Err(Error::InvalidEnvelope(format!(
                "expected one descriptor, got {descriptor_count}"
            )));
        }
        let envelope = Self::new(
            connection,
            lease_epoch,
            worker,
            delivered_watermark,
            nonce,
        )?;
        Ok(envelope)
    }

    pub fn ack_token(&self) -> u64 {
        digest64(&self.encode())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseState {
    Offered,
    Claimed,
    Revoked,
}

#[derive(Clone, Debug)]
pub struct Lease {
    pub envelope: HandoffEnvelope,
    pub state: LeaseState,
    pub offered_at: Instant,
    pub deadline: Instant,
    pub attempts: u32,
    /// Instant at which the offering worker proved it received the descriptor.
    /// Absent when no such proof was recorded; a late ACK cannot claim then.
    pub received_at: Option<Instant>,
    pub claimed_at: Option<Instant>,
}

#[derive(Debug, Default)]
pub struct LeaseBook {
    next_epoch: HashMap<ConnectionId, u64>,
    leases: HashMap<ConnectionId, Lease>,
}

impl LeaseBook {
    pub fn offer(
        &mut self,
        connection: ConnectionId,
        worker: impl Into<String>,
        watermark: u64,
        timeout: Duration,
        nonce: u64,
    ) -> Result<HandoffEnvelope> {
        if timeout.is_zero() {
            return Err(Error::Invariant("lease timeout must be positive".into()));
        }
        if self
            .leases
            .get(&connection)
            .is_some_and(|lease| lease.state == LeaseState::Claimed)
        {
            return Err(Error::DuplicateConnection(connection.to_string()));
        }
        let epoch = self.next_epoch.entry(connection).or_insert(0);
        *epoch = epoch
            .checked_add(1)
            .ok_or_else(|| Error::Invariant("lease epoch exhausted".into()))?;
        let envelope = HandoffEnvelope::new(connection, *epoch, worker, watermark, nonce)?;
        let now = Instant::now();
        let attempts = self
            .leases
            .get(&connection)
            .map(|lease| lease.attempts.saturating_add(1))
            .unwrap_or(1);
        self.leases.insert(
            connection,
            Lease {
                envelope: envelope.clone(),
                state: LeaseState::Offered,
                offered_at: now,
                deadline: now + timeout,
                attempts,
                received_at: None,
                claimed_at: None,
            },
        );
        Ok(envelope)
    }

    pub fn claim(
        &mut self,
        connection: ConnectionId,
        lease_epoch: u64,
        worker: &str,
        ack_token: u64,
    ) -> Result<&Lease> {
        self.claim_at(connection, lease_epoch, worker, ack_token, Instant::now())
    }

    /// Claim a lease at an explicit instant.  An ACK that arrives after the
    /// offer deadline is rejected unless this same worker proved it received
    /// the descriptor before the deadline.
    pub fn claim_at(
        &mut self,
        connection: ConnectionId,
        lease_epoch: u64,
        worker: &str,
        ack_token: u64,
        now: Instant,
    ) -> Result<&Lease> {
        let lease = self
            .leases
            .get_mut(&connection)
            .ok_or_else(|| Error::UnknownConnection(connection.to_string()))?;
        if lease.envelope.lease_epoch != lease_epoch {
            return Err(Error::StaleLease {
                expected: lease.envelope.lease_epoch,
                actual: lease_epoch,
            });
        }
        if lease.envelope.worker != worker {
            return Err(Error::WrongWorker {
                expected: lease.envelope.worker.clone(),
                actual: worker.to_owned(),
            });
        }
        if lease.envelope.ack_token() != ack_token {
            return Err(Error::InvalidEnvelope("ack token mismatch".into()));
        }
        if lease.state == LeaseState::Revoked {
            return Err(Error::StaleLease {
                expected: lease.envelope.lease_epoch.saturating_add(1),
                actual: lease_epoch,
            });
        }
        if lease.state == LeaseState::Claimed {
            return Ok(lease);
        }
        if now >= lease.deadline {
            let timely = lease
                .received_at
                .is_some_and(|received| received < lease.deadline);
            if !timely {
                return Err(Error::LateAcknowledgement {
                    connection: connection.to_string(),
                    generation: connection.accept_generation,
                });
            }
        }
        lease.state = LeaseState::Claimed;
        lease.claimed_at = Some(now);
        Ok(lease)
    }

    /// Record that the same worker received the descriptor at `received_at`.
    /// Returns false when that receipt missed the offer deadline, in which
    /// case the lease is revoked so no late ACK can promote it.
    pub fn record_received(
        &mut self,
        connection: ConnectionId,
        lease_epoch: u64,
        worker: &str,
        received_at: Instant,
    ) -> Result<bool> {
        let lease = self
            .leases
            .get_mut(&connection)
            .ok_or_else(|| Error::UnknownConnection(connection.to_string()))?;
        if lease.envelope.lease_epoch != lease_epoch {
            return Err(Error::StaleLease {
                expected: lease.envelope.lease_epoch,
                actual: lease_epoch,
            });
        }
        if lease.envelope.worker != worker {
            return Err(Error::WrongWorker {
                expected: lease.envelope.worker.clone(),
                actual: worker.to_owned(),
            });
        }
        if lease.state == LeaseState::Claimed {
            lease.received_at.get_or_insert(received_at);
            return Ok(true);
        }
        if received_at >= lease.deadline {
            if lease.state == LeaseState::Offered {
                lease.state = LeaseState::Revoked;
            }
            return Ok(false);
        }
        lease.received_at = Some(received_at);
        Ok(true)
    }

    /// Revoke offers whose deadline passed without a pre-deadline receipt
    /// proof.  Offers backed by a timely receipt stay pending so a late ACK
    /// carrying that proof may still commit; forced retirement isolates the
    /// rest.
    pub fn revoke_expired(&mut self, now: Instant) -> Vec<HandoffEnvelope> {
        let mut revoked = Vec::new();
        for lease in self.leases.values_mut() {
            if lease.state == LeaseState::Offered && now >= lease.deadline {
                let timely = lease
                    .received_at
                    .is_some_and(|received| received < lease.deadline);
                if timely {
                    continue;
                }
                lease.state = LeaseState::Revoked;
                revoked.push(lease.envelope.clone());
            }
        }
        revoked
    }

    pub fn lease(&self, connection: ConnectionId) -> Option<&Lease> {
        self.leases.get(&connection)
    }

    pub fn iter_offered(&self) -> impl Iterator<Item = &Lease> {
        self.leases
            .values()
            .filter(|lease| lease.state == LeaseState::Offered)
    }

    /// Force-revoke a still-offered lease.  Already claimed leases are
    /// untouched: an owner's byte stream must not be interrupted.
    pub fn revoke(&mut self, connection: ConnectionId, lease_epoch: u64) -> bool {
        match self.leases.get_mut(&connection) {
            Some(lease)
                if lease.envelope.lease_epoch == lease_epoch
                    && lease.state == LeaseState::Offered =>
            {
                lease.state = LeaseState::Revoked;
                true
            }
            _ => false,
        }
    }

    pub fn finish(&mut self, connection: ConnectionId) -> Option<Lease> {
        self.leases.remove(&connection)
    }
}

#[cfg(target_os = "linux")]
mod scm {
    use super::*;
    use std::mem;
    use std::os::raw::{c_int, c_void};

    const SOL_SOCKET: c_int = 1;
    const SCM_RIGHTS: c_int = 1;

    #[repr(C)]
    struct Iovec {
        iov_base: *mut c_void,
        iov_len: usize,
    }

    #[repr(C)]
    struct Msghdr {
        msg_name: *mut c_void,
        msg_namelen: u32,
        msg_iov: *mut Iovec,
        msg_iovlen: usize,
        msg_control: *mut c_void,
        msg_controllen: usize,
        msg_flags: c_int,
    }

    #[repr(C)]
    struct Cmsghdr {
        cmsg_len: usize,
        cmsg_level: c_int,
        cmsg_type: c_int,
    }

    extern "C" {
        fn sendmsg(socket: c_int, message: *const Msghdr, flags: c_int) -> isize;
        fn recvmsg(socket: c_int, message: *mut Msghdr, flags: c_int) -> isize;
        fn read(fd: c_int, buffer: *mut c_void, count: usize) -> isize;
        fn write(fd: c_int, buffer: *const c_void, count: usize) -> isize;
        fn close(fd: c_int) -> c_int;
    }

    const fn align(value: usize) -> usize {
        let alignment = mem::size_of::<usize>();
        (value + alignment - 1) & !(alignment - 1)
    }

    const HEADER_SPACE: usize = align(mem::size_of::<Cmsghdr>());
    const CONTROL_SPACE: usize = HEADER_SPACE + align(mem::size_of::<RawFd>());

    pub fn send(socket: RawFd, descriptor: RawFd, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Err(Error::InvalidEnvelope("empty envelope".into()));
        }
        if bytes.len() > u32::MAX as usize {
            return Err(Error::InvalidEnvelope("envelope exceeds framing limit".into()));
        }
        // Unix stream sockets do not preserve sendmsg boundaries. Prefix the
        // envelope so the receiver can finish a short first read after it has
        // captured the SCM_RIGHTS control message.
        let mut payload = Vec::with_capacity(4 + bytes.len());
        payload.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        payload.extend_from_slice(bytes);
        let mut iovec = Iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        let mut control = [0u8; CONTROL_SPACE];
        let header = control.as_mut_ptr().cast::<Cmsghdr>();
        unsafe {
            (*header).cmsg_len = HEADER_SPACE + mem::size_of::<RawFd>();
            (*header).cmsg_level = SOL_SOCKET;
            (*header).cmsg_type = SCM_RIGHTS;
            (control.as_mut_ptr().add(HEADER_SPACE).cast::<RawFd>()).write(descriptor);
        }
        let message = Msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iovec,
            msg_iovlen: 1,
            msg_control: control.as_mut_ptr().cast(),
            msg_controllen: control.len(),
            msg_flags: 0,
        };
        let sent = unsafe { sendmsg(socket, &message, 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if sent == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "handoff send wrote zero").into());
        }
        let mut written = sent as usize;
        while written < payload.len() {
            let count = unsafe {
                write(
                    socket,
                    payload[written..].as_ptr().cast(),
                    payload.len() - written,
                )
            };
            if count < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error.into());
            }
            if count == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "handoff send stalled").into());
            }
            written += count as usize;
        }
        Ok(())
    }

    pub fn receive(socket: RawFd, max_payload: usize) -> Result<(RawFd, Vec<u8>)> {
        if max_payload == 0 {
            return Err(Error::InvalidEnvelope("zero receive capacity".into()));
        }
        let mut payload = vec![0u8; max_payload + 4];
        let mut iovec = Iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        let mut control = [0u8; CONTROL_SPACE];
        let mut message = Msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iovec,
            msg_iovlen: 1,
            msg_control: control.as_mut_ptr().cast(),
            msg_controllen: control.len(),
            msg_flags: 0,
        };
        let received = unsafe { recvmsg(socket, &mut message, 0) };
        if received < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if received == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "handoff transport closed",
            )
            .into());
        }
        let header = control.as_ptr().cast::<Cmsghdr>();
        if message.msg_controllen < HEADER_SPACE + mem::size_of::<RawFd>() {
            return Err(Error::InvalidEnvelope("missing descriptor control message".into()));
        }
        let valid = unsafe {
            (*header).cmsg_level == SOL_SOCKET
                && (*header).cmsg_type == SCM_RIGHTS
                && (*header).cmsg_len >= HEADER_SPACE + mem::size_of::<RawFd>()
        };
        if !valid {
            return Err(Error::InvalidEnvelope("unexpected control message".into()));
        }
        let descriptor = unsafe {
            control
                .as_ptr()
                .add(HEADER_SPACE)
                .cast::<RawFd>()
                .read()
        };
        let mut filled = received as usize;
        while filled < 4 {
            let count = unsafe {
                read(
                    socket,
                    payload[filled..4].as_mut_ptr().cast(),
                    4 - filled,
                )
            };
            if count <= 0 {
                unsafe { close(descriptor) };
                return Err(if count == 0 {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "truncated handoff length").into()
                } else {
                    io::Error::last_os_error().into()
                });
            }
            filled += count as usize;
        }
        let mut length_raw = [0u8; 4];
        length_raw.copy_from_slice(&payload[..4]);
        let envelope_len = u32::from_be_bytes(length_raw) as usize;
        if envelope_len == 0 || envelope_len > max_payload {
            unsafe { close(descriptor) };
            return Err(Error::InvalidEnvelope(format!(
                "declared envelope length {envelope_len} exceeds {max_payload}"
            )));
        }
        let target = 4 + envelope_len;
        if filled > target {
            unsafe { close(descriptor) };
            return Err(Error::InvalidEnvelope("trailing bytes after envelope".into()));
        }
        while filled < target {
            let count = unsafe {
                read(
                    socket,
                    payload[filled..target].as_mut_ptr().cast(),
                    target - filled,
                )
            };
            if count < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                unsafe { close(descriptor) };
                return Err(error.into());
            }
            if count == 0 {
                unsafe { close(descriptor) };
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated handoff envelope",
                )
                .into());
            }
            filled += count as usize;
        }
        let envelope = payload[4..target].to_vec();
        if let Err(error) = HandoffEnvelope::decode(&envelope) {
            unsafe { close(descriptor) };
            return Err(error);
        }
        Ok((descriptor, envelope))
    }
}

pub fn send_descriptor(socket: RawFd, descriptor: RawFd, envelope: &HandoffEnvelope) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        return scm::send(socket, descriptor, &envelope.encode());
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, descriptor, envelope);
        Err(Error::Unsupported(
            "SCM_RIGHTS handoff requires Linux".into(),
        ))
    }
}

pub fn receive_descriptor(socket: RawFd) -> Result<(RawFd, HandoffEnvelope)> {
    #[cfg(target_os = "linux")]
    {
        let (descriptor, bytes) = scm::receive(socket, 4096)?;
        return Ok((descriptor, HandoffEnvelope::decode(&bytes)?));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Err(Error::Unsupported(
            "SCM_RIGHTS handoff requires Linux".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_detects_corruption() {
        let id = ConnectionId::new(1, 2, 3, 4).unwrap();
        let envelope = HandoffEnvelope::new(id, 9, "worker-a", 12, 44).unwrap();
        let mut bytes = envelope.encode();
        assert_eq!(HandoffEnvelope::decode(&bytes).unwrap(), envelope);
        bytes[10] ^= 0x40;
        assert!(HandoffEnvelope::decode(&bytes).is_err());
    }

    #[test]
    fn stale_ack_cannot_claim_new_offer() {
        let id = ConnectionId::new(1, 2, 3, 4).unwrap();
        let mut book = LeaseBook::default();
        let first = book
            .offer(id, "a", 0, Duration::from_millis(1), 10)
            .unwrap();
        book.revoke_expired(Instant::now() + Duration::from_secs(1));
        let second = book
            .offer(id, "b", 0, Duration::from_secs(1), 11)
            .unwrap();
        assert!(matches!(
            book.claim(id, first.lease_epoch, "a", first.ack_token()),
            Err(Error::StaleLease { .. })
        ));
        book.claim(id, second.lease_epoch, "b", second.ack_token())
            .unwrap();
    }
}

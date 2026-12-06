//! Live identity registry used to reject FD/cookie aliasing.

use super::{ConnectionId, EndpointFingerprint};
use crate::{Error, Result};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryState {
    Open,
    Transferred,
    Closed,
}

#[derive(Clone, Debug)]
pub struct IdentityEntry {
    pub id: ConnectionId,
    pub endpoints: EndpointFingerprint,
    pub numeric_fd: i32,
    pub state: RegistryState,
    pub registered_at: Instant,
    pub changed_at: Instant,
}

#[derive(Debug, Default)]
pub struct IdentityRegistry {
    by_id: HashMap<ConnectionId, IdentityEntry>,
    open_cookie: HashMap<u64, ConnectionId>,
    open_fd: HashMap<i32, ConnectionId>,
    generations: BTreeMap<u64, usize>,
}

impl IdentityRegistry {
    pub fn register(
        &mut self,
        id: ConnectionId,
        endpoints: EndpointFingerprint,
        numeric_fd: i32,
        now: Instant,
    ) -> Result<()> {
        if numeric_fd < 0 {
            return Err(Error::InvalidIdentity("negative numeric FD".into()));
        }
        if self.by_id.contains_key(&id) {
            return Err(Error::DuplicateConnection(id.to_string()));
        }
        if let Some(existing) = self.open_cookie.get(&id.socket_cookie) {
            return Err(Error::InvalidIdentity(format!(
                "socket cookie already belongs to live {existing}"
            )));
        }
        // Numeric FD reuse is legal only after the old entry is terminal.
        if let Some(existing) = self.open_fd.get(&numeric_fd) {
            return Err(Error::InvalidIdentity(format!(
                "numeric FD {numeric_fd} still belongs to {existing}"
            )));
        }
        self.open_cookie.insert(id.socket_cookie, id);
        self.open_fd.insert(numeric_fd, id);
        *self.generations.entry(id.accept_generation).or_insert(0) += 1;
        self.by_id.insert(
            id,
            IdentityEntry {
                id,
                endpoints,
                numeric_fd,
                state: RegistryState::Open,
                registered_at: now,
                changed_at: now,
            },
        );
        Ok(())
    }

    pub fn mark_transferred(&mut self, id: ConnectionId, now: Instant) -> Result<()> {
        let entry = self.entry_mut(id)?;
        if entry.state != RegistryState::Open {
            return Err(Error::Invariant(format!(
                "{} is {:?}, cannot transfer",
                id, entry.state
            )));
        }
        entry.state = RegistryState::Transferred;
        entry.changed_at = now;
        Ok(())
    }

    pub fn close(&mut self, id: ConnectionId, now: Instant) -> Result<()> {
        let (cookie, fd, generation) = {
            let entry = self.entry_mut(id)?;
            if entry.state == RegistryState::Closed {
                return Ok(());
            }
            entry.state = RegistryState::Closed;
            entry.changed_at = now;
            (
                entry.id.socket_cookie,
                entry.numeric_fd,
                entry.id.accept_generation,
            )
        };
        self.open_cookie.remove(&cookie);
        self.open_fd.remove(&fd);
        if let Some(count) = self.generations.get_mut(&generation) {
            *count -= 1;
            if *count == 0 {
                self.generations.remove(&generation);
            }
        }
        Ok(())
    }

    pub fn by_cookie(&self, cookie: u64) -> Option<&IdentityEntry> {
        self.open_cookie
            .get(&cookie)
            .and_then(|id| self.by_id.get(id))
    }

    pub fn by_fd(&self, fd: i32) -> Option<&IdentityEntry> {
        self.open_fd.get(&fd).and_then(|id| self.by_id.get(id))
    }

    pub fn entry(&self, id: ConnectionId) -> Result<&IdentityEntry> {
        self.by_id
            .get(&id)
            .ok_or_else(|| Error::UnknownConnection(id.to_string()))
    }

    fn entry_mut(&mut self, id: ConnectionId) -> Result<&mut IdentityEntry> {
        self.by_id
            .get_mut(&id)
            .ok_or_else(|| Error::UnknownConnection(id.to_string()))
    }

    pub fn active_in_generation(&self, generation: u64) -> usize {
        self.generations.get(&generation).copied().unwrap_or(0)
    }

    pub fn check_invariants(&self) -> Result<()> {
        for (cookie, id) in &self.open_cookie {
            let entry = self.entry(*id)?;
            if entry.id.socket_cookie != *cookie || entry.state == RegistryState::Closed {
                return Err(Error::Invariant("cookie index disagrees with entry".into()));
            }
        }
        for (fd, id) in &self.open_fd {
            let entry = self.entry(*id)?;
            if entry.numeric_fd != *fd || entry.state == RegistryState::Closed {
                return Err(Error::Invariant("FD index disagrees with entry".into()));
            }
        }
        let open = self
            .by_id
            .values()
            .filter(|entry| entry.state != RegistryState::Closed)
            .count();
        if open != self.open_cookie.len() || open != self.open_fd.len() {
            return Err(Error::Invariant(
                "live identity index cardinality differs".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::AddressFamily;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn endpoints(family: AddressFamily, local_port: u16, peer_port: u16) -> EndpointFingerprint {
        match family {
            AddressFamily::Ipv4 => EndpointFingerprint::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), peer_port),
            )
            .unwrap(),
            AddressFamily::Ipv6 => EndpointFingerprint::new(
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), local_port),
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), peer_port),
            )
            .unwrap(),
        }
    }

    #[test]
    fn reused_numeric_fd_maps_to_new_identity_but_old_receipt_stays_stable() {
        let mut registry = IdentityRegistry::default();
        let now = Instant::now();

        // Old connection: generation 1, sequence 1, kernel cookie 0x1111, FD 7.
        let old_id = ConnectionId::new(1, 1, 1, 0x1111).unwrap();
        registry
            .register(old_id, endpoints(AddressFamily::Ipv4, 1000, 2001), 7, now)
            .unwrap();
        assert_eq!(registry.by_fd(7).unwrap().id, old_id);
        assert_eq!(registry.by_cookie(0x1111).unwrap().id, old_id);

        // The old connection closes: its indexes are released but the
        // terminal entry remains available as evidence.
        registry.close(old_id, now).unwrap();
        assert!(registry.by_fd(7).is_none());
        assert!(registry.by_cookie(0x1111).is_none());
        let old_entry = registry.entry(old_id).unwrap();
        assert_eq!(old_entry.state, RegistryState::Closed);
        assert_eq!(old_entry.numeric_fd, 7);
        assert_eq!(old_entry.id.socket_cookie, 0x1111);

        // The kernel recycles numeric FD 7 for a brand-new IPv6 connection in
        // generation 2.  Registration must succeed and the FD index must now
        // point at the new identity; the old receipt (keyed by the full
        // ConnectionId including its cookie) still resolves to the old entry.
        let new_id = ConnectionId::new(2, 2, 1, 0x2222).unwrap();
        registry
            .register(new_id, endpoints(AddressFamily::Ipv6, 1001, 2002), 7, now)
            .unwrap();
        assert_eq!(registry.by_fd(7).unwrap().id, new_id);
        assert_eq!(registry.by_cookie(0x2222).unwrap().id, new_id);
        assert_eq!(registry.entry(old_id).unwrap().state, RegistryState::Closed);
        assert_eq!(
            registry.entry(new_id).unwrap().endpoints.family,
            AddressFamily::Ipv6
        );
        assert_ne!(old_id, new_id);
        registry.check_invariants().unwrap();

        // Re-registering a live FD number is still rejected while the entry is
        // open (a genuine aliasing attempt, not kernel reuse after close).
        let alias = ConnectionId::new(2, 2, 2, 0x3333).unwrap();
        assert!(registry
            .register(alias, endpoints(AddressFamily::Ipv4, 1002, 2003), 7, now)
            .is_err());
    }

    #[test]
    fn duplicate_live_cookie_is_rejected() {
        let mut registry = IdentityRegistry::default();
        let now = Instant::now();
        let first = ConnectionId::new(1, 1, 1, 0xdead).unwrap();
        let second = ConnectionId::new(1, 1, 2, 0xdead).unwrap();
        registry
            .register(first, endpoints(AddressFamily::Ipv4, 1, 2), 10, now)
            .unwrap();
        assert!(registry
            .register(second, endpoints(AddressFamily::Ipv4, 3, 4), 11, now)
            .is_err());
    }
}

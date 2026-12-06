//! Thread-shared handle to one monotonic identity allocator.
//!
//! A parent process that manages several loopback listeners (for example one
//! bound to `127.0.0.1` and one to `::1`) must hand every accepted connection
//! through the *same* allocation state.  Otherwise each listener would keep
//! its own generation and sequence counters and two connections could receive
//! the same `(accept_generation, sequence)` pair.
//!
//! [`SharedIdentityAllocator`] is a cheaply cloneable `Arc<Mutex<_>>` handle.
//! The mutex is held across the whole read-generation + increment-sequence
//! critical section (and across a generation advance), so concurrent accepts
//! on different listener threads are serialized at the identity boundary:
//! every ID gets exactly one generation and one sequence, and a generation
//! switch cannot interleave with an allocation to produce a duplicate number
//! or a mismatched generation.

use super::IdentityAllocator;
use crate::identity::ConnectionId;
use crate::Result;
use std::sync::{Arc, Mutex, MutexGuard};

/// Observable cursor of a shared allocator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AllocatorCursor {
    pub generation: u64,
    pub next_sequence: u64,
}

/// Cloneable, thread-safe share of one [`IdentityAllocator`].
#[derive(Clone, Debug)]
pub struct SharedIdentityAllocator {
    inner: Arc<Mutex<IdentityAllocator>>,
}

/// Short alias for [`SharedIdentityAllocator`].
pub type SharedAllocator = SharedIdentityAllocator;

impl SharedIdentityAllocator {
    /// Create a fresh shared allocator with explicit nonce and initial generation.
    pub fn new(boot_nonce: u64, generation: u64) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(Mutex::new(IdentityAllocator::new(boot_nonce, generation)?)),
        })
    }

    /// Share an existing single-threaded allocator between listeners.
    pub fn from_allocator(allocator: IdentityAllocator) -> Self {
        Self {
            inner: Arc::new(Mutex::new(allocator)),
        }
    }

    /// Create a process-derived shared allocator (same nonce mixing as
    /// [`IdentityAllocator::for_process`]).
    pub fn for_process(generation: u64) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(Mutex::new(IdentityAllocator::for_process(generation)?)),
        })
    }

    /// Acquire the underlying allocator lock, recovering from a poisoned
    /// mutex rather than propagating a panic across the accept path.
    pub fn lock(&self) -> MutexGuard<'_, IdentityAllocator> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Current shared accept generation.
    pub fn generation(&self) -> u64 {
        self.lock().generation()
    }

    /// Current `(generation, next_sequence)` cursor.
    pub fn cursor(&self) -> AllocatorCursor {
        let allocator = self.lock();
        AllocatorCursor {
            generation: allocator.generation(),
            next_sequence: allocator.next_sequence(),
        }
    }

    /// Atomically allocate the next versioned identity bound to the given
    /// kernel socket cookie.
    ///
    /// The generation read and sequence increment happen in one critical
    /// section; this is the operation every listener calls immediately after
    /// a successful `accept`.
    pub fn next(&self, socket_cookie: u64) -> Result<ConnectionId> {
        self.lock().next(socket_cookie)
    }

    /// Alias for [`SharedIdentityAllocator::next`] used by multi-listener
    /// callers that think of the allocator as an accept sequencer.
    pub fn allocate(&self, socket_cookie: u64) -> Result<ConnectionId> {
        self.next(socket_cookie)
    }

    /// Advance the shared accept generation.  All subsequent allocations use
    /// the new generation; the sequence restarts at one inside the new
    /// generation exactly as in the single-listener allocator, and the shared
    /// lock makes the switch atomic with concurrent allocations.
    pub fn advance_generation(&self, generation: u64) -> Result<()> {
        self.lock().advance_generation(generation)
    }

    /// Short alias for [`SharedIdentityAllocator::advance_generation`].
    pub fn advance(&self, generation: u64) -> Result<()> {
        self.advance_generation(generation)
    }
}

impl From<IdentityAllocator> for SharedIdentityAllocator {
    fn from(allocator: IdentityAllocator) -> Self {
        Self::from_allocator(allocator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Barrier;
    use std::thread;

    #[test]
    fn concurrent_allocations_and_generation_switch_never_duplicate() {
        let shared = SharedIdentityAllocator::new(0x5151, 1).unwrap();
        let threads = 16;
        let per_thread = 200;
        let barrier = Arc::new(Barrier::new(threads + 2));

        let mut handles = Vec::new();
        for worker in 0..threads {
            let allocator = shared.clone();
            let barrier = barrier.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                let mut ids = Vec::with_capacity(per_thread);
                for step in 0..per_thread {
                    // Cookies stand in for per-socket SO_COOKIE values.
                    let cookie = 1_000_000 + (worker as u64 * 10_000) + step as u64;
                    ids.push(allocator.next(cookie).unwrap());
                }
                ids
            }));
        }

        let switcher = {
            let allocator = shared.clone();
            let barrier = barrier.clone();
            thread::spawn(move || {
                barrier.wait();
                // A few tightly spaced advances; each must be strictly greater
                // than the current one or the allocator rejects it.
                for generation in 2..=6u64 {
                    // The lock serializes against allocators; a rejected
                    // advance would indicate another switcher, which this
                    // test does not have.
                    allocator.advance_generation(generation).unwrap();
                }
            })
        };

        barrier.wait();
        let mut all = Vec::new();
        for handle in handles {
            all.extend(handle.join().unwrap());
        }
        switcher.join().unwrap();

        assert_eq!(all.len(), threads * per_thread);
        let full: HashSet<ConnectionId> = all.iter().copied().collect();
        assert_eq!(full.len(), all.len(), "duplicate full identities");
        let pairs: HashSet<(u64, u64)> = all
            .iter()
            .map(|id| (id.accept_generation, id.sequence))
            .collect();
        assert_eq!(pairs.len(), all.len(), "duplicate generation/sequence pair");

        // Within every generation the handed-out sequences are exactly
        // 1..=count with no gaps or repeats.
        let mut by_generation: std::collections::BTreeMap<u64, Vec<u64>> =
            std::collections::BTreeMap::new();
        for id in &all {
            by_generation
                .entry(id.accept_generation)
                .or_default()
                .push(id.sequence);
        }
        for (generation, mut sequences) in by_generation {
            sequences.sort_unstable();
            let expected: Vec<u64> = (1..=sequences.len() as u64).collect();
            assert_eq!(
                sequences, expected,
                "generation {generation} has non-contiguous sequences"
            );
        }
        assert_eq!(shared.generation(), 6);
    }

    #[test]
    fn clone_shares_cursor() {
        let first = SharedIdentityAllocator::new(9, 3).unwrap();
        let second = first.clone();
        assert_eq!(
            first.cursor(),
            AllocatorCursor {
                generation: 3,
                next_sequence: 1
            }
        );
        let id = second.next(42).unwrap();
        assert_eq!((id.accept_generation, id.sequence), (3, 1));
        assert_eq!(first.cursor().next_sequence, 2);
        second.advance_generation(4).unwrap();
        assert_eq!(first.generation(), 4);
        let id = first.next(43).unwrap();
        assert_eq!((id.accept_generation, id.sequence), (4, 1));
    }

    #[test]
    fn rejects_non_advancing_generation() {
        let shared = SharedIdentityAllocator::new(1, 1).unwrap();
        assert!(shared.advance_generation(1).is_err());
        assert!(shared.advance_generation(0).is_err());
        shared.advance_generation(2).unwrap();
        assert!(shared.advance_generation(2).is_err());
    }
}

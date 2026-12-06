# HandleMux

HandleMux is a Linux loopback connection acceptor that gives every accepted TCP stream a stable identity and transfers the live file descriptor to a local worker with `SCM_RIGHTS`. The parent commits an explicit lease acknowledgement before the worker is recorded as owner. Receipts keep the accept generation, lease epoch and delivered byte watermark, so a late acknowledgement or reused numeric FD cannot silently change ownership.

The parent can manage **several loopback listeners at once** — typically one IPv4 endpoint (`127.0.0.1`) and one IPv6 endpoint (`::1`) — and all listeners draw connection identities from one thread-shared monotonic allocator: the accept generation and connection sequence are a single space across families, while every identity still binds its own kernel `SO_COOKIE` and its endpoint family. A shared `IdentityRegistry` indexes live cookies and numeric FDs; closing a connection releases those indexes but keeps the terminal identity, so a recycled descriptor number can never make an old receipt point at a new connection.

The project is intentionally limited to `127.0.0.1`/`::1` and a process-created Unix socket pair. It does not attach to arbitrary processes, scan external hosts or import foreign descriptors.

## Build and test

Linux and a Rust 1.85-compatible stable toolchain are sufficient; there are no third-party crates.

```sh
cargo build --release
cargo test --all-targets
```

Start one accept-and-handoff operation, then run the byte client against the printed address:

```sh
target/release/handlemuxd --listen 0 --max-connections 1 --receipts var/receipts.v2
python3 examples/demo.py 127.0.0.1:PORT
target/release/handlemuxctl verify var/receipts.v2
target/release/handlemuxctl legacy fixtures/legacy/receipts-v1.tsv
```

`handlemuxd` prints `READY`, then accepts a loopback stream, sends its FD and identity envelope to `handlemux-worker`, commits the worker ACK, waits for framed echo completion and appends receipts. Frames carry length, sequence and an independent payload digest. The client deliberately fragments writes so a single read cannot masquerade as a complete message.

### IPv4 + IPv6 together

Bind both loopback families with `--dual` (one `READY\tADDR\tPID` line per listener; with no `--max-connections` the daemon serves one connection per listener):

```sh
target/release/handlemuxd --dual --max-connections 2 --receipts var/receipts.dual.v2
# in another shell, using the two printed addresses:
python3 examples/demo.py 127.0.0.1:PORT_V4
python3 examples/demo.py '[::1]:PORT_V6'
target/release/handlemuxctl verify var/receipts.dual.v2
```

Listeners can also be listed explicitly and repeated; a bare port keeps the historical IPv4 meaning, while a full `SocketAddr` selects the family:

```sh
target/release/handlemuxd \
  --listen 127.0.0.1:0 --listen '[::1]:0' \
  --max-connections 2 --receipts var/receipts.dual.v2
# equivalent shorthands: --listen-v4 0 --listen-v6 0, or --listen=dual
```

The library entry points are `handlemux::listener::ListenerSet` (alias `MultiListener`) and `handlemux::identity::SharedIdentityAllocator` (alias `SharedAllocator`). `ListenerSet::bind_shared` attaches any number of `LoopbackListener`s to one allocator and one `IdentityRegistry`; `spawn_accept_pump` runs one blocking accept thread per listener for concurrent family arrivals, and `accept_any` polls all listener descriptors for a single driver. Allocation and `advance_generation` share one mutex critical section, so a generation switch concurrent with accepts cannot produce a duplicate `(generation, sequence)` or a mismatched generation.

The original single-listener invocation is unchanged: `handlemuxd --listen 0 --max-connections 1` still binds `127.0.0.1` and prints exactly one `READY` line.

## Library responsibilities

- `listener` binds loopback (one or many families), accepts and captures `SO_COOKIE` plus local/peer endpoints and the explicit `AddressFamily`; `listener::multi` shares one monotonic generation/sequence space and registry across listeners.
- `identity` allocates the versioned connection identity (`IdentityAllocator` and the thread-shared `SharedIdentityAllocator`).
- `queue` performs bounded priority admission with generation accounting.
- `generation` separates the new active worker from old draining owners.
- `handoff` validates envelopes, leases, late acknowledgements and real FD transfer.
- `worker` owns framing, echo and the delivered-byte report.
- `receipt` persists checksummed v2 evidence and reads the authentic v1 fixture.
- `verify` independently checks owner and watermark invariants.

The frozen baseline implements the normal product path. Author-only fault variants and probes live outside this directory.

# HandleMux

HandleMux is a Linux loopback connection acceptor that gives every accepted TCP stream a stable identity and transfers the live file descriptor to a local worker with `SCM_RIGHTS`. The parent commits an explicit lease acknowledgement before the worker is recorded as owner. Receipts keep the accept generation, lease epoch and delivered byte watermark, so a late acknowledgement or reused numeric FD cannot silently change ownership.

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

## Library responsibilities

- `listener` binds loopback, accepts and captures `SO_COOKIE` plus local/peer endpoints.
- `identity` allocates the versioned connection identity.
- `queue` performs bounded priority admission with generation accounting.
- `generation` separates the new active worker from old draining owners.
- `handoff` validates envelopes, leases, late acknowledgements and real FD transfer.
- `worker` owns framing, echo and the delivered-byte report.
- `receipt` persists checksummed v2 evidence and reads the authentic v1 fixture.
- `verify` independently checks owner and watermark invariants.
- `reconcile` keeps one acceptance fact per connection per listen entry and accept generation, counts each handover and terminal state once, and reconciles active plus terminal counts against the registered identities.

The frozen baseline implements the normal product path. Author-only fault variants and probes live outside this directory.

# HandleMux

HandleMux is a Linux loopback connection acceptor that gives every accepted TCP stream a stable identity and transfers the live file descriptor to a local worker with `SCM_RIGHTS`. The parent commits an explicit lease acknowledgement before the worker is recorded as owner. Receipts keep the accept generation, lease epoch and delivered byte watermark, so a late acknowledgement or reused numeric FD cannot silently change ownership.

Ownership publication is a crash-recoverable two-phase protocol. Before a descriptor can leave the coordinator, an `intent` record — a *claim proof* binding the connection identity, worker, lease epoch, ACK token and accepted-byte watermark — is written to a synced intent journal and echoed as an `intent` receipt. Only after the worker ACK validates is the `claimed` receipt appended and the journal's claim marker written. Recovery therefore never has to guess: an intent with no claim is an unresolved owner candidate that cannot be re-offered, a claim without its receipt is resumed exactly once, and a receipt without its intent is inconsistent evidence. None of these paths can produce a second owner or present an unclaimed offer as success.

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
target/release/handlemuxctl recover var/receipts.v2
target/release/handlemuxctl legacy fixtures/legacy/receipts-v1.tsv
```

`handlemuxd` prints `READY`, then accepts a loopback stream, sends its FD and identity envelope to `handlemux-worker`, commits the worker ACK, waits for framed echo completion and appends receipts. Frames carry length, sequence and an independent payload digest. The client deliberately fragments writes so a single read cannot masquerade as a complete message.

The intent journal and claim markers live under `journal/` beside the receipt log. `handlemuxctl recover` replays them against the receipt log and reports each connection as `pending` (unresolved, must not be re-offered), `receipt-missing` (published owner whose `claimed` receipt is being resumed), or `settled`. A torn tail is truncated to the last intact record before the journal is appended to again, and the legacy v1 fixture still reads through `handlemuxctl legacy`.

## Library responsibilities

- `listener` binds loopback, accepts and captures `SO_COOKIE` plus local/peer endpoints.
- `identity` allocates the versioned connection identity.
- `queue` performs bounded priority admission with generation accounting.
- `generation` separates the new active worker from old draining owners.
- `handoff` validates envelopes, leases, late acknowledgements and real FD transfer.
- `proof` defines the replayable claim proof and its receipt encoding.
- `journal` implements the write-ahead intent/claim journal and recovery.
- `worker` owns framing, echo and the delivered-byte report.
- `receipt` persists checksummed v2 evidence and reads the authentic v1 fixture.
- `verify` independently checks owner, proof and watermark invariants.

The frozen baseline implements the normal product path. Author-only fault variants and probes live outside this directory.

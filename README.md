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

## Local mixed-version rollout

A daemon can run an old and a candidate worker at the same time and roll from
one binary to the other without dropping the listener. The sequence is
enforced by `rollout::coordinator::RolloutCoordinator` and evidenced in a
separate, checksum-chained rollout journal:

1. **Warm.** The candidate worker is spawned while the old generation keeps
   serving every new connection. New dispatch is frozen toward the candidate
   until it proves itself.
2. **Capability handshake.** Before any descriptor is transferred, daemon and
   worker exchange `HELLO`/`HELLOACK` lines negotiating the control protocol,
   a common envelope version and the required capabilities
   (`scm-rights`, `framed-echo`, `envelope-reject`, `rollout-handshake`).
   Negotiation is a pure function (`rollout::capability::negotiate`), so an
   incompatible or dead candidate is rejected without ever touching traffic.
3. **Cut over.** Only after a successful handshake does the candidate become
   the active generation; the previous generation enters draining and keeps
   its existing connections.
4. **Failure and rollback.** A rejected envelope, a candidate that exits, or a
   failed first handoff after cutover freezes new dispatch and rolls the active
   generation back to the still-healthy old worker. A connection the candidate
   had already **claimed is pinned** — it is closed, never reassigned; an
   unclaimed connection is offered once to the restored generation under a
   fresh lease epoch.

Every decision (startup, candidate spawn, handshake accept/reject, cutover,
pinned claim, rollback) is appended to `--rollout-journal` with a chained
digest. Rollback receipts aggregate the restored generation, candidate worker,
failure reason and the pinned connection set, and can be reconstructed offline:

```sh
target/release/handlemuxd \
  --listen 0 --max-connections 4 --rollout-after 1 \
  --candidate-bin ./target/release/handlemux-worker --candidate-name worker-2 \
  --receipts var/receipts.v2 \
  --rollout-journal var/rollout.journal --rollout-report var/rollout.report
target/release/handlemuxctl rollout var/rollout.journal
```

Candidate behaviour is fault-injected through environment variables passed with
repeated `--candidate-env KEY=VALUE` (the product binary has no test flags):
`HANDLEMUX_FAULT_EXIT_ON_START`, `HANDLEMUX_FAULT_BAD_CAPABILITIES`,
`HANDLEMUX_FAULT_REJECT_ENVELOPE` and `HANDLEMUX_FAULT_EXIT_AFTER_CLAIM`.

## Library responsibilities

- `listener` binds loopback, accepts and captures `SO_COOKIE` plus local/peer endpoints.
- `identity` allocates the versioned connection identity.
- `queue` performs bounded priority admission with generation accounting.
- `generation` separates the new active worker from old draining owners and supports rollback.
- `handoff` validates envelopes, leases, late acknowledgements and real FD transfer.
- `rollout` performs the capability handshake, mixed-generation coordinator, process runtime, chained journal and reviewable report.
- `worker` owns framing, echo and the delivered-byte report.
- `receipt` persists checksummed v2 evidence and reads the authentic v1 fixture.
- `verify` independently checks owner and watermark invariants.

The frozen baseline implements the normal product path. Author-only fault variants and probes live outside this directory.

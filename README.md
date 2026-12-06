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

## Migrating v1 receipts

The v1 TSV format (`fixtures/legacy/receipts-v1.tsv`) only recorded accept generation, socket cookie, worker and outcome. v2 receipts carry the full `ConnectionId` (`boot_nonce`, generation, per-generation sequence, cookie) plus a lease epoch and timestamps. The `migration` module turns v1 history into standard checksummed v2 receipt lines without ever writing v1 or modifying the source file:

```sh
# Plan and inspect the deterministic projection without writing anything.
handlemuxctl migrate fixtures/legacy/receipts-v1.tsv --out var/receipts-v1.v2 --dry-run

# Migrate in one resumable run; writes var/receipts-v1.v2 plus a checksummed
# checkpoint (var/receipts-v1.v2.ckpt) and a manifest (var/receipts-v1.v2.manifest).
handlemuxctl migrate fixtures/legacy/receipts-v1.tsv --out var/receipts-v1.v2

# Interruptible run: commit at most two new v1 records, then continue with the
# identical command (without --limit). Progress is durable per batch.
handlemuxctl migrate fixtures/legacy/receipts-v1.tsv --out var/receipts-v1.v2 --limit 2
handlemuxctl migrate fixtures/legacy/receipts-v1.tsv --out var/receipts-v1.v2

# Independent checks: stock v2 verification, migration consistency and the
# unified owner view with the untouched v1 source as the old-query reference.
handlemuxctl verify var/receipts-v1.v2
handlemuxctl check-migration --from fixtures/legacy/receipts-v1.tsv --out var/receipts-v1.v2
handlemuxctl owners var/receipts-v1.v2 --legacy fixtures/legacy/receipts-v1.tsv
```

Migration guarantees:

- **Restartable and interruptible.** Each batch appends and fsyncs its v2 lines, then atomically replaces a digest-trailed checkpoint holding the source fingerprint (`length` + FNV digest), processed record count, output sequence and exact output-prefix digest. Reopening adopts lines appended after the last checkpoint, truncates a half-written trailing line, and refuses on any divergence from the deterministic plan. `--restart` is the explicit way to redo a target. Re-running a completed migration is a no-op resume with identical bytes.
- **No cross-generation merging.** Identity grouping is `(accept_generation, socket_cookie)`. All migrated ids live in a reserved migration boot-nonce namespace (`0x484d5856314d4947`, `HMXV1MIG`) and receive a deterministic dense per-generation sequence, so the same cookie in generations 7 and 9 stays two distinct `hmx2_…` identities (see `fixtures/legacy/receipts-v1-crossgen.tsv`).
- **Explicit unknown semantics.** v1 had no boot nonce, allocator sequence, lease epoch, timestamp or endpoints. Those facts are never invented: migrated receipts use timestamp `0` and the `u64::MAX` lease placeholder, every line carries a `migrated=v1;…;missing=…` provenance tag, and the manifest plus `owners`/`check-migration` render lease as `unknown(v1)` and list each unrecoverable field. The assigned sequence is marked `assigned=identity_sequence`.
- **Consistent views during migration.** `check-migration` and `owners --legacy` project the checkpoint-committed v1 prefix and the committed v2 receipts into one normalized model and compare event kinds, workers, watermarks and terminal state. A partial `--limit` run therefore reports agreement for exactly the committed prefix; not-yet-migrated rows remain available through `handlemuxctl legacy`.
- **New writes stay v2.** The daemon and `ReceiptLog` only emit format version `2`; migration output is itself valid v2 (digests, contiguous sequences) and passes `handlemuxctl verify` and `verify_receipts` with zero findings.

## Library responsibilities

- `listener` binds loopback, accepts and captures `SO_COOKIE` plus local/peer endpoints.
- `identity` allocates the versioned connection identity.
- `queue` performs bounded priority admission with generation accounting.
- `generation` separates the new active worker from old draining owners.
- `handoff` validates envelopes, leases, late acknowledgements and real FD transfer.
- `worker` owns framing, echo and the delivered-byte report.
- `receipt` persists checksummed v2 evidence and reads the authentic v1 fixture.
- `migration` provides the resumable v1→v2 projection, checksummed checkpoint, manifest and old/new consistency comparison.
- `verify` independently checks owner and watermark invariants.

The frozen baseline implements the normal product path. Author-only fault variants and probes live outside this directory.

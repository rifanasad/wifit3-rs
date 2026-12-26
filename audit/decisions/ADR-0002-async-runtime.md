# ADR-0002 — Async runtime

- Status: **Proposed** (adopt at the start of Phase 2; core crates stay runtime-agnostic)
- Date: 2026-12-26
- Related: plan §§3.2, 6.3, 12.2

## Context

The baseline uses a Python asyncio loop plus worker threads for Textual, USB polling,
packet parsing and external tool processes. Phase 2 introduces concurrent RX readers,
a permission watcher and bounded channel pipelines. The runtime choice affects binary
size, low-memory Android behaviour and how testable the core crates remain.

## Decision

- Use **Tokio** (multi-threaded runtime, `sync`, `time`, `process`, `net` features as
  needed) only in the runtime layer added from Phase 2 onward: USB reader tasks,
  permission watcher, event channels, external tool supervision and timers.
- Keep the pure logic crates free of async runtime types and `async fn`:
  `wifit3-types`, `wifit3-protocol`, `wifit3-drivers`, `wifit3-firmware`,
  `wifit3-fingerprint`, `wifit3-crypto`, `wifit3-storage`, `wifit3-vault`,
  `wifit3-audit`. They operate on plain values and iterators so they can be unit-tested
  without an executor and reused from blocking CPU worker threads.
- Channels between RX readers, parser, model reducer and UI are **bounded**; the
  backpressure policy is chosen per channel (drop-oldest for display telemetry,
  block-or-coalesce for state updates) and documented with the Phase 6 pipeline.
- Cancellation uses explicit cancellation tokens / `JoinHandle` ownership; one
  descriptor or interface claim has one owner and is released exactly once.

## Alternatives considered

- **std threads + channels only**: sufficient for Phase 1, but permission timeouts,
  many device readers and child-process supervision become manual state machines.
- **smol / async-std**: smaller, but the Tokio ecosystem covers process supervision,
  timers and signal handling used by later phases.

## Consequences

- Tokio is not a Phase 1 dependency; `Cargo.lock` records no async runtime yet.
- Dependency and binary-size impact is measured in the Phase 2/13 footprint reports
  before any performance claim is made.

# ADR-0002 — Async runtime

- Status: **Deferred** — Phase 2 uses `std` threads; no async runtime dependency
- Date: 2026-12-26
- Related: plan §§3.2, 6.3, 12.2

## Context

The baseline uses a Python asyncio loop plus worker threads for Textual, USB polling,
packet parsing and external tool processes. Later phases introduce concurrent RX
readers, bounded channel pipelines and external tool supervision. The runtime choice
affects binary size, low-memory Android behaviour and how testable the core crates
remain.

Phase 2 added a bounded permission handshake and a background watcher. Neither needs
async I/O: the Unix socket listener is polled with a bounded non-blocking accept loop,
`termux-usb -l` and `termux-usb -r` are short-lived child processes, and the watcher
sleeps between 2 s / 15 s reconciles in bounded 100 ms slices so it stops promptly.

## Decision

- **Phase 2 uses `std` threads and blocking I/O only.** The `termux-usb-watch` thread
  owns reconnect scheduling through `spawn_watcher`; the FD handshake runs on the
  caller's thread and single-shots `termux-usb`; no Tokio (or any async runtime) is
  added to `Cargo.lock`.
- Keep the pure logic crates free of async runtime types and `async fn`:
  `wifit3-types`, `wifit3-protocol`, `wifit3-drivers`, `wifit3-firmware`,
  `wifit3-fingerprint`, `wifit3-crypto`, `wifit3-storage`, `wifit3-vault`,
  `wifit3-audit`. They operate on plain values and iterators so they can be unit-tested
  without an executor and reused from blocking CPU worker threads.
- **Tokio remains a candidate for later phases**, not a committed Phase 2 dependency.
  Reconsider it when concurrent RX reader tasks, event fan-out and external tool
  supervision land (Phase 4/6), and only if measurement shows `std` threads are
  insufficient. Adopting it requires updating this ADR and measuring Android binary
  size and startup impact first.
- Channels between RX readers, parser, model reducer and UI are **bounded**; the
  backpressure policy is chosen per channel (drop-oldest for display telemetry,
  block-or-coalesce for state updates) and documented with the Phase 6 pipeline.
- Cancellation uses explicit stop flags plus join ownership (`WatcherHandle`); one
  descriptor or interface claim has one owner and is released exactly once
  (`GrantedFd`, per-path `UsbContext` entries).

## Alternatives considered

- **`std` threads + blocking I/O (chosen for Phase 2)**: sufficient for one watcher and
  a single-shot child handshake; no runtime dependency, small binary, easy deterministic
  tests. Becomes manual state machines if task counts grow.
- **Tokio**: covers timers, process supervision, signals and async sockets used by later
  phases; deferred until those requirements exist and are measured.
- **smol / async-std**: not selected; would add a runtime without the same peer-support
  benefit, and is unnecessary for Phase 2.

## Consequences

- `Cargo.lock` records no async runtime as of Phase 2; the only new direct dependency in
  Phase 2 is `libc 0.2.192` (Unix syscalls for `sendmsg`/`recvmsg`, `poll`, `fcntl`,
  `kill`, `pipe`).
- Blocking `termux-usb` child processes and the permission prompt run off any UI thread
  through explicit ownership; the watcher thread is independent of the future TUI loop.
- Dependency and binary-size impact of any later runtime choice must be measured in the
  Phase 2/13 footprint reports before any performance claim is made.

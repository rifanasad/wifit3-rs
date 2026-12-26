# ADR-0001 — Android/Termux USB backend strategy

- Status: **Accepted (Phase 2)** — Option A (pure-Rust usbfs); hardware validation pending
- Date: 2026-12-26
- Related: plan §§4, 11, 26; risk register R-001, R-008; gate G2
- Phase 1 state (historical): no native USB library linked; `wifit3-usb` shipped the
  `UsbTransport` trait, descriptor types and `StubBackend` reporting unavailable.
- Phase 2 state: **Option A is implemented**. `wifit3-usb` provides `GrantedFd`
  ownership and `UsbfsContext` over the permission-granted usbfs descriptor;
  `wifit3-platform` hosts the same-binary callback mode and `TermuxManager`.
  No `libusb`, `nusb` or Android JNI binding is linked; the binary stays pure Rust.

## Context

On Termux the baseline Python application (`src/wifit3/device/termux_usb.py`) obtains
USB access through Termux:API:

1. `termux-usb -l` lists the usbfs nodes Android exposes.
2. `termux-usb -r <path>` asks Android's USB permission service for a device; the
   helper re-executes the caller with an inherited, permission-granted file descriptor.
3. The baseline callback sends that descriptor over an `AF_UNIX` socket using
   `SCM_RIGHTS`, keeps one libusb context per granted descriptor, watches for hangup
   and polls for arrival/departure with bounded retry backoff.

The Rust port must preserve that permission model, not relabel a desktop backend.
`termux-usb`, the Termux:API Android app and Android's USB authorization service are
OS-level prerequisites and cannot be embedded in the executable.

## Options evaluated

| Option | Description | Trade-off |
|---|---|---|
| A — pure Rust USBFS transport | Implement the Android usbfs ioctls, descriptor parsing and bulk/interrupt/control transfers in Rust over the granted FD; `wifit3` also hosts the internal callback mode (`--termux-usb-callback <socket>`) that passes the FD with `SCM_RIGHTS`. | Best fit for a 100% Rust binary, largest correctness burden (ioctls, timeouts, disconnect, multi-device, ROM variance). |
| B — statically linked libusb | Build libusb for Android (`aarch64-linux-android`, API 24) and link it into the executable; the Rust bridge still owns `termux-usb` and FD handoff. | Still one executable with no separate app `.so`, but the USB engine is C and libusb is LGPL-2.1 (relinkable-object obligations must be honoured in the release bundle). Must not be described as pure Rust. |
| C — split desktop/Android backends | Rust-native transport on desktop, Android-specific implementation behind the same `UsbTransport` trait, all compiled into the one executable. | Acceptable if both satisfy the contract and tests; maintenance cost of two backends. |

## Decision

- **Phase 1 (historical)**: link zero native USB libraries; keep the workspace free of
  `libusb`, `nusb` and Android JNI bindings until the spike proves an option.
- **Phase 2**: adopt **Option A — pure-Rust usbfs transport**. The baseline's patched
  libusb already consumes the granted descriptor directly: it resolves
  `/proc/self/fd/<fd>` to the usbfs node, reads the device descriptor with
  `USBDEVFS_CONTROL` and performs transfers with the usbfs ioctls. Reimplementing that
  surface in Rust avoids an LGPL C dependency, satisfies the single-binary/pure-Rust
  constraint and keeps the descriptor ownership in `GrantedFd`.
- Implemented surface (Phase 2):
  - `wifit3-usb::GrantedFd` (`OwnedFd`, `FD_CLOEXEC`, close-once drop, `poll`-based
    hangup detection) and `UsbfsContext` (path identity from `/proc/self/fd/<fd>`,
    device descriptor via `USBDEVFS_CONTROL`, speed via `USBDEVFS_GET_SPEED`,
    `control_transfer` / `bulk_transfer` via `USBDEVFS_CONTROL` / `USBDEVFS_BULK`).
  - `MockBackend` / `MockContext` for deterministic transport, timeout, hangup and
    drop-accounting tests.
  - `wifit3-platform` same-binary callback mode `--termux-usb-callback <socket>`
    reading `TERMUX_USB_FD`, handshake over `AF_UNIX` with `SCM_RIGHTS`, strict control
    message validation, close-on-every-failure, socket bound before `termux-usb` spawn,
    `0600` permissions, unique `$PREFIX/tmp` path, bounded acquire timeout and
    SIGTERM→5 s→SIGKILL child reap.
  - `TermuxManager` per-path contexts, 2 s / 15 s reconcile cadence, 30 s→600 s denial
    backoff, unplug/replug reconciliation, multi-context enumeration and lookup
    (`TermuxOps` production backend).
- Selection remains subject to the hardware gate: if real-device testing shows an
  ioctl/ROM incompatibility that Option A cannot reasonably absorb, this ADR must be
  reopened and the alternative recorded with evidence. No such incompatibility has been
  observed yet because no USB adapter has been attached to the test device.

Whichever option is chosen, the following are fixed:

- `termux-usb` is invoked with `std::process::Command` argument vectors, never a shell.
- The callback mode lives in the same `wifit3` executable.
- No root, no proot, no Linux udev/modprobe operations on Android.
- `--list-usb` only runs `termux-usb -l` with a 5 s timeout and parses the JSON string
  array; it does not imply USB data-transfer capability.

## Consequences

- The pure-Rust and single-binary claims hold: no native USB library, no LGPL-2.1
  relink obligation, no `dlopen`. `libc` remains the only new direct dependency.
- Mocked/fault-injection tests and the same-binary callback smoke prove the handshake,
  ownership, backoff, reconcile and cleanup logic in CI and on Termux. **They do not
  prove real usbfs ioctl behaviour, Android permission dialogs, authorized-device
  discovery, unplug/replug or ROM compatibility.**
- Gate G2's hardware exit criterion (discover and hold an authorized USB device on real
  Termux, recover from disconnect) remains **open** until a USB adapter is available;
  risks R-001 (Android USB backend) and R-008 (ROM/kernel variance) stay open.
- Intentional/known parity differences from the baseline `termux_usb.py` are recorded
  in `docs/USB-ANDROID.md` §2 (sorted context order, explicit watcher start, infallible
  context accessors, strict handshake validation).
- If Option B is ever adopted instead, the release notes and `THIRD_PARTY_NOTICES.md`
  must record libusb's LGPL-2.1 licence and the relink mechanism.
- The current Python Termux path remains the behavioural reference; baseline Android
  hardware evidence names only RTL8821AU `2357:0120` (Samsung device and Pixel 8 Pro).
  No Rust hardware evidence exists yet.

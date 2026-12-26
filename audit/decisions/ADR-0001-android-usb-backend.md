# ADR-0001 — Android/Termux USB backend strategy

- Status: **Proposed** (decision gate at the start of Phase 2)
- Date: 2026-12-26
- Related: plan §§4, 11, 26; risk register R-001
- Phase 1 state: **no native USB library is linked**; `wifit3-usb` ships the
  `UsbTransport` trait, descriptor types and a `StubBackend` that reports itself as
  unavailable. `wifit3 --smoke` prints the probe result (`name=stub`, `available=false`).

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
| A — pure Rust USBFS transport | Implement the Android usbfs ioctls, descriptor parsing and bulk/interrupt/control transfers in Rust over the granted FD; `wifit3` also hosts the internal callback mode (`__termux-usb-callback --socket <path>`) that passes the FD with `SCM_RIGHTS`. | Best fit for a 100% Rust binary, largest correctness burden (ioctls, timeouts, disconnect, multi-device, ROM variance). |
| B — statically linked libusb | Build libusb for Android (`aarch64-linux-android`, API 24) and link it into the executable; the Rust bridge still owns `termux-usb` and FD handoff. | Still one executable with no separate app `.so`, but the USB engine is C and libusb is LGPL-2.1 (relinkable-object obligations must be honoured in the release bundle). Must not be described as pure Rust. |
| C — split desktop/Android backends | Rust-native transport on desktop, Android-specific implementation behind the same `UsbTransport` trait, all compiled into the one executable. | Acceptable if both satisfy the contract and tests; maintenance cost of two backends. |

## Decision

- **Phase 1**: link zero native USB libraries. The workspace stays dependency-free of
  `libusb`, `nusb` or Android JNI bindings until the spike proves an option.
- **Phase 2 (gate)**: run a hardware spike on real Termux against each viable option
  and select one. Selection criteria: FD adoption and close-once ownership, control /
  bulk / interrupt transfer coverage, timeout and disconnect behaviour, multi-device
  isolation, ROM compatibility, binary size and dynamic library list, licence
  obligations, and maintenance cost.
- Whichever option is chosen, the following are fixed regardless of outcome:
  - `termux-usb` is invoked with `std::process::Command` argument vectors, never a shell.
  - The callback mode lives in the same `wifit3` executable.
  - No root, no proot, no Linux udev/modprobe operations on Android.
  - The `wifit3 --list-usb` Phase 1 command only runs `termux-usb -l` with a 5 s
    timeout and parses the JSON string array; it does not claim USB data-transfer
    capability.

## Consequences

- Until Phase 2 completes, `--smoke` proves only that the backend probe is reachable
  and truthful; it does not prove hardware access.
- If Option B is chosen, the release notes and `THIRD_PARTY_NOTICES.md` must record
  libusb's LGPL-2.1 licence and the relink mechanism; Option A keeps the pure-Rust claim.
- The current Python Termux path remains the behavioural reference; baseline Android
  hardware evidence names only RTL8821AU `2357:0120` (Samsung device and Pixel 8 Pro).
  No Rust hardware evidence exists yet.

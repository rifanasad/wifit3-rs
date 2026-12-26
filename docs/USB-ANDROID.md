# USB and Android/Termux integration

This document tracks the Android FD/permission path, the Termux command bridge and
the tested ROM/device matrix. The architecture decision is ADR-0001 (status:
Proposed); the Android backend itself is **Phase 2** work.

## 1. Baseline behaviour to preserve (plan §4.1)

`src/wifit3/device/termux_usb.py` in the pinned baseline:

- lists visible USB node paths with `termux-usb -l`;
- requests permission per device with `termux-usb -r <path>`, which re-launches the
  caller with an inherited permission-granted descriptor;
- runs a callback that sends the granted FD over an `AF_UNIX` socket with `SCM_RIGHTS`;
- keeps one entry and one libusb context per granted FD;
- checks descriptors for hangup/error and removes stale entries;
- polls for arrival/departure in the background with bounded retry backoff;
- aggregates multiple device contexts and never blocks the UI while waiting on a
  permission prompt.

`wifit3.host.is_termux` treats the host as Termux when `sys.platform == "android"`
(Rust `cfg!(target_os = "android")`), `TERMUX_VERSION` is non-empty, or `PREFIX` ends
in `/com.termux/files/usr`. Phase 1 mirrors this in `wifit3_platform::is_termux_env`
with unit tests.

## 2. Phase 1 implementation (what actually exists)

- `wifit3-usb`: `UsbTransport` trait, `UsbDeviceDescriptor`, `UsbSpeed`, `StubBackend`
  (returns `Unsupported` on enumerate) and `probe_backend()` reporting
  `name=stub, available=false`. **No native USB library is linked.**
- `wifit3-platform`: `termux_usb_list()` runs `termux-usb -l` with
  `std::process::Command` (no shell), stdin null, piped stdout/stderr, a 5-second
  timeout and a strict JSON-string-array parser. Errors distinguish spawn failure,
  timeout, non-zero exit and malformed output.
- Root CLI `--list-usb`:
  - non-Termux host → stderr "only available in Termux on Android" + hint, exit 1;
  - Termux, helper missing/failing → error message + install hint, exit 1;
  - Termux, empty list → "returned no USB device paths" + hint, exit 1;
  - Termux, paths → one absolute path per line, exit 0.

`--list-usb` proves the Termux:API bridge can be invoked from the artifact; it does
not claim permission prompting, FD transfer or USB transfers.

## 3. Planned FD bridge (Phase 2, plan §4.2)

- Internal mode in the same executable, e.g.
  `wifit3 __termux-usb-callback --socket <path>`; the child reads the granted FD from
  the environment, passes it once over `AF_UNIX` with `SCM_RIGHTS`, and exits.
- Parent binds the socket before spawning `termux-usb -r`, uses a unique path under
  the Termux runtime temp location with restrictive permissions, validates the
  ancillary data/FD count, adopts the FD exactly once and closes it on every failure.
- Denial, timeout, process exit, malformed callback, stale socket, unplug and replug
  are separate handled states; retry uses bounded exponential backoff; no busy loop.
- Per-device contexts stay independent; the permission watcher is independent of the
  TUI loop; a transient single-device disconnect is never promoted to a global fatal
  USB error (plan §27).
- Choice between pure-Rust usbfs (Option A), static libusb (Option B) and split
  backends (Option C) is decided only after a real-device spike (ADR-0001).

## 4. Prerequisites for Android/Termux users

- Termux on Android ARM64 (`aarch64-linux-android`, API 24 baseline).
- Termux:API Android app plus the `termux-api` package supplying `termux-usb`.
- Android USB host permission granted per device when prompted.
- No root, no proot, no Linux udev/modprobe operations on Android.
- Hashcat/Hashtopolis, if used, are separate external installations and are never
  bundled.

## 5. Tested ROM/device matrix

Rust port (Phase 1): artifact smoke evidence is recorded when the downloaded
`wifit3-android-arm64` binary is exercised on the operator's Termux device
(`--version`, `--help`, `--smoke`, `--list-usb`). No USB hardware tests exist yet.

| Date | Device / Android / ROM / kernel | Termux & Termux:API | Artifact sha256 | Adapter | Commands / result |
|---|---|---|---|---|---|
| pending G1 | operator Termux device | to record | recorded in progress log | none | `--version`, `--help`, `--smoke`, `--list-usb` only |

Baseline Python evidence (not Rust): only RTL8821AU `2357:0120` on a Samsung device
and a Pixel 8 Pro. That evidence must not be used to advertise 27-chip Android support.

## 6. Desktop targets

- Linux: device permissions, interface claiming, kernel-driver conflict detection and
  disconnect handling; setup parity (udev rules, modprobe blacklist, pkexec/sudo,
  replug, uninstall) is Phase 10.
- Windows: WinUSB binding via bundled `wdi-simple.exe` helpers (embedded only in
  Windows builds; LGPL-2.1 libwdi + WinUSB redistributables), PnP arrival/removal,
  UAC elevation and ZeroCD eject — deferred beyond Phase 1.
- macOS: USB authorization and permission error surfacing — deferred beyond Phase 1.

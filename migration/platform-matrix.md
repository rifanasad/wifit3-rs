# Platform matrix — OS/arch USB and setup capability

Baseline reference: `wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`.
Phase 1 ships the CLI, embedded assets and static registry. Phase 2 adds the Termux
FD permission bridge and pure-Rust usbfs context (ADR-0001 Option A) with mock/fault
tests and a same-binary callback smoke; G2 hardware validation remains open and no
driver bring-up or TUI rendering exists yet. Phase 3 adds domain models, 802.11
protocol parsing/builders and fingerprint rules in library crates without changing
platform or CLI behavior.

## 1. Build targets

| Target triple | Artifact | CI lane | USB backend | Setup flow | Embedded helpers / assets | External prerequisites |
|---|---|---|---|---|---|---|
| `x86_64-unknown-linux-musl` | `wifit3-linux-x64` | built + smoke run (`env -i`) | pure-Rust `UsbfsContext` compiles and is mock-tested; desktop enumeration/wiring is a later phase (ADR-0001) | udev rules + modprobe blacklist + optional pkexec/sudo/replug parity in Phase 10 | firmware, chip-data, licences, OUI, WPS DB, default passwords, UI (Windows helpers excluded) | Linux USB permission model; optional Hashcat |
| `aarch64-unknown-linux-musl` | `wifit3-linux-arm64` | built + smoke run under `qemu-aarch64-static` | same as x86_64 | same as x86_64 | same as x86_64 | same as x86_64 |
| `aarch64-linux-android` (API 24, Bionic, NDK clang linker) | `wifit3-android-arm64` | cross-compiled + uploaded; smoke on real Termux | pure-Rust usbfs context + Termux FD bridge (`--termux-usb-callback`, `SCM_RIGHTS`, manager/backoff/reconcile) implemented; mock-tested; real-device G2 validation pending | Termux:API permission via `termux-usb -r -E -e`, callback FD over `SCM_RIGHTS`; no root/proot, no udev/modprobe | same as Linux/Android set | Termux:API app + `termux-api` package providing `termux-usb`; Android USB host permission; optional Hashcat |
| `x86_64-pc-windows-msvc` | `wifit3-windows-x64.exe` | **deferred** (not built) | not implemented | WinUSB/WDI helper, UAC, PnP rescan, ZeroCD eject (Phase 10) | adds `assets/windows/win-x64/wdi-simple.exe` (7,346,688 B) via `cfg(target_os = "windows")` | Windows USB driver stack |
| `aarch64-apple-darwin` + `x86_64-apple-darwin` (universal2) | `wifit3-macos-universal` | **deferred** (not built) | not implemented | macOS USB authorization and permission errors (Phase 10) | same as Linux/Android set | macOS USB permissions |

An explicit "unsupported OS" build must fail with a clear message rather than report a
false success in setup (plan §26.4).

## 2. Phase 1–2 capability truth table

| Capability | Linux x64 | Linux arm64 | Android/Termux | Windows | macOS |
|---|---|---|---|---|---|
| `--version`, `--help` | yes (CI) | yes (CI/QEMU) | yes (built CI; Termux smoke) | not built | not built |
| `--quiet` / `--debug` / `--trace` logging | yes | yes | yes | not built | not built |
| `--smoke` (embedded SHA-256, registry, headless TUI mount, backend probe, Unix bridge self-test) | yes | yes | yes | not built | not built |
| `--list-usb` (`termux-usb -l`, 5 s timeout) | clear failure: Termux-only | clear failure | invokes helper; clear errors if missing/empty | not built | not built |
| Hidden `--termux-usb-callback` FD handoff (`SCM_RIGHTS`, strict validation, reap/cleanup) | implemented + unit/smoke tested | implemented + unit/smoke tested | implemented + unit/smoke tested | not built | not built |
| Termux permission manager (backoff, reconcile, multi-context, watcher) | compiled + fault-injection tests (`TermuxOps` cfg Linux/Android) | same | same; real permission dialog/replug pending | not built | not built |
| Native USB enumeration / transfers | `UsbfsContext` control/bulk/GET_SPEED compiles + mock tested; no desktop enumeration wiring or hardware validation | same | same; no authorized-device hardware validation yet (G2 open) | no | no |
| No-argument launch | exits 2 with "TUI not implemented in Phase 1 skeleton" | same | same | not built | not built |
| Driver bring-up | no — all 27 drivers `not-started` | no | no | no | no |
| TUI rendering | no — 18 screens registered headless only | no | no | no | no |

## 3. Android/Termux hardware evidence

- Baseline Python port: hardware evidence exists only for RTL8821AU `2357:0120` on a
  Samsung device and a Pixel 8 Pro. It does **not** justify advertising 27-chip Android
  support from static presence.
- Rust port: no USB data-transfer hardware evidence yet (Phase 2 gate G2 open). Termux
  artifact smoke evidence covers `--version`, `--help`, `--smoke` (including the
  same-binary FD callback self-test), `--list-usb` and the callback missing-env path;
  see `docs/USB-ANDROID.md`, `RUST_PORTING_PLAN.md` §41 and the Phase 2 progress record.
  No USB adapter is attached to the operator Termux device.
- ROM/device matrix required before any hardware claim: device model, Android version,
  kernel, ROM fingerprint, Termux and Termux:API versions, adapter VID:PID, result.
  Record entries as they are actually tested; none are invented here.

## 4. What cannot be embedded (all platforms)

- Android: Termux:API app, Android USB permission service, `termux-usb` binary.
- Any OS: OS USB drivers/host services (WinUSB, Linux usbfs/udev, macOS IOKit).
- Optional external tools: Hashcat, Hashtopolis server/API.

The single-binary promise covers the `wifit3` application, its driver code, firmware
and data assets (ADR-0005).

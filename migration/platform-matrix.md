# Platform matrix — OS/arch USB and setup capability

Baseline reference: `wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`.
Phase 1 ships the CLI, embedded assets and static registry only; the table separates
what Phase 1 actually builds from what later phases must deliver.

## 1. Build targets

| Target triple | Artifact | Phase 1 CI | USB backend | Setup flow | Embedded helpers / assets | External prerequisites |
|---|---|---|---|---|---|---|
| `x86_64-unknown-linux-musl` | `wifit3-linux-x64` | built + smoke run (`env -i`) | trait + stub; desktop backend Phase 2 (ADR-0001) | udev rules + modprobe blacklist + optional pkexec/sudo/replug parity in Phase 10 | firmware, chip-data, licences, OUI, WPS DB, default passwords, UI (Windows helpers excluded) | Linux USB permission model; optional Hashcat |
| `aarch64-unknown-linux-musl` | `wifit3-linux-arm64` | built + smoke run under `qemu-aarch64-static` | same as x86_64 | same as x86_64 | same as x86_64 | same as x86_64 |
| `aarch64-linux-android` (API 24, Bionic, NDK clang linker) | `wifit3-android-arm64` | cross-compiled + uploaded; smoke on real Termux | stub in Phase 1; Phase 2 FD proof-of-concept before driver work | Termux:API permission via `termux-usb -r`, callback FD over `SCM_RIGHTS`; no root/proot, no udev/modprobe | same as Linux/Android set | Termux:API app + `termux-api` package providing `termux-usb`; Android USB host permission; optional Hashcat |
| `x86_64-pc-windows-msvc` | `wifit3-windows-x64.exe` | **deferred** (not built in Phase 1) | not implemented | WinUSB/WDI helper, UAC, PnP rescan, ZeroCD eject (Phase 10) | adds `assets/windows/win-x64/wdi-simple.exe` (7,346,688 B) via `cfg(target_os = "windows")` | Windows USB driver stack |
| `aarch64-apple-darwin` + `x86_64-apple-darwin` (universal2) | `wifit3-macos-universal` | **deferred** (not built in Phase 1) | not implemented | macOS USB authorization and permission errors (Phase 10) | same as Linux/Android set | macOS USB permissions |

An explicit "unsupported OS" build must fail with a clear message rather than report a
false success in setup (plan §26.4).

## 2. Phase 1 capability truth table

| Capability | Linux x64 | Linux arm64 | Android/Termux | Windows | macOS |
|---|---|---|---|---|---|
| `--version`, `--help` | yes (CI) | yes (CI/QEMU) | yes (built CI; Termux smoke G1) | not built | not built |
| `--quiet` / `--debug` / `--trace` logging | yes | yes | yes | not built | not built |
| `--smoke` (embedded SHA-256, registry, headless TUI mount, stub USB probe) | yes | yes | yes | not built | not built |
| `--list-usb` (`termux-usb -l`, 5 s timeout) | clear failure: Termux-only | clear failure | invokes helper; clear errors if missing/empty | not built | not built |
| No-argument launch | exits 2 with "TUI not implemented in Phase 1 skeleton" | same | same | not built | not built |
| Native USB enumeration / transfers | no (Phase 2) | no | no | no | no |
| Driver bring-up | no — all 27 drivers `not-started` | no | no | no | no |
| TUI rendering | no — 18 screens registered headless only | no | no | no | no |

## 3. Android/Termux hardware evidence

- Baseline Python port: hardware evidence exists only for RTL8821AU `2357:0120` on a
  Samsung device and a Pixel 8 Pro. It does **not** justify advertising 27-chip Android
  support from static presence.
- Rust port: no USB data-transfer hardware evidence yet (Phase 2 gate). Phase 1 Termux
  evidence covers only launching the downloaded `wifit3-android-arm64` artifact and
  running `--version`, `--help`, `--smoke` and `--list-usb` (see `docs/USB-ANDROID.md`
  and the progress record in `RUST_PORTING_PLAN.md`).
- ROM/device matrix required before any hardware claim: device model, Android version,
  kernel, ROM fingerprint, Termux and Termux:API versions, adapter VID:PID, result.
  Record entries as they are actually tested; none are invented here.

## 4. What cannot be embedded (all platforms)

- Android: Termux:API app, Android USB permission service, `termux-usb` binary.
- Any OS: OS USB drivers/host services (WinUSB, Linux usbfs/udev, macOS IOKit).
- Optional external tools: Hashcat, Hashtopolis server/API.

The single-binary promise covers the `wifit3` application, its driver code, firmware
and data assets (ADR-0005).

# Platform matrix — OS/arch USB and setup capability

Baseline reference: `wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`.
Phase 1 ships the CLI, embedded assets and static registry. Phase 2 adds the Termux
FD permission bridge and pure-Rust usbfs context (ADR-0001 Option A) with mock/fault
tests and a same-binary callback smoke; G2 hardware validation remains open and no
driver bring-up or TUI rendering exists yet. Phase 3 adds domain models, 802.11
protocol parsing/builders and fingerprint rules in library crates without changing
platform or CLI behavior. Phase 10 (branch `phase10-platform`, tip `524cbc7`,
batches 10.1–10.3) adds the typed `DeviceManager`/`DeviceWatch`/bringup layer over
an injectable `UsbBackend` and the per-OS `Setup` capability matrix in §5; driver
bring-up (Phases 4–6) remains open; the Windows/macOS packaging lanes were
completed by the Phase 13 release matrix (PR #9), while their USB setup/ZeroCD/PnP
runtime remains typed gaps.

## 1. Build targets

| Target triple | Artifact | CI lane | USB backend | Setup flow | Embedded helpers / assets | External prerequisites |
|---|---|---|---|---|---|---|
| `x86_64-unknown-linux-musl` | `wifit3-linux-x64` | built + smoke run (`env -i`) | pure-Rust `UsbfsContext` compiles and is mock-tested; desktop enumeration/wiring is a later phase (ADR-0001) | udev rules + modprobe blacklist + optional pkexec/sudo/replug — implemented in Phase 10 (`SetupLinux`, see §5) | firmware, chip-data, licences, OUI, WPS DB, default passwords, UI (Windows helpers excluded) | Linux USB permission model; optional Hashcat |
| `aarch64-unknown-linux-musl` | `wifit3-linux-arm64` | built + smoke run under `qemu-aarch64-static` | same as x86_64 | same as x86_64 | same as x86_64 | same as x86_64 |
| `aarch64-linux-android` (API 24, Bionic, NDK clang linker) | `wifit3-android-arm64` | cross-compiled + uploaded; smoke on real Termux | pure-Rust usbfs context + Termux FD bridge (`--termux-usb-callback`, `SCM_RIGHTS`, manager/backoff/reconcile) implemented; mock-tested; real-device G2 validation pending | Termux:API permission via `termux-usb -r -E -e`, callback FD over `SCM_RIGHTS`; no root/proot, no udev/modprobe — Phase 10 `SetupTermux` capability `termux-usb-permission` (see §5) | same as Linux/Android set | Termux:API app + `termux-api` package providing `termux-usb`; Android USB host permission; optional Hashcat |
| `x86_64-pc-windows-msvc` | `wifit3-windows-x64.exe` | built + native smoke run (windows-latest; no `file`/PE check on runner) | not implemented | WinUSB/WDI helper, UAC, PnP rescan, ZeroCD eject — Phase 13 packaging lane; Phase 10 ships typed gaps only (`SetupWindows`, `windows_pnp`, eject; see §5) | adds `assets/windows/win-x64/wdi-simple.exe` (7,346,688 B) via `cfg(target_os = "windows")` | Windows USB driver stack |
| `aarch64-apple-darwin` + `x86_64-apple-darwin` (universal2) | `wifit3-macos-universal` | built (lipo universal2) + native arm64 smoke run; x86_64 slice structural only | not implemented | macOS USB authorization and permission errors — no privileged setup exists; Phase 10 ships a typed no-op (`SetupMacOS`, see §5) | same as Linux/Android set | macOS USB permissions |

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

## 5. Phase 10 setup capability matrix (device + setup, batches 10.1–10.3)

Source of truth: `wifit3-platform` `src/setup/` + `src/device/` (branch
`phase10-platform`, tip `524cbc7`). Capability strings are emitted from code
(`CapabilityReport` constants such as `WINUSB_GAP`); this table is the readable
mirror. Verified by isolated per-commit checkouts: `54181bd` (10.1: 49+13 tests),
`ed38e77` (10.2: 61+13), `524cbc7` (10.3 tip: 65+13); fmt clean, clippy
`-D warnings` exit 0, policy-gate grep clean.

### 5.1 Per-OS setup actions

| OS | Implementation | `supported` | Action | Behavior / reason (from `CapabilityReport`) |
|---|---|---|---|---|
| Android/Termux | `SetupTermux` | **yes** | `termux-usb-permission` | Android's own USB authorization service *is* the setup; no root/proot/Python. `install` guides: plug the adapter in and accept the Termux:API permission dialog (the app is required; the `termux-api` package alone is not enough); `uninstall` is a no-op success. |
| Linux x64/arm64 | `SetupLinux` | **yes** | `udev-rule-and-modprobe-blacklist` | Per-chipset rule+blacklist pair under one pkexec/sudo prompt; reversible via `uninstall` (narrow/wide choice). `install_rule` stages files with dry-run + cleanup, picks escalation (passwordless `sudo -n` → graphical pkexec → terminal prompt → manual hint), installs the udev rule + module blacklist and revokes the node once on remove; the `NEVER_BLACKLIST` guard never blacklists the shared stack (usbcore, usbfs, usbhid, rfkill, mac80211, cfg80211, ath, ath9k_common, ath9k_hw, btusb, bluetooth, btrtl, btintel, btbcm, btmtk); rollback on failure. |
| Windows | `SetupWindows` | **no** | `winusb-bind-and-restore` | Typed gap (`WINUSB_GAP`): "WinUSB binding needs the bundled wdi-simple.exe elevated through ShellExecuteExW plus SetupAPI/cfgmgr32 FFI; deferred to the Phase 13 packaging lane (no helper download at runtime)". The bundled helper asset path is referenced but never invoked; `wdi_code` stays `None`. |
| macOS | `SetupMacOS` | **no** | `privileged-device-setup` | "macOS needs no driver setup: no kernel driver binds these cards". `install` returns the device for one connect retry (no-op); `uninstall` is a no-op success. |
| Other OSes | `NoSetup` | **no** | `device-setup` | "no privileged setup exists on this OS". `install` returns `None`; an unsupported-OS build fails with a clear message rather than a false success (plan §26.4). |

### 5.2 Device layer (batch 10.1) and typed gaps

| Feature | Status | Gap / note |
|---|---|---|
| `DeviceManager` over injectable `UsbBackend` | implemented | sysfs desktop backend + `TermuxBackend` singleton+watcher; reconcile/diff/poll/waits; identity; rollback; 49 fault-injection tests via mock backend (no hardware needed). |
| `DeviceWatch` hotplug | implemented | diff/poll/waits on the backend seam. |
| Family probe (`UsbfsDeviceProbe`) | implemented (production) | `claim_for_row`/`supported_identity` against the static registry; hardware validation pending (G2 open). |
| Bring-up orchestration | implemented | rollback + typed `DriverGapConnector`; the driver bring-up itself is Phases 4–6. |
| ZeroCD eject | **typed gap (all OSes)** | Windows: "needs cfgmgr32 device-tree walk + IOCTL_STORAGE_EJECT_MEDIA FFI; deferred to the Phase 13 packaging lane". Linux/macOS/Android: "needs USBDEVFS interface claim/detach which wifit3-usb does not expose yet (ADR-0001 scope); deferred to Phase 4–6 driver bring-up". The `ZeroCdEjector` seam is implemented with per-physical-port rate limiting; the gap is reported, never silent. |
| Windows PnP enumeration (`windows_pnp`) | **typed gap** | `CM_Get_Device_ID_ListW` FFI not ported; "WinUSB/PnP lifecycle deferred to the Phase 13 packaging lane"; `pnp_capability` reports `supported=false` with reason; returns empty everywhere. |
| Per-chip Linux module hints | deferred | `CONFLICTING_LINUX_MODULES` / `LINUX_REPLUG_AFTER_MODPROBE` port with the chipset drivers (Phases 4–6); live sysfs/`modprobe -R` discovery + `kernel_driver_bound` + `NEVER_BLACKLIST` filtering stay authoritative until then. |

### 5.3 Hardware / prerequisites per OS

| OS | Required | Note |
|---|---|---|
| Android/Termux | Termux:API app + `termux-api` package; Android USB host permission | No root, no proot, no Python, no udev/modprobe. G2 hardware validation open. |
| Linux x64/arm64 | pkexec or sudo (graphical or terminal) or root; udev + modprobe present | Device node made writable by the install flow (`chown root:root` rule file + node group chgrp step); tests need no hardware (mock backend). |
| Windows | built + native `--version`/`--smoke` in CI (`wifit3-windows-x64.exe`) | WinUSB bind/restore, PnP rescan, ZeroCD eject remain typed gaps (Phase 10); no USB runtime validation claimed. |
| macOS | built (universal2) + native arm64 smoke in CI (`wifit3-macos-universal`) | No driver setup needed; userland claims the card. |

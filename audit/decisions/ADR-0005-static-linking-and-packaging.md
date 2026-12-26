# ADR-0005 — Static linking, release profile and one-binary packaging

- Status: **Accepted** for Phase 1 targets; revisit after ADR-0001 selects the USB backend
- Date: 2026-12-26
- Related: plan §§11, 13.2, 13.3, 35; ADR-0001

## Context

The operator requires one self-contained executable per target with no runtime
dependencies on Python, Node or per-chip shared libraries. The test machine is Termux
(Android ARM64) and builds happen only in GitHub Actions. The release must run on
desktop Linux as well as Android/Termux.

## Decision

- **Phase 1 release matrix** (all built on `ubuntu-latest` in GitHub Actions):
  | Target triple | Artifact | Linkage |
  |---|---|---|
  | `x86_64-unknown-linux-musl` | `wifit3-linux-x64` | fully static (`musl-gcc`) |
  | `aarch64-unknown-linux-musl` | `wifit3-linux-arm64` | fully static (`aarch64-linux-gnu-gcc` linker) |
  | `aarch64-linux-android` | `wifit3-android-arm64` | Bionic, NDK clang linker, API level 24 |
- **Release profile**: `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`,
  `strip = "symbols"`, `panic = "unwind"` (terminal restore and cleanup need unwinding;
  no `abort` until a deliberate panic strategy is recorded).
- **One-binary definition**: all application logic, the 27-driver static registry,
  firmware/chip-data, licence texts, OUI/WPS/default-password datasets and UI assets
  are compiled into the single `wifit3` executable. Windows-only `wdi-simple.exe`
  helpers are `cfg(target_os = "windows")`-gated and absent from Linux/Android builds.
  No `dlopen`, no plugin loading, no Python/Node/shell invocation in release paths.
- **Not embedded by nature** (documented prerequisites, not runtime bundles):
  Android's USB permission service, the Termux:API app and its `termux-usb` helper,
  OS USB drivers, and optional external tools (Hashcat, Hashtopolis). `termux-usb` is
  invoked directly with an argument vector and a bounded timeout.
- **Windows x64 / macOS universal2** are deferred beyond Phase 1; their plan rows stay
  in `migration/platform-matrix.md` as not-built.
- **Provenance per build**: target triple (`WIFIT3_BUILD_TARGET`), toolchain pin
  `1.101.0`, commit SHA, build flags and SHA-256 checksum are attached to each artifact.
  `Cargo.lock` is bootstrapped once via CI, committed, and all later runs use `--locked`.
- **Checks in CI**: `file`-based static/arch inspection, `env -i` smoke runs for
  `--version`, `--help`, `--smoke`, `--list-usb` failure on desktop and no-argument
  exit code 2; arm64 Linux is executed under `qemu-aarch64-static`.

## Consequences

- The Phase 1 binary has no native USB backend (ADR-0001); if a static libusb is later
  linked (Option B), this ADR must be amended with its LGPL-2.1 obligations.
- Binary size grows with embedded assets (9,410,818 bytes ≈ 8.97 MiB on Linux/Android
  before code; the Windows helpers add 14,694,912 bytes on Windows only); no size
  target is promised until measured in Phase 13.
- Android builds are cross-compiled only; real-device Termux verification is done by
  downloading the artifact on the operator's device and recording evidence.

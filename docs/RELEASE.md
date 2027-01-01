# Release, build provenance and the one-binary definition

Status: Phases 0–3 and 7–10 are merged to `main`; Phase 11 headless runtime
(`phase11-tui`, PR #5) and Phase 12 maintainer tooling/docs (`phase12-tooling`,
PR #6) are branch work not yet merged. No driver bring-up exists (Phases 4–6 blocked
on G2), and the binary still exposes the Phase 1–2 CLI surface. This document
describes the artifact contract that the current 3-target CI build satisfies.

## 1. Artifact matrix (current)

| Target triple | Artifact | Linkage | CI lane |
|---|---|---|---|
| `x86_64-unknown-linux-musl` | `wifit3-linux-x64` (+ `.sha256`) | fully static (musl) | build + `file` check + smoke run with `env -i` |
| `aarch64-unknown-linux-musl` | `wifit3-linux-arm64` (+ `.sha256`) | fully static (musl) | build + `file` check + smoke under `qemu-aarch64-static` |
| `aarch64-linux-android` (API 24, Bionic) | `wifit3-android-arm64` (+ `.sha256`) | NDK clang linker | cross-compile + `file` check + upload; smoke on Termux (G1/G2 bridge self-test) |

Windows (`wifit3-windows-x64.exe`) and macOS (`wifit3-macos-universal`) are deferred
to the Phase 13 packaging lane; no artifact is published for them yet. Windows
helper assets remain embedded only in Windows builds; Linux/Android builds ship
neither the helpers nor `wdi-simple.exe`. Builds run in GitHub Actions
(`.github/workflows/ci.yml`); no build is required on the Termux device (download a
built artifact, run smoke, delete it).

## 2. One-binary definition (plan §11)

Embedded in the `wifit3` executable:

- 27-driver static registry (416 ID rows, 413 unique claims, 3 resolvers, 5 zero-CD
  IDs, 8 setup keys) and, in later phases, every driver implementation;
- 26 firmware blobs + 5 RTL8822C chip-data tables + 6 vendor licence texts
  (37 assets, 7,666,634 bytes — `audit/firmware-manifest.csv`;
  provenance in `docs/FIRMWARE.md`);
- OUI vendor dataset (58,688 entries, 1,472,932 bytes), WPS PIN DB (78,921 bytes),
  default passphrase list (2,300 lines, 22,301 bytes);
- 46 UI ANSI/art assets (170,030 bytes);
- only on `cfg(target_os = "windows")`: the two `wdi-simple.exe` helper binaries
  (7,346,688 + 7,348,224 bytes). On Linux/Android `WINDOWS_HELPERS` is an empty slice.

Totals checked by `--smoke`: 86 assets (9,410,818 bytes) on Linux/Android and 88
assets (24,105,730 bytes) on Windows (also recorded in
`migration/data-assets.csv`).

Not embedded and documented as prerequisites: Android USB permission service,
Termux:API app and `termux-usb`, OS USB drivers, Hashcat, Hashtopolis.

Forbidden in release paths (checked by CI) — dynamic plugin loading (`dlopen`,
`libloading`), and spawning Python/Node/shell interpreters via `Command::new` in
Rust sources. The only external program invoked by the binary is `termux-usb`,
always with an explicit argument vector and no shell: `termux-usb -l` for
Termux-only `--list-usb` (5-second timeout) and `termux-usb -r -E -e "<same wifit3
executable> --termux-usb-callback <socket>" <device>` for permission requests
(120-second acquire timeout). The callback process is the same built artifact; it
passes the granted descriptor over `AF_UNIX` with `SCM_RIGHTS`. No native USB
library (libusb/nusb/JNI) is linked; the pure-Rust usbfs context uses `libc`
syscalls only.

### Host-only tools and Python policy

All Python in this repository is maintainer/CI tooling and lab scripting, never
product runtime:

- `scripts/portgen/*.py` + `scripts/generate_*.py`: deterministic register/asset
  generators run in CI (`--check`); never compiled in or invoked by `wifit3`.
- Phase 12 dispositions (`scripts/portgen/phase12_dispositions.py`,
  `migration/developer-tools.csv`, 241 baseline tool rows) classify remaining
  baseline scripts as `keep-as-host-script`, `replace-by-test`, `port-to-Rust` or
  `preserve`. Hardware/lab recipes (`scripts/rx/*`, `scripts/chips/*/verify_pcap.py`,
  `scripts/capture.py`, usbmon/capture collectors) stay host-only because they need
  root/host tools (`tshark`, `iw`, `airmon-ng`, `sudo`) or physical adapters.
- There is no undocumented Python runtime dependency in the product path: the only
  way Python affects a release artifact is through committed generated Rust/CSV
  outputs verified by CI `--check`, or through maintainer runs of the audit
  generators before commit.

## 3. Build provenance and reproducibility

- Toolchain: pinned `1.101.0` (`rust-toolchain.toml`), components `rustfmt`, `clippy`;
  `Cargo.toml` declares `edition = "2024"` and `rust-version = "1.85"`.
- Workspace version `0.9.0+termux.1` is the single version source; `--version` prints
  `wifit3 0.9.0+termux.1` and the release tag gate must match it.
- `Cargo.lock` is committed; CI uses `--locked` when present. Every dependency is in
  the workspace table or a crate's `Cargo.toml`; `cargo-deny` audits advisories,
  licences, sources and bans (`deny.toml`, targets limited to the three triples).
- The build records the target triple (`WIFIT3_BUILD_TARGET`), profile, and target
  summary in `--smoke` output. Each artifact has a `.sha256` file produced in CI.
- Release profile: `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`,
  `strip = "symbols"`, `panic = "unwind"` (ADR-0005).
- Clean builds only; `target/`, `dist/` and temp files are not committed.

## 4. CI gates (`.github/workflows/ci.yml`)

1. **audit-verify** — materialises pinned baseline `64be4a3e…`, runs
   `generate_audit.py --check`, `generate_assets.py --check`,
   `generate_registry.py --check` (67 / 95 / 1 files), and packaging-policy greps
   (no forbidden `Command::new("python…"/node/sh/bash)`, no `dlopen`/`libloading`).
2. **fmt** — `cargo fmt --all -- --check`.
3. **checks** — `cargo clippy --workspace --all-targets --all-features -- -D warnings`
   and `cargo test --workspace` (workspace has 1,811 test cases at the Phase 12 tip).
4. **supply-chain** — `cargo-deny` with `deny.toml`.
5. **build matrix** — compiles all three release targets, inspects the file type
   (statically linked for musl; ARM aarch64 for Android), runs smoke tests, uploads
   `wifit3-linux-x64`, `wifit3-linux-arm64`, `wifit3-android-arm64` with checksums.

## 5. Artifact smoke contract

`wifit3 --smoke` exits 0 only if all of these pass:

- every embedded asset's length and SHA-256 match its generated manifest entry, with
  unique IDs (86 assets on non-Windows, 88 on Windows);
- firmware counts 26 firmware + 5 chip-data + 6 licence texts = 37, total 7,666,634 B;
- registry counts: 27 drivers, 2 shared bases, 416 ID rows, 413 unique claims, 3
  duplicate claims, 5 zero-CD IDs, 3 resolvers, 8 setup keys; all drivers `not-started`;
- OUI index 58,688 entries; WPS DB 7 model / 235 OUI-algo / 605 OUI-pin entries with
  declared counts; 2,300 default passwords;
- protocol constant invariants; 18 headless TUI screen mounts;
- platform self-check; USB backend probe returns non-empty metadata (`usbfs`,
  `available=true` with hardware-validation-pending detail on Linux/Android; `stub`,
  `available=false` on other hosts);
- on Unix, the same-binary Termux USB callback self-test: a child of the same
  executable reads a pipe descriptor from `TERMUX_USB_FD`, sends it over an `AF_UNIX`
  `SCM_RIGHTS` handshake, the parent validates it (including `FD_CLOEXEC`) and proves
  the received descriptor refers to the same pipe.

`--version` must equal `wifit3 <Cargo.toml version>`; `--help` must exit 0; on a
non-Termux host `--list-usb` must fail with the Termux-only message; no-argument launch
must print the Phase 1 TUI-not-implemented notice and exit 2 (the TUI runtime is not
yet wired into `src/main.rs`). The hidden callback flag with `TERMUX_USB_FD` unset
must print the baseline diagnostic and exit 0.

## 6. Licensing and notices

- Application code: GPL-2.0-only (`LICENSE`). Rust translations derive from the
  GPL-2.0-only baseline; keep copyright/source references.
- Embedded firmware/chip-data and licence texts are third-party vendor material under
  their own terms, reproduced verbatim in `assets/firmware/`, `assets/chipdata/` and
  `assets/licenses/`, and listed in `THIRD_PARTY_NOTICES.md`, `docs/FIRMWARE.md`,
  `audit/firmware-manifest.csv` and `migration/data-assets.csv`.
- Datasets (OUI, WPS PIN DB, default passwords, UI art) and Windows helpers have their
  own provenance/licence notes in `THIRD_PARTY_NOTICES.md`.
- Dependencies are audited by `cargo-deny`; an SBOM and signed checksums are Phase 13
  deliverables.

## 7. Release checklist (Phase 13 target)

- [ ] tag matches `Cargo.toml` version; `Cargo.lock` committed and `--locked` used
- [ ] all three current targets (plus Windows/macOS once enabled) built and smoked
- [ ] `file`/`ldd` inspection shows no unexpected dynamic libraries
- [ ] checksums and provenance metadata attached
- [ ] `THIRD_PARTY_NOTICES.md`, `docs/FIRMWARE.md` and firmware licences copied with
      release assets
- [ ] Phase 13 firmware canonical decision recorded (baseline vs LIVE manifest)
- [ ] Phase 14 cutover conditions met (hardware evidence, two-lineage reconciliation,
      owner approval)
- [ ] source archive and build scripts available alongside binaries
- [ ] only operator-downloaded artifacts used for Termux evidence; temp files cleaned

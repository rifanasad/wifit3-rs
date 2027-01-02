# wifit3 (Rust port)

Native, single-binary Rust port of [`wifit3-termux`](https://github.com/OliverRhyme/wifit3-termux)
(pinned baseline commit `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`, Python `0.9.0+termux.1`).
The target is one self-contained executable per platform — no Python, Node, plugin or
per-chip shared library at runtime — starting with Linux x86_64/ARM64 and Android
ARM64 (Termux). `RUST_PORTING_PLAN.md` is the primary technical specification.

> **Status: Phases 0–3 and 7–10 are implemented and merged to `main`.** Phase 12
> developer-tool ports are on branch `phase12-tooling` (PR #6); Phase 11's
> dependency-free headless TUI runtime and controllers are on branch `phase11-tui`
> (PR #5), with terminal rendering (11.2) blocked on the dependency/vendor decision.
> The workspace has 14 crates and 1,811 test cases. **No driver is ported yet** — all
> 27 `DriverMetadata` rows are `not-started` and driver bring-up (Phases 4–6) is
> blocked on gate G2 — and **no USB adapter has been attached on Termux**, so real
> Android permission-dialog/device/replug validation remains open. The product CLI
> is still the Phase 1–2 surface listed below: Phase 7–12 work is library/test code
> not yet wired into a TUI or driver runtime, there is no TUI rendering on `main`,
> and running `wifit3` without a flag prints
> `wifit3: TUI not implemented in Phase 1 skeleton` and exits 2.

## Phase status

| Phase | State | Main contents |
|---|---|---|
| 0 | Complete | Pinned baseline snapshot, audit registers, generated asset manifests, 5 ADRs, 27 driver ledgers |
| 1 | Complete | 14-crate workspace, CLI contract, embedded assets, static driver registry, 3-target CI matrix |
| 2 | Implementation complete; **G2 open** | Pure-Rust usbfs transport, Termux FD bridge/manager, mock/fault-injection tests |
| 3 | Complete | Domain models, 802.11 protocol parsing/building, crypto/SAE/WEP/WSC primitives, fingerprint rules |
| 4–6 | **Blocked on G2** | Driver bring-up and runtime pipeline (all 27 drivers still `not-started`) |
| 7 | Complete | Persistence compatibility: config/meta, pcap/hc22000, capture import/history, AP state, SAE/WEP stores |
| 8 | Complete | Vault jobs and adapters: CPU/SAE crackers, Hashcat, Hashtopolis, auto-crack coupling |
| 9 | Complete | Audit workflow/campaigns: EvilTwin, Enterprise/EAP, Portal, WPS PIN/PBC, WEP, SAE, PMKID, probe/deauth/decloak/verify |
| 10 | Complete | Platform device manager/watch/bring-up seams and per-OS setup capability matrix |
| 11 | Complete | Dependency-free TUI runtime, 18 screens, controllers, modals, ratatui render backend, pty smoke |
| 12 | Complete | Pure-logic maintainer-tool ports, tool dispositions (241 ledger rows), docs refresh |
| 13 | In progress | Firmware canonical set (option C), release matrix, SBOM/licence/provenance packaging gates done; Termux artifact validation pending |
| 14 | Pending (owner cutover) | Canonical reference decision, limitations acceptance, signoff |

## What works now

| Command | Behaviour |
|---|---|
| `wifit3 --version` | prints `wifit3 0.9.0+termux.1` |
| `wifit3 --help` | stable help text with examples |
| `wifit3 --smoke` | headless self-test: SHA-256/length of every embedded asset, firmware and registry counts, OUI/WPS/password data, protocol constant checks, 18 headless TUI screen mounts, platform check, USB backend probe (`usbfs` on Linux/Android with hardware validation pending), and same-binary Termux callback FD handoff self-test on Unix; `smoke: PASS`, exit 0/1 |
| `wifit3 --list-usb` | **Termux only**: runs `termux-usb -l` (5 s timeout) and prints exposed USB paths; clear error on desktop, missing Termux:API or no devices |
| `wifit3 --termux-usb-callback <socket>` | hidden internal mode used by `termux-usb -r -E -e`: forwards `TERMUX_USB_FD` to the waiting parent over `AF_UNIX` `SCM_RIGHTS`; missing env prints the baseline diagnostic and exits 0 |
| `--quiet` / `--debug` / `--trace` | stderr log level (mutually exclusive) |
| no arguments | prints the `pass --tui, --smoke, --list-usb` hint and exits 2; use `--tui` for the interactive TUI |

`wifit3 --smoke` also prints that the driver registry is static only and no driver
bring-up code is claimed.

Embedded and verified by `--smoke`: 27-driver static catalogue (416 ID rows, 413
unique claims, 3 family resolvers, 5 zero-CD IDs, 8 setup keys; all `not-started`),
26 firmware blobs + 5 chip-data tables + 6 vendor licence texts (37 assets,
7,666,634 bytes), OUI vendor dataset (58,688 entries), WPS PIN DB (7 / 235 / 605),
default passwords (2,300 lines) and 46 UI art assets (170,030 bytes). Total
embedded: 86 assets (9,410,818 bytes) on Linux/Android and 88 assets
(24,105,730 bytes) on Windows, which also embeds two `wdi-simple.exe` helpers.

What is **not** included and cannot be embedded: Android's USB permission service,
the Termux:API app and `termux-usb` helper (install prerequisites), OS USB drivers,
and optional external tools such as Hashcat or Hashtopolis.

## Builds and verification happen in GitHub Actions

This repository is developed from a Termux device with a **CI-first workflow**:
compilation, formatting, clippy, the workspace test suite, supply-chain checks and
release builds run in GitHub Actions (`.github/workflows/ci.yml`). Installing a Rust
toolchain on Termux is not required; the device downloads prebuilt artifacts and
runs smoke checks. Targeted local checks are optional for contributors who already
have a toolchain.

Targets in the current build matrix (private repo `rifanasad/wifit3-rs`):

| Artifact | Target | Notes |
|---|---|---|
| `wifit3-linux-x64` | `x86_64-unknown-linux-musl` | fully static, smoke-tested in CI with `env -i` (incl. bridge self-test) |
| `wifit3-linux-arm64` | `aarch64-unknown-linux-musl` | fully static, smoke-tested under QEMU in CI (incl. bridge self-test) |
| `wifit3-android-arm64` | `aarch64-linux-android` (API 24) | cross-compiled with the NDK clang linker; pure-Rust usbfs + FD bridge, no libusb; smoke-tested on Termux |
| `wifit3-windows-x64.exe` | `x86_64-pc-windows-msvc` | built + native `--version`/`--smoke` in CI (no PE inspection); Windows helpers embedded only in Windows builds |
| `wifit3-macos-universal` | `aarch64-apple-darwin` + `x86_64-apple-darwin` | `lipo` universal2 + slice asserts + native arm64 `--version`/`--smoke` in CI |

Windows and macOS builds are produced by the Phase 13 release matrix (PR #9);
USB setup for those platforms remains typed gaps (Phase 10) with no runtime
validation claimed. Every artifact ships `.sha256` + `.buildinfo` sidecars; the
session additionally publishes a CycloneDX SBOM, source archive and
`dependency-licenses` artifact.

### Getting an artifact on Termux

```sh
# one-time (or use the GitHub web UI / gh run download directly)
gh run download --repo rifanasad/wifit3-rs --name wifit3-android-arm64 \
  --dir "$PREFIX/tmp/wifit3-artifact"
chmod +x "$PREFIX/tmp/wifit3-artifact/wifit3-android-arm64"
"$PREFIX/tmp/wifit3-artifact/wifit3-android-arm64" --version
"$PREFIX/tmp/wifit3-artifact/wifit3-android-arm64" --help
"$PREFIX/tmp/wifit3-artifact/wifit3-android-arm64" --smoke
"$PREFIX/tmp/wifit3-artifact/wifit3-android-arm64" --list-usb
rm -rf "$PREFIX/tmp/wifit3-artifact"
```

`--list-usb` needs the Termux:API app and the `termux-api` package (which provides
`termux-usb`). No root, no proot. Delete the downloaded artifact when finished; do
not commit binaries to the repository.

## Repository layout

```
Cargo.toml, rust-toolchain.toml, rustfmt.toml, deny.toml
src/main.rs                 CLI, logging, --smoke, --list-usb
crates/wifit3-*/            14 workspace crates (see docs/architecture.md)
assets/                     embedded firmware, chip-data, licences, UI, data, Windows helpers
audit/                      inventory CSVs, firmware manifest, risk register, ADR-0001..0005
migration/                  baseline snapshot, feature/driver/tool parity registers, platform docs
docs/                       architecture, USB/Android, hardware, firmware, driver, release, grading docs
work/driver-*/              per-driver progress ledgers
scripts/portgen/*.py        deterministic generators (stdlib Python, run in CI only; not runtime)
scripts/generate_*.py       generator CLI wrappers
.github/workflows/ci.yml    audit, fmt, clippy/tests, cargo-deny, 5-target build matrix, SBOM/tag/source gates
```

Key documents: `RUST_PORTING_PLAN.md` (primary technical specification),
`migration/BASELINE.md`, `audit/decisions/ADR-0001`–`ADR-0005`,
`docs/architecture.md`, `docs/USB-ANDROID.md`, `docs/SUPPORTED-HARDWARE.md`,
`docs/FIRMWARE.md`, `docs/DRIVER-PORTING.md`, `docs/RELEASE.md`,
`docs/GRADING.md`, `migration/schema-compatibility.md`,
`migration/platform-matrix.md`, `migration/feature-parity.csv`,
`THIRD_PARTY_NOTICES.md`.

## Regenerating audit data and embedded assets

The generators reproduce committed outputs byte-for-byte from the pinned baseline
tree (obtain it with `git archive` of commit `64be4a3e…`):

```sh
python3 scripts/generate_audit.py    --baseline /path/to/pinned-tree --check
python3 scripts/generate_assets.py   --baseline /path/to/pinned-tree --check
python3 scripts/generate_registry.py --baseline /path/to/pinned-tree --check
```

CI runs the same three commands after materialising the pinned commit. The
Phase 12 LIVE-only script dispositions are pinned overlaid data in
`scripts/portgen/common.py`. Omit `--check` only when intentionally regenerating;
never hand-edit generated files.

## Licensing

- Application code: **GPL-2.0-only** (`LICENSE`), derived from the GPL-2.0-only
  baseline project.
- Embedded firmware and chip-data tables remain under their vendor licences,
  reproduced verbatim in `assets/licenses/`; datasets and Windows helpers have their
  own provenance. See `docs/FIRMWARE.md`, `THIRD_PARTY_NOTICES.md`,
  `audit/firmware-manifest.csv` and `migration/data-assets.csv`.

## Contributing

Read `RUST_PORTING_PLAN.md` completely before changing anything, then see
`CONTRIBUTING.md`. Do not add AI-agent configuration directories or files to this
repository.

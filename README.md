# wifit3 (Rust port)

Native, single-binary Rust port of [`wifit3-termux`](https://github.com/OliverRhyme/wifit3-termux)
(baseline commit `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`, Python `0.9.0+termux.1`).
The target is one self-contained executable per platform — no Python, Node, plugin or
per-chip shared library at runtime — starting with Linux x86_64/ARM64 and Android
ARM64 (Termux).

> **Status: Phases 0–3 implemented; G2 hardware sign-off open.** The audit registers,
> embedded asset manifest, static driver registry, CLI contract, CI build matrix,
> Termux FD bridge and pure-Rust usbfs context exist and are verified by CI unit/
> fault-injection tests plus the Termux same-binary callback smoke. Phase 3 adds the
> domain model, 802.11 protocol parsers/builders and fingerprint rules in
> `wifit3-types`, `wifit3-crypto`, `wifit3-protocol` and `wifit3-fingerprint`
> (41 baseline sources ported, 415 workspace tests passing). **No USB adapter
> has been attached on Termux yet, so real Android permission-dialog/authorized-device/
> replug validation and gate G2 remain open. No driver is ported, no TUI rendering
> exists, and running `wifit3` without a flag prints
> `wifit3: TUI not implemented in Phase 1 skeleton` and exits 2.**

## What works now

| Command | Behaviour |
|---|---|
| `wifit3 --version` | prints `wifit3 0.9.0+termux.1` |
| `wifit3 --help` | stable help text with examples |
| `wifit3 --smoke` | headless self-test: SHA-256/length of every embedded asset, firmware and registry counts, OUI/WPS/password data, 18 headless TUI screen mounts, platform check, USB backend probe (`usbfs` on Linux/Android with hardware validation pending), and same-binary Termux callback FD handoff self-test on Unix; `smoke: PASS`, exit 0/1 |
| `wifit3 --list-usb` | **Termux only**: runs `termux-usb -l` (5 s timeout) and prints exposed USB paths; clear error on desktop, missing Termux:API or no devices |
| `wifit3 --termux-usb-callback <socket>` | hidden internal mode used by `termux-usb -r -E -e`: forwards `TERMUX_USB_FD` to the waiting parent over `AF_UNIX` `SCM_RIGHTS`; missing env prints the baseline diagnostic and exits 0 |
| `--quiet` / `--debug` / `--trace` | stderr log level (mutually exclusive) |
| no arguments | Phase 1 notice, exit 2 |

Embedded and verified by `--smoke`: 27-driver static catalogue (416 ID rows, 413
unique claims, 3 family resolvers, 5 zero-CD IDs, 8 setup keys; all `not-started`),
26 firmware blobs + 5 chip-data tables + 6 vendor licence texts (37 assets,
7,666,634 bytes), OUI vendor dataset (58,688 entries), WPS PIN DB (7 / 235 / 605),
default passwords (2,300 lines) and 46 UI art assets (170,030 bytes). Windows builds
also embed two `wdi-simple.exe` helpers; Linux/Android builds do not.

What is **not** included and cannot be embedded: Android's USB permission service,
the Termux:API app and `termux-usb` helper (install prerequisites), OS USB drivers,
and optional external tools such as Hashcat or Hashtopolis.

## Builds happen in GitHub Actions only

This repository is developed from a Termux device with **no local Rust toolchain**.
All compilation, formatting, clippy, unit tests, supply-chain checks and release
builds run in GitHub Actions (`.github/workflows/ci.yml`). The Termux device only
downloads prebuilt artifacts and runs smoke checks.

Targets in the current build matrix (private repo `rifanasad/wifit3-rs`):

| Artifact | Target | Notes |
|---|---|---|
| `wifit3-linux-x64` | `x86_64-unknown-linux-musl` | fully static, smoke-tested in CI with `env -i` (incl. bridge self-test) |
| `wifit3-linux-arm64` | `aarch64-unknown-linux-musl` | fully static, smoke-tested under QEMU in CI (incl. bridge self-test) |
| `wifit3-android-arm64` | `aarch64-linux-android` (API 24) | cross-compiled with the NDK clang linker; pure-Rust usbfs + FD bridge, no libusb; smoke-tested on Termux |

Windows and macOS builds are deferred to a later phase.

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
`termux-usb`). No root, no proot. Delete the downloaded artifact when finished; do not
commit binaries to the repository.

## Repository layout

```
Cargo.toml, rust-toolchain.toml, rustfmt.toml, deny.toml
src/main.rs                 CLI, logging, --smoke, --list-usb
crates/wifit3-*/            14 workspace crates (see docs/architecture.md)
assets/                     embedded firmware, chip-data, licences, UI, data, Windows helpers
audit/                      inventory CSVs, firmware manifest, risk register, ADR-0001..0005
migration/                  baseline snapshot, parity registers, schema/platform docs
docs/                       architecture, USB/Android, driver porting, release, drivers/*
work/driver-*/              per-driver progress ledgers
scripts/portgen/*.py        deterministic generators (stdlib Python, run in CI only)
.github/workflows/ci.yml    audit, fmt, clippy/tests, cargo-deny, 3-target build matrix
```

Key documents: `RUST_PORTING_PLAN.md` (primary technical specification),
`migration/BASELINE.md`, `audit/decisions/ADR-0001`–`ADR-0005`,
`docs/architecture.md`, `docs/USB-ANDROID.md`, `docs/DRIVER-PORTING.md`,
`docs/RELEASE.md`, `docs/GRADING.md`, `migration/schema-compatibility.md`,
`migration/platform-matrix.md`, `THIRD_PARTY_NOTICES.md`.

## Regenerating audit data and embedded assets

The generators reproduce committed outputs byte-for-byte from the pinned baseline
tree (obtain it with `git archive` of commit `64be4a3e…`):

```sh
python3 scripts/generate_audit.py    --baseline /path/to/pinned-tree --check
python3 scripts/generate_assets.py   --baseline /path/to/pinned-tree --check
python3 scripts/generate_registry.py --baseline /path/to/pinned-tree --check
```

CI runs the same three commands after materialising the pinned commit. Omit `--check`
only when intentionally regenerating; never hand-edit generated files.

## Licensing

- Application code: **GPL-2.0-only** (`LICENSE`), derived from the GPL-2.0-only
  baseline project.
- Embedded firmware and chip-data tables remain under their vendor licences,
  reproduced verbatim in `assets/licenses/`; datasets and Windows helpers have their
  own provenance. See `THIRD_PARTY_NOTICES.md`, `audit/firmware-manifest.csv` and
  `migration/data-assets.csv`.

## Contributing

Read `RUST_PORTING_PLAN.md` completely before changing anything, then see
`CONTRIBUTING.md`. Do not add AI-agent configuration directories or files to this
repository.

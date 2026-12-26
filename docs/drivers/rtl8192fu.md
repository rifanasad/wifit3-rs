# RTL8192FU (`rtl8192fu`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8192fu/`
- Upstream chip document: `src/wifit3/chips/rtl8192fu/RTL8192FU.md` (latest ISO date in doc: 2026-04-22)
- C source reference: mainline rtl8xxxu (8192f) @ `b9dbb4576bc8c69e87b4ca4caa2fb1c0db47d722` (v6.19.14)
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 10 |
| Package-local test `.py` files | 7 |
| Maintainer files (`scripts/chips/rtl8192fu/`) | 4 |
| Asset files (`assets/`) | 2 |
| Asset bytes | 33,251 |
| Test functions counted statically | 39 |
| Supported ID rows | 6 |
| Supported product labels | 6 |
| Supported grade in baseline matrix | A |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (6 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0bda` | `f192` | RTL8192FU | CF-826F |
| `0b05` | `18f1` | RTL8192FU | USB-N13 rev C1 |
| `7392` | `b722` | RTL8192FU | EW-7722UTn V3 |
| `0bda` | `318b` | RTL8192FU | RTL8192FU |
| `2357` | `0135` | RTL8192FU | TL-WN823N v2 |
| `2001` | `3328` | RTL8192FU | AN3U rev. A1 |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtl8192fufw.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- supported hardware section
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8192fu/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

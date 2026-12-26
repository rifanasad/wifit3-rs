# RTL8852AU (`rtl8852au`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8852au/`
- Upstream chip document: `src/wifit3/chips/rtl8852au/RTL8852AU.md` (latest ISO date in doc: 2026-12-23)
- C source reference: vendor RTL8852AU DKMS @ `f2ce66eda6277e5505d5914a8a08454440518702`
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 24 |
| Package-local test `.py` files | 21 |
| Maintainer files (`scripts/chips/rtl8852au/`) | 5 |
| Asset files (`assets/`) | 2 |
| Asset bytes | 1,960,763 |
| Test functions counted statically | 237 |
| Supported ID rows | 16 |
| Supported product labels | 1 |
| Supported grade in baseline matrix | A |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (16 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0411` | `0312` | RTL8852AU | — |
| `056e` | `4020` | RTL8852AU | — |
| `0b05` | `1997` | RTL8852AU | — |
| `0bda` | `8832` | RTL8852AU | — |
| `0bda` | `885a` | RTL8852AU | — |
| `0bda` | `885c` | RTL8852AU | — |
| `2001` | `3321` | RTL8852AU | — |
| `2001` | `3323` | RTL8852AU | — |
| `2001` | `332c` | RTL8852AU | — |
| `2357` | `013f` | RTL8852AU | Archer TX20U+ |
| `2357` | `0140` | RTL8852AU | — |
| `2357` | `0141` | RTL8852AU | — |
| `2c4e` | `0124` | RTL8852AU | — |
| `3625` | `010d` | RTL8852AU | — |
| `3625` | `010f` | RTL8852AU | — |
| `37ad` | `0102` | RTL8852AU | — |

ZeroCD IDs: `0bda:1a2b`

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtw8852a_fw-1.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- supported hardware section
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8852au/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

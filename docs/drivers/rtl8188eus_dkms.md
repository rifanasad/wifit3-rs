# RTL8188EUS (DKMS) (`rtl8188eus_dkms`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8188eus_dkms/`
- Upstream chip document: `src/wifit3/chips/rtl8188eus_dkms/RTL8188EUS_DKMS.md` (latest ISO date in doc: 2026-10-23)
- C source reference: aircrack-ng/rtl8188eus (DKMS) @ `af3bf004458f76b7aec33e9ba552cd382ed1f5c3`
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 26 |
| Package-local test `.py` files | 20 |
| Maintainer files (`scripts/chips/rtl8188eus_dkms/`) | 5 |
| Asset files (`assets/`) | 2 |
| Asset bytes | 17,377 |
| Test functions counted statically | 200 |
| Supported ID rows | 13 |
| Supported product labels | 13 |
| Supported grade in baseline matrix | A |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (13 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `2357` | `010c` | RTL8188EUS | TL-WN722N v2/v3 |
| `2357` | `0111` | RTL8188EUS | TL-WN727N v5.21 |
| `0bda` | `8179` | RTL8188EUS | TL-WN723N v2/3/4 |
| `0bda` | `0179` | RTL8188EUS | 8188EU |
| `07b8` | `8179` | RTL8188EUS | BGN Mini |
| `0df6` | `0076` | RTL8188EUS | N150 v2 |
| `2001` | `330f` | RTL8188EUS | DWA-125 rev.D1 |
| `2001` | `3310` | RTL8188EUS | DWA-123 rev.D1 |
| `2001` | `3311` | RTL8188EUS | GO-N150 rev.B1 |
| `2001` | `331b` | RTL8188EUS | DWA-121B1 |
| `056e` | `4008` | RTL8188EUS | WDC-150SU2M |
| `7392` | `b811` | RTL8188EUS | EW-7811UN v2 |
| `2c4e` | `0102` | RTL8188EUS | MW150US |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtl8188eufw.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- supported hardware section
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8188eus_dkms/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

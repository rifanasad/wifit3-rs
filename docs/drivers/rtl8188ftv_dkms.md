# RTL8188FTV (DKMS) (`rtl8188ftv_dkms`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8188ftv_dkms/`
- Upstream chip document: `src/wifit3/chips/rtl8188ftv_dkms/RTL8188FTV_DKMS.md` (latest ISO date in doc: 2026-11-02)
- C source reference: vendor RTL8188FTV DKMS @ `799fa0beacadce84bef6514d5948b454a8037c96` (v4.3.23.6_20964.20170110)
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 37 |
| Package-local test `.py` files | 24 |
| Maintainer files (`scripts/chips/rtl8188ftv_dkms/`) | 4 |
| Asset files (`assets/`) | 2 |
| Asset bytes | 23,135 |
| Test functions counted statically | 194 |
| Supported ID rows | 1 |
| Supported product labels | 1 |
| Supported grade in baseline matrix | B |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (1 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0bda` | `f179` | RTL8188FTV | 8188FTV |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtl8188fufw.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- supported hardware section
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8188ftv_dkms/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

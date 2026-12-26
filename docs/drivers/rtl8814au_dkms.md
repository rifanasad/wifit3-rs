# RTL8814AU (DKMS) (`rtl8814au_dkms`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8814au_dkms/`
- Upstream chip document: `src/wifit3/chips/rtl8814au_dkms/RTL8814AU_DKMS.md` (latest ISO date in doc: 2026-07-10)
- C source reference: vendor RTL8814AU DKMS @ `b1866ce2b857a8dfe2e147e19eb8eca0a842ce18` (v5.8.5.1)
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 28 |
| Package-local test `.py` files | 17 |
| Maintainer files (`scripts/chips/rtl8814au_dkms/`) | 14 |
| Asset files (`assets/`) | 2 |
| Asset bytes | 70,435 |
| Test functions counted statically | 130 |
| Supported ID rows | 14 |
| Supported product labels | 14 |
| Supported grade in baseline matrix | D |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (14 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0bda` | `8813` | RTL8814AU | AWUS1900 |
| `056e` | `400b` | RTL8814AU | WDC-1300SU2 |
| `056e` | `400d` | RTL8814AU | WDC-1300SU3 |
| `0846` | `9054` | RTL8814AU | A7000 |
| `0b05` | `1817` | RTL8814AU | USB-AC68 |
| `0b05` | `1852` | RTL8814AU | USB-AC68 |
| `0b05` | `1853` | RTL8814AU | USB-AC68 |
| `0e66` | `0026` | RTL8814AU | HW17ACU |
| `2001` | `331a` | RTL8814AU | DWA-192 |
| `20f4` | `809a` | RTL8814AU | TEW-809UB |
| `20f4` | `809b` | RTL8814AU | TEW-809UB |
| `2357` | `0106` | RTL8814AU | Archer T9UH |
| `7392` | `a834` | RTL8814AU | EW-7833UAC |
| `7392` | `a833` | RTL8814AU | EW-7833UAC |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtl8814au_fw.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- Baseline grade D: RX fails on tested card per docs/SUPPORTED-HARDWARE.md.
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8814au_dkms/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

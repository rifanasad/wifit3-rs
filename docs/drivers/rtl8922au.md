# RTL8922AU (`rtl8922au`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8922au/`
- Upstream chip document: `src/wifit3/chips/rtl8922au/RTL8922AU.md` (latest ISO date in doc: 2026-09-16)
- C source reference: rtw89 RTL8922AU
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 14 |
| Package-local test `.py` files | 8 |
| Maintainer files (`scripts/chips/rtl8922au/`) | 11 |
| Asset files (`assets/`) | 2 |
| Asset bytes | 1,851,341 |
| Test functions counted statically | 34 |
| Supported ID rows | 19 |
| Supported product labels | 18 |
| Supported grade in baseline matrix | A |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (19 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0411` | `03ef` | RTL8922AU | 03EF |
| `0502` | `76d7` | RTL8922AU | Wave D7 |
| `056e` | `4025` | RTL8922AU | WDC-BE28TU3-B |
| `056e` | `4026` | RTL8922AU | Generic |
| `057c` | `8701` | RTL8922AU | FRITZ!WLAN AC860 |
| `0b05` | `1bcf` | RTL8922AU | USB-BE92 (ROG) |
| `0b05` | `1bd2` | RTL8922AU | USB-BE92 Nano |
| `0b05` | `1d84` | RTL8922AU | USB-BE93 Mini |
| `0bda` | `8912` | RTL8912AU | EP-BE1703S; BE6500 |
| `0db0` | `da0e` | RTL8922AU | RTL8922AU |
| `2001` | `332b` | RTL8922AU | AE65U |
| `2c4e` | `0125` | RTL8922AU | RTL8922AU |
| `2357` | `0152` | RTL8922AU | TL-7DN9200 |
| `3625` | `010a` | RTL8922AU | Archer TBE400UH |
| `37ad` | `0100` | RTL8922AU | — |
| `37ad` | `0101` | RTL8922AU | — |
| `7392` | `3822` | RTL8922AU | RTL8922AU |
| `7392` | `4822` | RTL8922AU | RTL8922AU |
| `7392` | `5822` | RTL8922AU | RTL8922AU |

ZeroCD IDs: `0bda:1a2b`

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtw8922a_fw-4.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- supported hardware section
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8922au/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

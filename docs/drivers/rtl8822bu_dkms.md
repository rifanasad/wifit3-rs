# RTL8822BU (DKMS) (`rtl8822bu_dkms`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8822bu_dkms/`
- Upstream chip document: `src/wifit3/chips/rtl8822bu_dkms/RTL8822BU_DKMS.md` (latest ISO date in doc: 2026-12-12)
- C source reference: vendor RTL8822BU DKMS
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 30 |
| Package-local test `.py` files | 13 |
| Maintainer files (`scripts/chips/rtl8822bu_dkms/`) | 2 |
| Asset files (`assets/`) | 2 |
| Asset bytes | 163,355 |
| Test functions counted statically | 139 |
| Supported ID rows | 36 |
| Supported product labels | 36 |
| Supported grade in baseline matrix | A |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (36 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `2357` | `0138` | RTL8822BU | Archer T3U Plus |
| `2357` | `012d` | RTL8822BU | Archer T3U |
| `2357` | `0115` | RTL8822BU | Archer T4U v3 |
| `2357` | `012e` | RTL8822BU | Archer T3U Nano |
| `2357` | `0116` | RTL8822BU | RTL8822BU |
| `2357` | `0117` | RTL8822BU | RTL8822BU |
| `0bda` | `b812` | RTL8822BU | RTL8822BU |
| `0bda` | `b82c` | RTL8822BU | RTL8822BU |
| `0bda` | `b81a` | RTL8822BU | RTL8822BU |
| `0b05` | `1841` | RTL8822BU | USB-AC55 B1 |
| `0b05` | `184c` | RTL8822BU | USB-AC53 Nano |
| `0b05` | `19aa` | RTL8822BU | USB-AC58-A1 |
| `2001` | `331e` | RTL8822BU | DWA-181 |
| `2001` | `331c` | RTL8822BU | DWA-182 D1 |
| `13b1` | `0043` | RTL8822BU | WUSB6400M |
| `13b1` | `0045` | RTL8822BU | WUSB6300 v2 |
| `0846` | `9055` | RTL8822BU | A6150 |
| `7392` | `b822` | RTL8822BU | EW-7822ULC |
| `7392` | `c822` | RTL8822BU | EW-7822UTC |
| `7392` | `d822` | RTL8822BU | RTL8822BU |
| `7392` | `e822` | RTL8822BU | RTL8822BU |
| `7392` | `f822` | RTL8822BU | EW-7822UAD |
| `2c4e` | `0107` | RTL8822BU | MA30H |
| `2c4e` | `010a` | RTL8822BU | MA30N |
| `0411` | `03d1` | RTL8822BU | WI-U2-866DM |
| `0411` | `03d0` | RTL8822BU | WI-U3-866DHP |
| `04ca` | `8602` | RTL8822BU | WN8602L |
| `056e` | `4011` | RTL8822BU | WDB-867DU3S |
| `0b05` | `1870` | RTL8822BU | 8822BU-1870 |
| `0b05` | `1874` | RTL8822BU | 8822BU-1874 |
| `0bda` | `2102` | RTL8822BU | 433Mbps |
| `0e66` | `0025` | RTL8822BU | HW12ACU |
| `2001` | `331f` | RTL8822BU | DWA-183 D |
| `2001` | `3322` | RTL8822BU | DWA-T185 rev.A1 |
| `20f4` | `805a` | RTL8822BU | TEW-805UBH |
| `20f4` | `808a` | RTL8822BU | TEW-808UBM |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtl8822bu_fw.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- Product identity ambiguity for 2357:0115 (docs/planning/BUGS.md).
- Plan audit note: supported hardware section; product identity ambiguity.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8822bu_dkms/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

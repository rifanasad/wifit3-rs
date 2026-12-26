# MT76x0U / MT7610U (`mt76x0u`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: MediaTek
- Source package: `src/wifit3/chips/mt76x0u/`
- Upstream chip document: `src/wifit3/chips/mt76x0u/MT76X0U.md` (latest ISO date in doc: 2026-12-05)
- C source reference: linux mt76 (mt76x0u) (v6.18)
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 17 |
| Package-local test `.py` files | 20 |
| Maintainer files (`scripts/chips/mt76x0u/`) | 7 |
| Asset files (`assets/`) | 3 |
| Asset bytes | 161,529 |
| Test functions counted statically | 173 |
| Supported ID rows | 25 |
| Supported product labels | 28 |
| Supported grade in baseline matrix | A |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (25 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `148f` | `7610` | MT7610U | MT7610U |
| `13b1` | `003e` | MT7610U | AE6000 |
| `0e8d` | `7610` | MT7610U | AWUS036ACHM; PAU0B; BL-WDN600 |
| `7392` | `a711` | MT7610U | EW-7711MAC |
| `7392` | `b711` | MT7610U | EW-7722UAC; WDC-433SU2M |
| `148f` | `761a` | MT7610U | Archer T2U |
| `148f` | `760a` | MT7610U | MT7610U |
| `0b05` | `17d1` | MT7610U | USB-AC51 |
| `0b05` | `17db` | MT7610U | USB-AC50 |
| `0df6` | `0075` | MT7610U | WLA-3100 |
| `2019` | `ab31` | MT7610U | GW-450D |
| `2001` | `3d02` | MT7610U | DWA-171 rev.B |
| `0586` | `3425` | MT7610U | NWD6505 |
| `07b8` | `7610` | MT7610U | AU7212 |
| `04bb` | `0951` | MT7610U | WN-AC433UK |
| `057c` | `8502` | MT7610U | FRITZ!WLAN AC430 |
| `293c` | `5702` | MT7610U | KXW02AAA |
| `20f4` | `806b` | MT7610U | TEW-806UBH |
| `7392` | `c711` | MT7610U | Stick |
| `0df6` | `0079` | MT7610U | WL3001 |
| `2357` | `0123` | MT7610U | Archer T2UHP |
| `2357` | `010b` | MT7610U | Archer T2UHP |
| `2357` | `0105` | MT7610U | Archer T1U |
| `0e8d` | `7630` | MT7630U | M76USB |
| `0e8d` | `7650` | MT7650U | Archer T2U v2 |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: mt7610e.bin, mt7610u.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- supported hardware section
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-mt76x0u/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

# MT76x2U / MT7612U (`mt76x2u`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: MediaTek
- Source package: `src/wifit3/chips/mt76x2u/`
- Upstream chip document: `src/wifit3/chips/mt76x2u/MT76X2U.md` (latest ISO date in doc: 2026-07-08)
- C source reference: linux mt76 (mt76x2u) (v6.18)
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 15 |
| Package-local test `.py` files | 19 |
| Maintainer files (`scripts/chips/mt76x2u/`) | 5 |
| Asset files (`assets/`) | 3 |
| Asset bytes | 110,358 |
| Test functions counted statically | 214 |
| Supported ID rows | 16 |
| Supported product labels | 16 |
| Supported grade in baseline matrix | A |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (16 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0b05` | `1833` | MT7612U | USB-AC54 |
| `0b05` | `17eb` | MT7612U | USB-AC55 |
| `0b05` | `180b` | MT7612U | USB-N53 B1 |
| `0e8d` | `7612` | MT7612U | AWUS036ACM; EP-AC1605 |
| `057c` | `8503` | MT7612U | FRITZ!WLAN AC860 |
| `7392` | `b711` | MT7612U | EW-7722UAC; WDC-433SU2M |
| `0e8d` | `7632` | MT7662U | — |
| `0471` | `2126` | MT7612U | WN4516R |
| `0471` | `7600` | MT7612U | WN4519R |
| `2c4e` | `0103` | MT7612U | UD13 |
| `0846` | `9014` | MT7632U | WNDA3100v3 |
| `0846` | `9053` | MT7612U | A6210 |
| `045e` | `02e6` | MT7612U | Xbox1 Adapter-e6 |
| `045e` | `02fe` | MT7612U | Xbox1 Adapter-fe |
| `2357` | `0137` | MT7612U | TL-WDN6200 |
| `043e` | `3107` | MT7612U | — |

ZeroCD IDs: `0bda:1a2b`, `0e8d:2870`

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: mt7662.bin, mt7662_rom_patch.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- Intermittent LOAD_CR timeout during bring-up (docs/planning/BUGS.md).
- Plan audit note: supported hardware section; intermittent LOAD_CR known issue.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-mt76x2u/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

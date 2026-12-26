# RTL8812AU (DKMS) (`rtl8812au_dkms`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8812au_dkms/`
- Upstream chip document: `src/wifit3/chips/rtl8812au_dkms/RTL8812AU_DKMS.md` (latest ISO date in doc: 2026-06-28)
- C source reference: vendor RTL8812AU DKMS
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 20 |
| Package-local test `.py` files | 6 |
| Maintainer files (`scripts/chips/rtl8812au_dkms/`) | 7 |
| Asset files (`assets/`) | 2 |
| Asset bytes | 29,145 |
| Test functions counted statically | 92 |
| Supported ID rows | 34 |
| Supported product labels | 33 |
| Supported grade in baseline matrix | A |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (34 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0bda` | `8812` | RTL8812AU | AWUS036AC/H |
| `0bda` | `881a` | RTL8812AU | — |
| `0bda` | `881b` | RTL8812AU | RTL8812AU |
| `0bda` | `881c` | RTL8812AU | RTL8812AU |
| `0409` | `0408` | RTL8812AU | AtermWL900U |
| `0411` | `025d` | RTL8812AU | WI-U3-866D |
| `04bb` | `0952` | RTL8812AU | WN-AC867U |
| `050d` | `1106` | RTL8812AU | F9L1106v1 |
| `050d` | `1109` | RTL8812AU | F9L1109v1 |
| `0586` | `3426` | RTL8812AU | NWD6605 |
| `0789` | `016e` | RTL8812AU | AC866 |
| `07b8` | `8812` | RTL8812AU | 802.11ac |
| `0846` | `9051` | RTL8812AU | A6200 v2 |
| `0b05` | `17d2` | RTL8812AU | USB-AC56 |
| `0df6` | `0074` | RTL8812AU | AC1200 |
| `0e66` | `0022` | RTL8812AU | HD65U-22 |
| `1058` | `0632` | RTL8812AU | MyNet |
| `13b1` | `003f` | RTL8812AU | WUSB6300 |
| `148f` | `9097` | RTL8812AU | ACA1 |
| `1740` | `0100` | RTL8812AU | EUB1200AC |
| `2001` | `330e` | RTL8812AU | DWA-183 |
| `2001` | `3313` | RTL8812AU | DWA-182 rev.B |
| `2001` | `3315` | RTL8812AU | DWA-182 |
| `2001` | `3316` | RTL8812AU | AC1200 |
| `2019` | `ab30` | RTL8812AU | GW-900D |
| `20f4` | `805b` | RTL8812AU | TEW-805UB |
| `2357` | `0101` | RTL8812AU | Archer T4U |
| `2357` | `0103` | RTL8812AU | Archer T4UH |
| `2357` | `010d` | RTL8812AU | Archer T4U v2 |
| `2357` | `010e` | RTL8812AU | Archer T4UH v2 |
| `2357` | `010f` | RTL8812AU | Archer T4UHP |
| `2357` | `0122` | RTL8812AU | Archer T4UHP v2 |
| `2604` | `0012` | RTL8812AU | U12 |
| `7392` | `a822` | RTL8812AU | EW-7822UAC |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtl8812au_fw.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- supported hardware section
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8812au_dkms/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

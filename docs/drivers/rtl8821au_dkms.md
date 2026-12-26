# RTL8821AU (DKMS) (`rtl8821au_dkms`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8821au_dkms/`
- Upstream chip document: `src/wifit3/chips/rtl8821au_dkms/RTL8821AU_DKMS.md` (latest ISO date in doc: 2026-07-11)
- C source reference: vendor RTL8821AU DKMS
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 23 |
| Package-local test `.py` files | 14 |
| Maintainer files (`scripts/chips/rtl8821au_dkms/`) | 7 |
| Asset files (`assets/`) | 2 |
| Asset bytes | 32,995 |
| Test functions counted statically | 162 |
| Supported ID rows | 26 |
| Supported product labels | 26 |
| Supported grade in baseline matrix | A |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (26 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0bda` | `0811` | RTL8821AU | AWUS036ACS |
| `0bda` | `0821` | RTL8821AU | RTL8821AU |
| `0bda` | `8822` | RTL8821AU | RTL8821AU |
| `0bda` | `a811` | RTL8821AU | RTL8821AU |
| `0bda` | `0820` | RTL8821AU | RTL8821AU |
| `0bda` | `0823` | RTL8821AU | RTL8821AU |
| `0411` | `0242` | RTL8821AU | WI-U2-433DM |
| `0411` | `029b` | RTL8821AU | WI-U2-433DHP |
| `04bb` | `0953` | RTL8821AU | WN-AC867U |
| `056e` | `4007` | RTL8821AU | WDC-433DU2HBK |
| `056e` | `400e` | RTL8821AU | WDC-433SU2M2 |
| `056e` | `400f` | RTL8821AU | WDB-433SU2M2 |
| `056e` | `4010` | RTL8821AU | LD-USB20 |
| `0846` | `9052` | RTL8821AU | A6100 |
| `0e66` | `0023` | RTL8821AU | HD65U-23 |
| `2001` | `3314` | RTL8821AU | DWA-171 rev.A1 |
| `2001` | `3318` | RTL8821AU | DWA-172 |
| `2019` | `ab32` | RTL8821AU | GW-450S |
| `2357` | `011e` | RTL8821AU | Archer T2U Nano |
| `2357` | `011f` | RTL8821AU | Archer T2U v3 |
| `2357` | `0120` | RTL8821AU | Archer T2U+ |
| `3823` | `6249` | RTL8821AU | OBiWiFi |
| `7392` | `a811` | RTL8821AU | EW-7811UTC |
| `7392` | `a812` | RTL8821AU | EW-7811UTC/AC |
| `7392` | `a813` | RTL8821AU | EW-7811UAC |
| `7392` | `b611` | RTL8821AU | EW-7811UCB |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtl8821au_fw.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- Only presently documented Android-tested adapter family (2357:0120); do not generalise to all ROMs.
- Plan audit note: documented Android tested adapter family; test matrix still narrow.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`only presently documented Android-tested chipset; other ROMs still require proof` — see `work/driver-rtl8821au_dkms/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

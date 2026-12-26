# RTL8821CU (DKMS) (`rtl8821cu_dkms`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8821cu_dkms/`
- Upstream chip document: `src/wifit3/chips/rtl8821cu_dkms/RTL8821CU_DKMS.md` (latest ISO date in doc: 2026-12-04)
- C source reference: vendor RTL8821CU DKMS
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 28 |
| Package-local test `.py` files | 13 |
| Maintainer files (`scripts/chips/rtl8821cu_dkms/`) | 3 |
| Asset files (`assets/`) | 2 |
| Asset bytes | 141,099 |
| Test functions counted statically | 121 |
| Supported ID rows | 15 |
| Supported product labels | 14 |
| Supported grade in baseline matrix | A |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (15 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0bda` | `c820` | RTL8821CU | — |
| `0bda` | `b82b` | RTL8821CU | RTL8821CU |
| `0bda` | `b820` | RTL8821CU | RTL8821CU |
| `0bda` | `c821` | RTL8821CU | RTL8821CU |
| `0bda` | `c82a` | RTL8821CU | RTL8821CU |
| `0bda` | `c82b` | RTL8821CU | RTL8821CU |
| `0bda` | `c811` | RTL8821CU | MU6H v1.0 |
| `0bda` | `8811` | RTL8821CU | RTL8821CU |
| `0bda` | `2006` | RTL8821CU | A650UA v3 |
| `0bda` | `8731` | RTL8821CU | RTL8821CU |
| `0bda` | `c80c` | RTL8821CU | RTL8821CU |
| `7392` | `c811` | RTL8821CU | 8811CU |
| `7392` | `d811` | RTL8821CU | 8811CU |
| `2001` | `331d` | RTL8821CU | DWA-171C |
| `2c4e` | `0105` | RTL8821CU | MU6H v1.3 |

ZeroCD IDs: `0bda:1a2b`

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtl8821cu_fw_nic.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- Silicon MAC not reported (docs/planning/BUGS.md).
- Plan audit note: supported hardware section; silicon MAC known issue.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8821cu_dkms/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

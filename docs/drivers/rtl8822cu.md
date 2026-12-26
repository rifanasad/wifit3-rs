# RTL8822CU (`rtl8822cu`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8822cu/`
- Upstream chip document: `src/wifit3/chips/rtl8822cu/RTL8822CU.md` (latest ISO date in doc: 2026-09-16)
- C source reference: libc0607/rtl88x2cu-20230728 @ `132c1e32b93c` (branch head 2026-04-13)
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 23 |
| Package-local test `.py` files | 18 |
| Maintainer files (`scripts/chips/rtl8822cu/`) | 5 |
| Asset files (`assets/`) | 7 |
| Asset bytes | 573,051 |
| Test functions counted statically | 258 |
| Supported ID rows | 7 |
| Supported product labels | 5 |
| Supported grade in baseline matrix | A |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (7 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0bda` | `c82c` | RTL8822CU | — |
| `0bda` | `c82e` | RTL8822CU | RTL8822CU |
| `0bda` | `c812` | RTL8822CU | RTL8822CU |
| `0bda` | `d820` | RTL8822CU | RTL8822CU |
| `0bda` | `d82b` | RTL8822CU | RTL8822CU |
| `2357` | `0137` | RTL8822CU | — |
| `2001` | `3329` | RTL8822CU | AC13U rev. A1 |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtl8822c_agc.bin, rtl8822c_bb.bin, rtl8822c_cal_init.bin, rtl8822c_fw_nic.bin, rtl8822c_rf_a.bin, rtl8822c_rf_b.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- supported hardware section
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8822cu/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

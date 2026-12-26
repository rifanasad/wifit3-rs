# RTL8192EU (`rtl8192eu`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8192eu/`
- Upstream chip document: `src/wifit3/chips/rtl8192eu/RTL8192EU.md` (latest ISO date in doc: 2026-11-20)
- C source reference: mainline rtl8xxxu (8192e) (v6.19.14)
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 10 |
| Package-local test `.py` files | 7 |
| Maintainer files (`scripts/chips/rtl8192eu/`) | 6 |
| Asset files (`assets/`) | 2 |
| Asset bytes | 34,401 |
| Test functions counted statically | 26 |
| Supported ID rows | 7 |
| Supported product labels | 7 |
| Supported grade in baseline matrix | B |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (7 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0bda` | `818b` | RTL8192EU | RTL8192EU |
| `2357` | `0108` | RTL8192EU | TL-WN822N v4 |
| `2001` | `3319` | RTL8192EU | DWA-131 |
| `2357` | `0109` | RTL8192EU | TL-WN823N v2/v3 |
| `2357` | `0107` | RTL8192EU | TL-WN821N v5/v6 |
| `2019` | `ab33` | RTL8192EU | RTL8192EU |
| `0bda` | `818c` | RTL8192EU | RTL8192EU |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtl8192eu_nic.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- supported hardware section
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8192eu/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

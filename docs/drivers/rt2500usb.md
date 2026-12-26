# RT2500USB (`rt2500usb`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Ralink
- Source package: `src/wifit3/chips/rt2500usb/`
- Upstream chip document: `src/wifit3/chips/rt2500usb/RT2500USB.md` (latest ISO date in doc: 2026-12-10)
- C source reference: linux rt2x00 (rt2500usb) (v6.18)
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 10 |
| Package-local test `.py` files | 5 |
| Maintainer files (`scripts/chips/rt2500usb/`) | 2 |
| Asset files (`assets/`) | 0 |
| Asset bytes | 0 |
| Test functions counted statically | 89 |
| Supported ID rows | 29 |
| Supported product labels | 28 |
| Supported grade in baseline matrix | C |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (29 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0b05` | `1706` | RT2570 | WL-167g |
| `0b05` | `1707` | RT2570 | WL-167g |
| `050d` | `7050` | RT2570 | F5D7050 |
| `13b1` | `000d` | RT2570 | WUSB54G v4 |
| `13b1` | `0011` | RT2570 | WUSB54GP v4 |
| `13b1` | `001a` | RT2570 | HU200TS |
| `14b2` | `3c02` | RT2570 | C54RUv2 |
| `2001` | `3c00` | RT2570 | DWL-G122 rev.B1 |
| `1044` | `8001` | RT2570 | GN-54G |
| `1044` | `8007` | RT2570 | GN-WBKG |
| `06f8` | `e000` | RT2570 | HWGUSB2-54 |
| `0411` | `005e` | RT2570 | WLI-U2-KG54-YB |
| `0411` | `0066` | RT2570 | WLI-U2-KG54 |
| `0411` | `0067` | RT2570 | WLI-U2-KG54-AI |
| `0411` | `008b` | RT2570 | Nintendo Wi-Fi |
| `0411` | `0097` | RT2570 | WLI-U2-KG54-BB |
| `0db0` | `6861` | RT2570 | MS-6861 |
| `0db0` | `6865` | RT2570 | MS-6865 |
| `0db0` | `6869` | RT2570 | MS-6869 |
| `148f` | `1706` | RT2500USB | — |
| `148f` | `2570` | RT2570 | RT2570 |
| `148f` | `9020` | RT2570 | RT2570 |
| `079b` | `004b` | RT2570 | WiFi 11g |
| `0681` | `3c06` | RT2570 | 54G |
| `114b` | `0110` | RT2570 | UB801R |
| `0769` | `11f3` | RT2570 | RT2570 |
| `0eb0` | `9020` | RT2570 | NV-902W |
| `0f88` | `3012` | RT2570 | RT2570 |
| `5a57` | `0260` | RT2570 | ZWX-G261 |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: none.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- supported hardware section
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rt2500usb/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

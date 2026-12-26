# RTL8192CU (`rtl8192cu`)

Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).

## Baseline identity

- Family: Realtek
- Source package: `src/wifit3/chips/rtl8192cu/`
- Upstream chip document: `src/wifit3/chips/rtl8192cu/RTL8192CU.md` (latest ISO date in doc: not-recorded)
- C source reference: linux-stable rtlwifi (rtl8192cu) @ `f717995cb7dcd8998ab15516b8006aea09cfde0d` (v6.12.107)
- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).
- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).

## Inventory (pinned commit)

| Metric | Value |
|---|---:|
| Python source files | 22 |
| Package-local test `.py` files | 7 |
| Maintainer files (`scripts/chips/rtl8192cu/`) | 1 |
| Asset files (`assets/`) | 4 |
| Asset bytes | 50,463 |
| Test functions counted statically | 76 |
| Supported ID rows | 72 |
| Supported product labels | 71 |
| Supported grade in baseline matrix | not graded (matrix row has no rollup grade) |

Counts are inventory signals, not a measure of complexity or proof of coverage.

## Supported IDs (72 rows)

| VID | PID | Chipset | Catalog products |
|---|---|---|---|
| `0bda` | `8191` | RTL8192CU | RTL8192CU |
| `0bda` | `018a` | RTL8188CTV | RTL8188CTV |
| `0bda` | `8170` | RTL8188CE-VAU | RTL8188CE-VAU |
| `0bda` | `8176` | RTL8188CU | RTL8188CU |
| `0bda` | `8177` | RTL8188CU | RTL8188CU |
| `0bda` | `817a` | RTL8188CU | RTL8188CU |
| `0bda` | `817b` | RTL8188CU | — |
| `0bda` | `817d` | RTL8188RU | RTL8188RU |
| `0bda` | `817e` | RTL8188CE-VAU | RTL8188CE-VAU |
| `0bda` | `817f` | RTL8188RU | AWUS036NHR |
| `0bda` | `818a` | RTL8188CUS-VL | RTL8188CUS-VL |
| `0bda` | `819a` | RTL8188CU | RTL8188CU |
| `0bda` | `8754` | RTL8188CU | RTL8188CU |
| `0bda` | `8178` | RTL8192CU | RTL8192CU |
| `0bda` | `817c` | RTL8192CE-VAU | RTL8192CE-VAU |
| `050d` | `1102` | RTL8188CU | F7D1102 |
| `050d` | `11f2` | RTL8188CU | IWL 2000 |
| `06f8` | `e033` | RTL8188CU | HWNUp-150 |
| `07b8` | `8189` | RTL8188CU | RTL8188CU |
| `0846` | `9041` | RTL8188CU | WNA1000M |
| `0846` | `9043` | RTL8188CU | WNA1000Mv2 |
| `0b05` | `17ba` | RTL8188CU | USB-N10 Nano |
| `0bda` | `5088` | RTL8188CU | RTL8188CU |
| `0df6` | `0052` | RTL8188CU | RTL8188CU |
| `0df6` | `005c` | RTL8188CU | RTL8188CU |
| `0df6` | `0070` | RTL8188CU | 150N |
| `0df6` | `0077` | RTL8188CU | WLA-2100 v2 |
| `0eb0` | `9071` | RTL8188CU | RTL8188CU |
| `4856` | `0091` | RTL8188CU | RTL8188CU |
| `103c` | `1629` | RTL8188CUS | RTL8188CE (HP) |
| `13d3` | `3357` | RTL8188CU | RTL8188CU |
| `2001` | `3308` | RTL8188CU | DWA-121 rev A1 |
| `2019` | `4902` | RTL8188CU | RTL8188CU |
| `2019` | `ab2a` | RTL8188CU | GW-USNano2 |
| `2019` | `ab2e` | RTL8188CU | RTL8188CU |
| `2019` | `ed17` | RTL8188CU | GW-USWExtreme |
| `20f4` | `648b` | RTL8188CU | TEW-648UBM |
| `7392` | `7811` | RTL8188CU | EW-7811Un |
| `13d3` | `3358` | RTL8188CE-VAU | RTL8188CE-VAU |
| `13d3` | `3359` | RTL8188CE-VAU | RTL8188CE-VAU |
| `4855` | `0090` | RTL8188CU | RTL8188CU |
| `4855` | `0091` | RTL8188CU | RTL8188CU |
| `9846` | `9041` | RTL8188CU | RTL8188CU |
| `0bda` | `317f` | RTL8188RU | RTL8188RU |
| `04f2` | `aff7` | RTL8188CUS | RTL8188CUS |
| `04f2` | `aff9` | RTL8188CUS | RTL8188CUS |
| `04f2` | `affa` | RTL8188CUS | RTL8188CUS |
| `0846` | `9042` | RTL8188CUS | N150MA |
| `04f2` | `aff8` | RTL8188CUS | RTL8188CUS |
| `04f2` | `affb` | RTL8188CUS | RTL8188CUS |
| `04f2` | `affc` | RTL8188CUS | RTL8188CUS |
| `2019` | `1201` | RTL8188CUS | RTL8188CUS |
| `050d` | `1004` | RTL8192CU | Surf N300 |
| `050d` | `2102` | RTL8192CU | RTL8192CU |
| `050d` | `2103` | RTL8192CU | F7D2102 |
| `0586` | `341f` | RTL8192CU | NWD2205 |
| `07aa` | `0056` | RTL8192CU | RTL8192CU |
| `07b8` | `8178` | RTL8192CU | RTL8192CU |
| `0846` | `9021` | RTL8192CU | WNA3100M |
| `0846` | `f001` | RTL8192CU | N300MA |
| `0b05` | `17ab` | RTL8192CU | USB-N13 rev B1 |
| `0bda` | `8186` | RTL8192CE-VAU | RTL8192CE-VAU |
| `0df6` | `0061` | RTL8192CU | WLA-4001 |
| `0e66` | `0019` | RTL8192CU | HWDN3 |
| `2001` | `3307` | RTL8192CU | RTL8192CU |
| `2001` | `3309` | RTL8192CU | DWA-135 |
| `2001` | `330a` | RTL8192CU | DWA-132/133 |
| `2001` | `330d` | RTL8192CU | DWA-131 |
| `2019` | `ab2b` | RTL8192CU | GW-USEco300 |
| `20f4` | `624d` | RTL8192CU | TEW-624UB rev D1 |
| `2357` | `0100` | RTL8192CU | TL-WN8200ND |
| `7392` | `7822` | RTL8192CU | EW-7722UTn v2 |

ZeroCD IDs: none

Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.

## Firmware and assets

- Embedded assets associated with this package: rtl8192cufw_A.bin, rtl8192cufw_B.bin, rtl8192cufw_TMSC.bin.
- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.

## Known deviations and limitations (Phase 0 snapshot)

- Most capabilities ungraded in docs/SUPPORTED-HARDWARE.md.
- Plan audit note: supported hardware section.
- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.

## Port gate

`source/C path audit + replay + hardware` — see `work/driver-rtl8192cu/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.

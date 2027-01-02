# Firmware and chip-data provenance

The application code is licensed **GPL-2.0-only**, but the 26 firmware blobs and 5
RTL8822C chip-data tables embedded in the Rust binary are **not GPL**. Each is a
vendor binary or data table loaded by the driver silicons at bring-up, redistributed
here *verbatim* under its own manufacturer's licence, mirroring the baseline
`wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` and upstream
[`linux-firmware`](https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git)
(`WHENCE` manifest conventions). None of these blobs is a derivative of the GPLv2
driver code; they pass through untouched.

The machine-readable source of truth is `audit/firmware-manifest.csv` (generated,
never hand-edited): 31 rows = 26 `firmware` + 5 `chip-data`, total 7,665,694 bytes,
all `embedded_linux_android=yes`; the 6 accompanying licence texts bring the
embedded firmware/chip-data/licence set to 37 assets, 7,666,634 bytes. Full SHA-256
values, source paths and consumer lists are in that CSV; `wifit3 --smoke` checks every
embedded asset's length and SHA-256 against the generated manifest.

> Baseline-derived provenance: verification notes (cold-boot pcap diffs, vendor C
> array hashes, `linux-firmware` comparisons) are recorded in the upstream baseline
> `docs/FIRMWARE.md` and per-chip `CHIPS/*.md` documents and are carried over as
> historical provenance evidence, not as Rust bring-up results. The canonical set
> is fixed by the Phase 13.1 decision below (option C, hybrid per driver family).

## Firmware blobs (26 logical entries)

| Blob (embedded as `fw:<name>`) | Chip(s) / consumers | Size (B) | SHA-256 (prefix) | Redistribution licence |
|---|---|---|---:|---|---|
| `WIFI_MT7925_PATCH_MCU_1_1_hdr.bin` | `mt7925au` | 197,792 | `8b68c73d375c…` | MediaTek (`LICENCE.mediatek`) |
| `WIFI_RAM_CODE_MT7925_1_1.bin` | `mt7925au` | 1,246,968 | `f156ca1008bc…` | MediaTek (`LICENCE.mediatek`) |
| `WIFI_MT7961_patch_mcu_1_2_hdr.bin` | `mt7921au` | 92,192 | `1cf118a88b13…` | MediaTek (`LICENCE.mediatek`) |
| `WIFI_RAM_CODE_MT7961_1.bin` | `mt7921au` | 791,588 | `b42237d20b13…` | MediaTek (`LICENCE.mediatek`) |
| `htc_9271-1.4.0.fw` | `ar9271_v2` | 51,008 | `f6bc57e560d4…` | Atheros (`LICENCE.atheros_firmware`) |
| `mt7601u.bin` | `mt7601u` | 45,412 | `4511b1d840e2…` | Ralink/MediaTek (`LICENCE.ralink_a_mediatek_company_firmware`) |
| `mt7610e.bin` | `mt76x0u` | 80,680 | `538d08c08f8f…` | MediaTek (`LICENCE.mediatek`) |
| `mt7610u.bin` | `mt76x0u` | 80,288 | `5a4268e9021b…` | MediaTek (`LICENCE.mediatek`) |
| `mt7662.bin` | `mt76x2u` | 81,908 | `f7e52492f580…` | Ralink/MediaTek (`LICENCE.ralink_a_mediatek_company_firmware`) |
| `mt7662_rom_patch.bin` | `mt76x2u` | 26,350 | `6f0e871268f6…` | Ralink/MediaTek (`LICENCE.ralink_a_mediatek_company_firmware`) |
| `rt2870.bin` | `rt2870`, `rt3070`, `rt3572`, `rt5370`, `rt5372`, `rt5572` | 8,192 | `251b8918391e…` | Ralink (`LICENCE.ralink-firmware.txt`) |
| `rtl8188eufw.bin` | `rtl8188eus_dkms` | 15,262 | `2ff743152875…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8188fufw.bin` | `rtl8188ftv_dkms` | 21,020 | `e6189d6d7032…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8192cufw_A.bin` | `rtl8192cu` | 16,126 | `32846065b017…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8192cufw_B.bin` | `rtl8192cu` | 16,096 | `479e5e6732b0…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8192cufw_TMSC.bin` | `rtl8192cu` | 16,126 | `c083f2db36ef…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8192eu_nic.bin` | `rtl8192eu` | 32,286 | `b15bc955fba2…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8192fufw.bin` | `rtl8192fu` | 31,136 | `3001f8b50176…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8812au_fw.bin` | `rtl8812au_dkms` | 27,030 | `abdcca4e8bf7…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8814au_fw.bin` | `rtl8814au_dkms` | 68,320 | `aa6bf9d62b2d…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8821au_fw.bin` | `rtl8821au_dkms` | 30,880 | `9fe1dc338df7…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8821cu_fw_nic.bin` | `rtl8821cu_dkms` | 138,984 | `e9f5168408b6…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8822bu_fw.bin` | `rtl8822bu_dkms` | 161,240 | `a72da690597b…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtl8822c_fw_nic.bin` | `rtl8822cu` | 200,624 | `87291ebb20f4…` | Realtek (`LICENCE.rtlwifi_firmware.v2010.txt`) |
| `rtw8852a_fw-1.bin` | `rtl8852au` | 1,958,648 | `fdb5513cf737…` | Realtek (`LICENCE.rtlwifi_firmware.v2025.txt`) |
| `rtw8922a_fw-4.bin` | `rtl8922au` | 1,849,226 | `d11927f593c8…` | Realtek (`LICENCE.rtlwifi_firmware.v2025.txt`) |

## RTL8822C chip-data tables (5 entries, not firmware)

Embedded as `chipdata:*` under `assets/chipdata/`, consumed by `rtl8822cu`, all under
`LICENCE.rtlwifi_firmware.v2010.txt`; provenance in the baseline
`src/wifit3/chips/rtl8822cu/RTL8822CU.md`:

| Table | Size (B) | SHA-256 (prefix) |
|---|---:|---|
| `rtl8822c_agc.bin` | 14,936 | `250d1b0258f9…` |
| `rtl8822c_bb.bin` | 12,080 | `9a7fae42ec20…` |
| `rtl8822c_cal_init.bin` | 19,712 | `f8874ceda6cc…` |
| `rtl8822c_rf_a.bin` | 160,520 | `9f4f4b2ac23e…` |
| `rtl8822c_rf_b.bin` | 163,064 | `2ea57c77705a…` |

Chip-data tables are calibration/PHY data, not firmware blobs, and are listed
separately in `audit/firmware-manifest.csv` (`kind=chip-data`).

## Licence texts (6, verbatim in `assets/licenses/`)

| File | Size (B) | Covers |
|---|---:|---|
| `LICENCE.rtlwifi_firmware.v2010.txt` | 2,115 | Realtek v2010 terms: 18 firmware blobs + 5 chip-data tables |
| `LICENCE.rtlwifi_firmware.v2025.txt` | 2,115 | Realtek v2025 terms: `rtw8852a_fw-1.bin`, `rtw8922a_fw-4.bin` |
| `LICENCE.mediatek` | 561 | MediaTek: 6 blobs (MT7921AU, MT7925AU, MT7610U) |
| `LICENCE.ralink_a_mediatek_company_firmware` | 2,100 | Ralink/MediaTek: `mt7601u.bin`, `mt7662.bin`, `mt7662_rom_patch.bin` |
| `LICENCE.ralink-firmware.txt` | 2,103 | Ralink: `rt2870.bin` |
| `LICENCE.atheros_firmware` | 1,946 | Atheros: `htc_9271-1.4.0.fw` |

## Per-vendor licence summary

- **Realtek — `LICENCE.rtlwifi_firmware.v2010.txt` / `.v2025.txt`** (copyright 2010
  Realtek Semiconductor Corporation; the v2025 file carries the same Realtek binary
  redistribution terms): permits redistribution and use **in binary form, without
  modification**, provided copyright notice and disclaimer are reproduced; forbids
  reverse engineering, decompilation or disassembly; grants a limited patent licence
  for use alone or with an OSI-approved open-source-licensed operating system.
- **MediaTek — `LICENCE.mediatek`**: grants permission to use and redistribute the
  firmware files with devices containing MediaTek chipsets, but not as part of the
  Linux kernel or in any form requiring the files themselves be covered by GPL/LGPL;
  distributed WITHOUT ANY WARRANTY. This is the basis for keeping the blobs outside
  the GPL boundary as bundled data.
- **Ralink — `LICENCE.ralink-firmware.txt`** (copyright 2007 Ralink Technology
  Corporation): binary redistribution without modification with notice/disclaimer,
  no reverse engineering, limited patent licence.
- **Ralink / MediaTek — `LICENCE.ralink_a_mediatek_company_firmware`** (copyright
  2013 Ralink, A MediaTek Company): terms identical to the 2007 Ralink licence.

## Phase 13.1 canonical firmware decision (option C, hybrid per driver family)

Decided 2027-01-03 per `RUST_PORTING_PLAN.md` §42.4 (recommended option C): the
embedded set is one representation **per driver family**, chosen to match the
loader the Rust port is written against (baseline lineage, `audit/source-to-rust.csv`),
plus a licence union and normalised licence filenames. The alternative LIVE
representations remain derived slices/renames and are excluded (pinned in
`LIVE_DERIVED_FIRMWARE`, asserted by `scripts/portgen/assets.py`):

| Family | Canonical embedded representation | Excluded LIVE-derived form | Why |
|---|---|---|---|
| Ralink RT2x00 (6 drivers) | single 8 KiB `rt2870.bin` (`251b8918391e…`), sections 0–4095 for RT2860/2872/3070 and 4096–8191 for RT3071/3572/5370/5372/5572 | 4 KiB per-chip splits `rt3070_fw.bin` = `[0:4096]`, `rt3072_fw.bin` = `[4096:8192]`, plus per-driver copies `rt5370_fw.bin`, `rt5372_fw.bin`, `rt5572.bin` (same bytes as one half) | baseline driver `FIRMWARE_RT2870 = "rt2870.bin"` and `audit/driver-matrix.csv` list `rt2870.bin`; matches `linux-firmware` `WHENCE` |
| MT76x0U | baseline names `mt7610e.bin` (80,680 B) and `mt7610u.bin` (80,288 B) | renames `mt7610e_linux-firmware.bin` / `mt7610u_linux-firmware.bin` (same bytes) and `mt7610u_pcap_body.bin` | names match baseline `mt76x0u/constants.py` and `audit/driver-matrix.csv`; `mt7610u_pcap_body.bin` (80,648 B) is an anomaly — byte-identical to `mt7610e.bin[32:]` (an mt7610e body misnamed mt7610u) and not shipped |
| MT76x2U | baseline combined `mt7662.bin` (81,908 B) and `mt7662_rom_patch.bin` (26,350 B) | split components `mt7662_ilm.bin` (64,448 B), `mt7662_dlm.bin` (17,428 B), `mt7662_rom_patch_body.bin` (26,320 B) | baseline combined blobs preserve the parsed 32 B / 30 B headers and match `mt76x2/usb_mcu.c`; `audit/driver-matrix.csv` lists the combined names |
| MT7601U | baseline `mt7601u.bin` under `LICENCE.ralink_a_mediatek_company_firmware` | LIVE licence label `LICENCE.mediatek` | licence union keeps the baseline-verified Ralink/MediaTek terms |
| Realtek | all baseline blobs; licence union keeps `LICENCE.rtlwifi_firmware.v2010.txt` and `.v2025.txt` for `rtl8192eu`, `rtl8821cu_dkms`, `rtl8922au` even though LIVE omits their licence files; `rtl8852au` asset retained though LIVE lacks the driver | none | generator `REALTEK_FIRMWARE` mapping and union check; names normalised to one name per content variant (`v2010`/`v2025`) |

The size expectations (8,192 / 80,680 / 80,288 / 81,908 / 26,350 B), the
`mt7610e.bin[32:]` length (80,648 B) and the six-emitted-licence union are
asserted in `scripts/portgen/assets.py`; `audit/firmware-manifest.csv` and
`migration/data-assets.csv` carry the per-blob decision notes.

## Provenance notes

- **One blob, two sections.** `rt2870.bin` serves the RT2800USB family: RT2872/RT3070
  dies upload the first 4 KiB; RT3071/RT3572/RT5370/RT5372/RT5572 upload bytes
  4096–8191 (as in `linux-firmware` `WHENCE`, where `rt3070.bin` is a symlink and
  `rt3071.bin` a copy of the second half).
- **Vendor-DKMS Realtek blobs** are embedded as C arrays in the GPLv2 DKMS source;
  the driver code is GPLv2 while the extracted payload is Realtek's redistributable
  firmware under the same Realtek terms. The array is extracted to a `.bin` and
  shipped unmodified.
- **RTL8814AU** carries the 68,320-byte Realtek 8814a firmware verified against the
  vendor C array (`array_mp_8814a_fw_nic`); `linux-firmware` also ships it as
  `rtw88/rtw8814a_fw.bin`.
- **MT7612U** uses `mt7662.bin` + `mt7662_rom_patch.bin` (not `mt7662u.bin`), the same
  files mainline `mt76x2u` loads; `WHENCE` files them under the Ralink/MediaTek
  licence.
- **Baseline byte-verification** (historical, from upstream `docs/FIRMWARE.md`):
  each blob was compared against `linux-firmware` or the vendor DKMS C array and, in
  most cases, against a chip cold-boot pcap diff; per-chip detail is in the baseline
  chip docs, not re-run by the Rust port (no driver exists yet).
- **Updating:** do not hand-edit `audit/firmware-manifest.csv`,
  `migration/data-assets.csv` or the embedded bytes. Follow the generator path
  (`scripts/generate_assets.py --baseline …`) and record provenance/licence changes
  in `THIRD_PARTY_NOTICES.md`, `scripts/portgen/assets.py` and this document. Adding
  a blob requires its provenance, redistribution terms, byte-verification and licence
  text alongside the others.

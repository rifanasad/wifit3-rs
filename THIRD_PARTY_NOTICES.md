# Third-party notices and provenance

`wifit3` application code is licensed under **GPL-2.0-only** (`LICENSE`). The
materials below keep their own terms and provenance. The machine-readable manifests
are `audit/firmware-manifest.csv` (31 firmware/chip-data rows) and
`migration/data-assets.csv` (88 rows, all embedded assets).

## 1. Embedded firmware and chip-data tables (vendor licences)

26 firmware blobs and 5 RTL8822C chip-data tables (7,666,634 bytes with licence
texts) are embedded verbatim from the pinned baseline
(`src/wifit3/chips/*/assets/`); the Phase 13.1 canonical firmware decision is
recorded in `docs/FIRMWARE.md` (option C: baseline representation per driver family,
licence union, normalised Realtek licence names). They are **not** relicensed as
GPL; the six licence texts are embedded and redistributed verbatim from
`assets/licenses/`:

| Licence file | Size | SHA-256 | Used by |
|---|---:|---|---|
| `LICENCE.atheros_firmware` (2008–2010 Atheros) | 1,946 B | `802b7014b26c606cf6248ae8b0ab1ce6d2d1b0db236d38dd269e676cd70710f2` | `htc_9271-1.4.0.fw` (ar9271_v2) |
| `LICENCE.mediatek` | 561 B | `a90d3f66704d85889945fec5525ea77622549da83aced1aac99828383f8f1805` | 4 MediaTek firmware blobs (mt7921au, mt7925au, mt76x0u) |
| `LICENCE.ralink-firmware.txt` (2007 Ralink) | 2,103 B | `d7bec70668ddd4aae8fb4aa32870e54b49fcdb0b9b007aa9f54b53a1ac7461bd` | `rt2870.bin` (shared by 6 Ralink/RT2x00 drivers) |
| `LICENCE.ralink_a_mediatek_company_firmware` (2013) | 2,100 B | `8568352b57f3574f9d5b2753cdb7c6e5eb2b79e82fbb9c9ba6566947467ef508` | `mt7601u.bin`, `mt7662.bin`, `mt7662_rom_patch.bin` |
| `LICENCE.rtlwifi_firmware.v2010.txt` (2010 Realtek) | 2,115 B | `a61351665b4f264f6c631364f85b907d8f8f41f8b369533ef4021765f9f3b62e` | 18 Realtek firmware/chip-data entries |
| `LICENCE.rtlwifi_firmware.v2025.txt` (2025 Realtek) | 2,115 B | `bd2722d0a61df9f100b5c48587f27bcdfbeecc5e80c151b5b8a797d76c8bb398` | `rtw8852a_fw-1.bin` (rtl8852au), `rtw8922a_fw-4.bin` (rtl8922au) |

The six licence files total 10,940 B. Per-file sizes and hashes of firmware and
chip-data are in `audit/firmware-manifest.csv` and are verified by `wifit3 --smoke`.
The provenance of every blob is
the baseline `docs/FIRMWARE.md` and the upstream Linux/vendor firmware packages named
there. Vendor licence conditions require keeping the copyright notice and disclaimer
with binary redistributions.

## 2. Embedded datasets and UI assets

| Asset | Size | SHA-256 | Licence / provenance |
|---|---:|---|---|
| `assets/data/oui-vendors.tsv` | 1,472,932 B | `0574b2d8dd2d1a18b8e802b432cbadd4812aa786460e738851fb7d42c06dcdc4` | IEEE OUI registry converted from the Wireshark `manuf` dataset (GPLv2), project GPL-2.0-only; 58,688 entries |
| `assets/data/wps-pindb.json` | 78,921 B | `fb9dc658df57baa58b0e54253c191aef1eb542604a2b211e0b5cd9170ff13005` | WPS factory PIN database (airgeddon / Default-WPS-PINs provenance); see `source`/`provenance` fields inside the file |
| `assets/data/default_passwords.txt` | 22,301 B | `59c949700d7a587ad2666a5ea5efa0fcba0f650102acdba61ee8f129edbb1b6d` | Default passphrase list from the baseline project (GPL-2.0-only); 2,300 lines |
| `assets/ui/**` (46 `.ans` files) | 170,030 B total | per-file hashes in `crates/wifit3-tui/src/generated_assets.rs` | Baseline project GPL-2.0-only; 37 adapter cards, 4 wiffy frames, logo and other art |

## 3. Windows helper binaries (Windows builds only)

Embedded only when compiling for `cfg(target_os = "windows")`; absent from Linux and
Android artifacts.

| Asset | Size | SHA-256 | Licence / provenance |
|---|---:|---|---|
| `assets/windows/win-x64/wdi-simple.exe` | 7,346,688 B | `e7244932d58353f21b602be517b524293a868024421bb06c3f92ef3b61e73cab` | libwdi v1.5.1 (LGPL-2.1) with embedded WinUSB redistributables; see upstream `PROVENANCE.md` |
| `assets/windows/win-arm64/wdi-simple.exe` | 7,348,224 B | `3feb0824104b5a523b9d5afbee9db1a74c4dddb826f97a47dbd7cb924cb23f14` | Same libwdi v1.5.1 provenance |

## 4. Source project and derived code

- Upstream: `https://github.com/OliverRhyme/wifit3-termux`, branch `termux-port`,
  commit `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`, licensed GPL-2.0-only.
- Rust crates in this repository are translations/derivations of that code and are
  distributed under GPL-2.0-only. Driver implementations, when ported, additionally
  reference Linux kernel or vendor/DKMS C sources recorded per driver in
  `docs/drivers/*.md` and `audit/driver-matrix.csv`; their licence review is part of
  each driver's parity gate.

## 5. Rust dependencies (Phase 1–2)

| Crate | Locked version | Licence |
|---|---|---|
| `clap` (derive) | 4.6.10 | MIT OR Apache-2.0 |
| `crossterm` | 0.28.1 | MIT |
| `libc` (Unix FD bridge / usbfs syscalls) | 0.2.192 | MIT OR Apache-2.0 |
| `ratatui` | 0.29.0 | MIT |
| `serde_json` | 1.0.157 | MIT OR Apache-2.0 |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 |
| `thiserror` | 2.0.24 | MIT OR Apache-2.0 |
| `toml` | 0.8.23 | MIT OR Apache-2.0 |
| `tracing` | 0.1.45 | MIT |
| `tracing-subscriber` (env-filter) | 0.3.24 | MIT |

Transitive dependencies are locked in `Cargo.lock` and checked by `cargo-deny`
(`deny.toml`: advisories, allowed licences, sources, bans). CI generates a
CycloneDX JSON SBOM from `Cargo.lock` (`sbom-cyclonedx` artifact, `cargo cyclonedx`)
and uploads the `dependency-licenses` listing (`cargo deny list`).

## 6. What is not bundled

Android's USB permission service, the Termux:API app and its `termux-usb` command, OS
USB drivers, Hashcat and Hashtopolis are external prerequisites or optional external
tools. They are not part of the `wifit3` executable or this repository.

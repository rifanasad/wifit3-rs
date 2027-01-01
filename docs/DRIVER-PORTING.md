# Driver porting contract and method

All 27 driver packages and 2 shared bases are inventoried from
`wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`. **No driver is ported
as of Phase 12**: every `DriverMetadata` row and `migration/driver-parity.csv`
`port_status` is `not-started`, and the binary contains only the static catalogue
(VID:PID lookup, family resolvers, zero-CD table, setup keys). Phases 4–6 are blocked
on gate G2 (real USB adapter on Termux). Per-driver inventories, source references
and ledgers live in `docs/drivers/<driver>.md` and `work/driver-<driver>/progress.md`;
the machine-readable registers are `audit/driver-matrix.csv` and
`migration/driver-parity.csv`.

Grades and hardware dates in the matrix below are **baseline Python evidence**
recorded by the upstream project; they are not Rust measurements. The Rust port
claims no hardware or stress result for any card until Phases 4–6 and its own G2
evidence exist.

## 1. Static registry (implemented in `crates/wifit3-drivers/src/generated.rs`)

| Item | Count | Notes |
|---|---:|---|
| Driver packages | 27 | 1 Atheros, 5 MediaTek, 7 Ralink/RT2x00, 14 Realtek |
| Shared bases | 2 | `rtl88xxau_base` (10 .py), `rtw88_base` (6 .py) |
| Supported ID rows | 416 | `SUPPORTED_IDS`, each with driver, VID:PID, chipset, product labels |
| Unique VID:PID claims | 413 | |
| Duplicate claims | 3 | each resolved by a family resolver |
| Zero-CD IDs | 5 | mt76x2u `0bda:1a2b`, `0e8d:2870`; rtl8821cu_dkms / rtl8852au / rtl8922au `0bda:1a2b` |
| Family resolvers | 3 | see §2 |
| Setup keys | 8 | `ar9271`, `rtl8188eus`, `rtl8188ftv`, `rtl8812au`, `rtl8814au`, `rtl8821au`, `rtl8821cu`, `rtl8822bu` |
| Chip source `.py` / test `.py` / maintainer files / asset files / asset bytes | 506 / 322 / 127 / 64 / 7,755,139 | Phase 0 audit counts |

`wifit3_drivers::self_check()` asserts these invariants and the smoke test prints them.
The registry is a compile-time static table; driver constructors must be referenced
from it so link-time dead-code elimination cannot drop a driver (plan §5.5).

### Current per-driver status

All rows are `port_status = not-started` in `migration/driver-parity.csv`; the
"Baseline grade" column is the upstream matrix grade. IDs counts are `SUPPORTED_IDS`
rows; assets include chip-data tables where applicable.

| Driver | Family | IDs | Baseline grade | Embedded assets | Rust status |
|---|---|---:|---|---|---|
| `ar9271_v2` | Atheros | 18 | A | htc_9271-1.4.0.fw | `not-started` |
| `mt7601u` | MediaTek | 17 | A | mt7601u.bin | `not-started` |
| `mt76x0u` | MediaTek | 25 | A | mt7610e.bin, mt7610u.bin | `not-started` |
| `mt76x2u` | MediaTek | 16 | A | mt7662.bin, mt7662_rom_patch.bin | `not-started` |
| `mt7921au` | MediaTek | 5 | A | WIFI_MT7961_patch_mcu_1_2_hdr.bin, WIFI_RAM_CODE_MT7961_1.bin | `not-started` |
| `mt7925au` | MediaTek | 2 | A | WIFI_MT7925_PATCH_MCU_1_1_hdr.bin, WIFI_RAM_CODE_MT7925_1_1.bin | `not-started` |
| `rt2500usb` | Ralink | 29 | C | — | `not-started` |
| `rt2870` | Ralink | 6 | A | rt2870.bin | `not-started` |
| `rt3070` | Ralink | 4 | A | rt2870.bin | `not-started` |
| `rt3572` | Ralink | 1 | not listed | rt2870.bin | `not-started` |
| `rt5370` | Ralink | 1 | B | rt2870.bin | `not-started` |
| `rt5372` | Ralink | 4 | A | rt2870.bin | `not-started` |
| `rt5572` | Ralink | 1 | B | rt2870.bin | `not-started` |
| `rtl8187` | Realtek | 21 | C | — | `not-started` |
| `rtl8188eus_dkms` | Realtek | 13 | A | rtl8188eufw.bin | `not-started` |
| `rtl8188ftv_dkms` | Realtek | 1 | B | rtl8188fufw.bin | `not-started` |
| `rtl8192cu` | Realtek | 72 | ungraded | rtl8192cufw_A.bin, rtl8192cufw_B.bin, rtl8192cufw_TMSC.bin | `not-started` |
| `rtl8192eu` | Realtek | 7 | B | rtl8192eu_nic.bin | `not-started` |
| `rtl8192fu` | Realtek | 6 | A | rtl8192fufw.bin | `not-started` |
| `rtl8812au_dkms` | Realtek | 34 | A | rtl8812au_fw.bin | `not-started` |
| `rtl8814au_dkms` | Realtek | 14 | D | rtl8814au_fw.bin | `not-started` |
| `rtl8821au_dkms` | Realtek | 26 | A | rtl8821au_fw.bin | `not-started` |
| `rtl8821cu_dkms` | Realtek | 15 | A | rtl8821cu_fw_nic.bin | `not-started` |
| `rtl8822bu_dkms` | Realtek | 36 | A | rtl8822bu_fw.bin | `not-started` |
| `rtl8822cu` | Realtek | 7 | A | rtl8822c_agc.bin, rtl8822c_bb.bin, rtl8822c_cal_init.bin, rtl8822c_fw_nic.bin, rtl8822c_rf_a.bin, rtl8822c_rf_b.bin | `not-started` |
| `rtl8852au` | Realtek | 16 | A | rtw8852a_fw-1.bin | `not-started` |
| `rtl8922au` | Realtek | 19 | A | rtw8922a_fw-4.bin | `not-started` |

Baseline grade distribution: 18 A, 4 B, 2 C, 1 D (`rtl8814au_dkms`), 1 ungraded
(`rtl8192cu`), 1 not listed (`rt3572`). Firmware provenance and licences for every
asset are in `docs/FIRMWARE.md` and `audit/firmware-manifest.csv`.

## 2. Shared-ID family resolvers (pure logic implemented in Phase 1)

| VID:PID | Probe | Rule | Default on error |
|---|---|---|---|
| `148f:760a` | vendor control read `MT_ASIC_VERSION` (`bmRequestType 0xC0`, `bRequest 0x07`, 4 bytes LE) | `(rev >> 16) == 0x7601` → `mt7601u`, else `mt76x0u` | `mt7601u` |
| `7392:b711` | vendor/revision value | `(rev >> 16) ∈ {0x7610, 0x7630, 0x7650}` → `mt76x0u`, else `mt76x2u` | `mt76x2u` |
| `2357:0137` | active-config endpoint scan | bulk-IN endpoint `0x85` present → `mt76x2u`, else `rtl8822cu` | `mt76x2u` |

These mirror `src/wifit3/device/manager.py`; `resolve_family` takes a `ProbeOutcome`
(`VendorControlValue(u32)`, `BulkIn85(bool)`, `Error`) so the decision is unit-tested
without hardware.

## 3. Rust driver contract (target, Phases 4–5)

- Source of truth is the corresponding kernel/vendor C source named in
  `docs/drivers/<driver>.md` / `audit/driver-matrix.csv`. A USB capture is a
  verification oracle, never a source of unexplained magic bytes.
- Each driver implements the shared driver contract over `wifit3_usb::UsbTransport`
  (or the Phase 2 Android transport). Driver code never calls `termux-usb`, invokes a
  shell, or reads sysfs directly; only the platform backend does that.
- Per-device state is owned by the device instance; no module-global mutable state
  shared between two adapters of the same chipset.
- Preserve register/table read-write ordering from C. Do not omit a branch because the
  owned test card does not exercise it.
- Never hardcode one adapter's EFUSE/EEPROM/MAC/cut/crystal/thermal/power values.
  **Never write EFUSE/EEPROM fuses.**
- Warm and cold attach behaviour is explicit and tested across repeated launches;
  channel switch, RX, TX and shutdown map to named Rust functions.
- Keep RX descriptor decoding separable from 802.11 frame parsing; RX readers run off
  the UI loop with bounded channels.
- Disconnect is a normal lifecycle event. A single-device disconnect never becomes a
  global fatal USB error.
- Firmware and chip-data are requested by logical ID from `wifit3_firmware::ASSETS`
  (`fw:*`, `chipdata:*`), which embeds exact baseline bytes with SHA-256 and licence
  references.

## 4. Per-chip method (required for every driver)

Each driver gets its own migration change and its own parity row:

1. **Provenance** — exact Linux mainline tag or vendor/DKMS commit and tree hash.
2. **Inventory** — original package path, complete file list, counts from Phase 0.
3. **USB identity** — every VID:PID, product mapping, shared-ID ambiguity and resolver.
4. **Assets** — firmware/chip-data files, SHA-256, licence and redistribution terms.
5. **Register mapping** — every constant, table and branch condition mapped to a C
   file:line reference; generated tables must carry the extractor script and tests.
6. **State model** — per-device state struct, ownership and transitions.
7. **Lifecycle** — bring-up (firmware load, MCU boot, MAC/BB/RF init), warm/cold attach,
   channel tuning, monitor entry, RX path, TX/injection path, ACK/retry behaviour and
   shutdown mapped to Rust functions.
8. **Completeness** — every branch in the relevant C source accounted for, not just the
   path observed on one adapter; deviations recorded with rationale.
9. **Tests** — unit tests for register sequences/tables, replay/golden captures derived
   from synthetic or operator-owned data (no real SSIDs/BSSIDs/credentials), mutation
   tests that fail when a table value or ordering changes.
10. **Hardware evidence** — driver/device/ROM tested, results, limitations, grade and
    date. A driver without hardware evidence stays unproven even if it compiles.

## 5. Migration order (plan §5.3)

- **Wave A** — contract and reference driver (validate USB transport and test harness,
  including cold/warm lifecycle where applicable).
- **Wave B** — Ralink/RT2x00: `rt2500usb`, `rt2870`, `rt3070`, `rt3572`, `rt5370`,
  `rt5372`, `rt5572` (port each package independently; shared register behaviour must
  not merge driver identities).
- **Wave C** — MediaTek: `mt7601u`, `mt76x0u`, `mt76x2u`, `mt7921au`, `mt7925au`.
- **Wave D** — Realtek 802.11n/legacy: `rtl8187`, `rtl8188eus_dkms`, `rtl8188ftv_dkms`,
  `rtl8192cu`, `rtl8192eu`, `rtl8192fu`.
- **Wave E** — Realtek 802.11ac/ax/be: `rtl8812au_dkms`, `rtl8814au_dkms`,
  `rtl8821au_dkms`, `rtl8821cu_dkms`, `rtl8822bu_dkms`, `rtl8822cu`, `rtl8852au`,
  `rtl8922au`.
- **Wave F** — full sibling/variant audit of every branch, VID:PID alias, silicon cut,
  EFUSE/EEPROM path, thermal/power path and channel-capability quirk.
- `ar9271_v2` completes the 27-driver catalogue.

Never create new generic cross-chip abstract bases because two register sequences look
similar; only `rtl88xxau_base` and `rtw88_base` exist in the source and are kept.

## 6. Definition of done for a driver

A driver can move from `not-started` only when the generated `DriverMetadata`
`port_status` is updated by the registry generator with evidence: complete C branch
mapping, passing unit/replay tests in CI, explicit warm/cold lifecycle, and a hardware
verification record naming device/ROM/result. Android support is claimed separately
from desktop and requires testing on Termux (Phase 2 USB backend plus the device
matrix in `docs/USB-ANDROID.md`). The baseline Android evidence names only RTL8821AU
`2357:0120`; that is not a 27-chip claim. Gate G2 (authorized-device discovery,
permission dialog, transfers and replug on real Termux) must be signed off before any
driver bring-up status claims hardware validation.

## 7. Updating the registry after an upstream change

Regenerate with `python3 scripts/generate_registry.py --baseline <pinned tree>` and
`python3 scripts/generate_audit.py --baseline <pinned tree>`; CI runs all generators
with `--check` against the pinned commit, so any upstream drift fails the audit job.
`migration/driver-parity.csv` is generator output; update
`scripts/portgen/` records rather than editing the CSV.

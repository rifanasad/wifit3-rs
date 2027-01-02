# Supported hardware

This page is the Rust-port hardware matrix, derived from the pinned baseline
`wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`
(`docs/SUPPORTED-HARDWARE.md`) and the generated registers
`audit/driver-matrix.csv` and `migration/driver-parity.csv`. Per-driver inventories
and C-source references are in `docs/drivers/<driver>.md`.

> **Rust port status: no driver is ported.** Every one of the 27 drivers is
> `not-started` in `migration/driver-parity.csv` and `DriverMetadata`; Phases 4–6 are
> blocked on gate G2 (authorized USB device on real Termux). **No Rust hardware
> evidence exists for any card** — no adapter has been attached to the Rust binary and
> no Rust soak has been run. Every grade, date and capability note below is
> **baseline Python evidence** recorded by the upstream project and carried here as
> historical context; it is not a claim about the Rust port. See
> `docs/DRIVER-PORTING.md` for the per-chip porting method and definition of done.

## Legend (baseline definitions)

Baseline grades summarize the upstream matrix: **A** full suite / parity, **B** works
with a caveat, **C** limited capability, **D** major failure on the tested card,
**ungraded** no rollup grade. The baseline capability notes use ✅ works, ⚠️ caveat,
❌ tried/broken, ⬜ not run. Stress figures follow `docs/GRADING.md`: the 20-minute
quick grading gate is provisional, the 30-minute run is full stability certification;
both are host-only baseline measurements.

## Matrix (baseline evidence + Rust status)

| Driver | Family | IDs | Baseline grade | Baseline date | Rust status | Rust hardware evidence |
|---|---|---:|---|---|---|---|
| [`ar9271_v2`](drivers/ar9271_v2.md) | Atheros | 18 | A | 2026-11-15 | `not-started` | none (G2 open) |
| [`mt7601u`](drivers/mt7601u.md) | MediaTek | 17 | A | 2026-10-06 | `not-started` | none (G2 open) |
| [`mt76x0u`](drivers/mt76x0u.md) | MediaTek | 25 | A | 2026-12-05 | `not-started` | none (G2 open) |
| [`mt76x2u`](drivers/mt76x2u.md) | MediaTek | 16 | A | 2026-07-08 | `not-started` | none (G2 open) |
| [`mt7921au`](drivers/mt7921au.md) | MediaTek | 5 | A | 2026-12-08 | `not-started` | none (G2 open) |
| [`mt7925au`](drivers/mt7925au.md) | MediaTek | 2 | A | 2026-12-08 | `not-started` | none (G2 open) |
| [`rt2500usb`](drivers/rt2500usb.md) | Ralink | 29 | C | 2026-12-10 | `not-started` | none (G2 open) |
| [`rt2870`](drivers/rt2870.md) | Ralink | 6 | A | 2026-12-10 | `not-started` | none (G2 open) |
| [`rt3070`](drivers/rt3070.md) | Ralink | 4 | A | 2026-12-06 | `not-started` | none (G2 open) |
| [`rt3572`](drivers/rt3572.md) | Ralink | 1 | not listed | 2026-12-06 | `not-started` | none (G2 open) |
| [`rt5370`](drivers/rt5370.md) | Ralink | 1 | B | 2026-12-06 | `not-started` | none (G2 open) |
| [`rt5372`](drivers/rt5372.md) | Ralink | 4 | A | 2026-12-06 | `not-started` | none (G2 open) |
| [`rt5572`](drivers/rt5572.md) | Ralink | 1 | B | 2026-12-06 | `not-started` | none (G2 open) |
| [`rtl8187`](drivers/rtl8187.md) | Realtek | 21 | C | 2026-06-12 | `not-started` | none (G2 open) |
| [`rtl8188eus_dkms`](drivers/rtl8188eus_dkms.md) | Realtek | 13 | A | 2026-10-23 | `not-started` | none (G2 open) |
| [`rtl8188ftv_dkms`](drivers/rtl8188ftv_dkms.md) | Realtek | 1 | B | 2026-11-02 | `not-started` | none (G2 open) |
| [`rtl8192cu`](drivers/rtl8192cu.md) | Realtek | 72 | ungraded | not recorded | `not-started` | none (G2 open) |
| [`rtl8192eu`](drivers/rtl8192eu.md) | Realtek | 7 | B | 2026-11-20 | `not-started` | none (G2 open) |
| [`rtl8192fu`](drivers/rtl8192fu.md) | Realtek | 6 | A | 2026-04-22 | `not-started` | none (G2 open) |
| [`rtl8812au_dkms`](drivers/rtl8812au_dkms.md) | Realtek | 34 | A | 2026-06-28 | `not-started` | none (G2 open) |
| [`rtl8814au_dkms`](drivers/rtl8814au_dkms.md) | Realtek | 14 | D | 2026-07-10 | `not-started` | none (G2 open) |
| [`rtl8821au_dkms`](drivers/rtl8821au_dkms.md) | Realtek | 26 | A | 2026-07-11 | `not-started` | none (G2 open) |
| [`rtl8821cu_dkms`](drivers/rtl8821cu_dkms.md) | Realtek | 15 | A | 2026-12-04 | `not-started` | none (G2 open) |
| [`rtl8822bu_dkms`](drivers/rtl8822bu_dkms.md) | Realtek | 36 | A | 2026-12-12 | `not-started` | none (G2 open) |
| [`rtl8822cu`](drivers/rtl8822cu.md) | Realtek | 7 | A | 2026-09-16 | `not-started` | none (G2 open) |
| [`rtl8852au`](drivers/rtl8852au.md) | Realtek | 16 | A | 2026-12-23 | `not-started` | none (G2 open) |
| [`rtl8922au`](drivers/rtl8922au.md) | Realtek | 19 | A | 2026-09-16 | `not-started` | none (G2 open) |

Totals: 27 drivers, 416 supported ID rows (413 unique VID:PID claims, 3 shared-ID
resolutions). Baseline grade distribution: 18 A, 4 B (`rt5370`, `rt5572`,
`rtl8188ftv_dkms`, `rtl8192eu`), 2 C (`rt2500usb`, `rtl8187`), 1 D
(`rtl8814au_dkms`), 1 ungraded (`rtl8192cu`), 1 not listed (`rt3572`).

## Baseline limitations (historical context, not Rust claims)

- `rtl8814au_dkms` (grade D): baseline RX failed on the tested card.
- `rtl8192cu`: most baseline capability cells ungraded; no rollup grade.
- `rt3572`: unsupported/untested in the baseline matrix; no listed grade.
- `rtl8187` (grade C): hard-MAC silicon cannot auto-ACK spoofed MACs; AP works only
  at its own MAC; missing TX lock recorded in baseline bugs.
- `rt5572` (grade B): TX caveat; `rt2500usb` (grade C): RX caveat.
- `rtl8188ftv_dkms` (grade B): weak RF / short TX range; otherwise Linux-parity RX and
  full 2.4 GHz attack suite.
- `mt7601u`: measured burst TX drops; `mt76x2u`: intermittent `LOAD_CR` timeout
  during bring-up; `rtl8821cu_dkms`: silicon MAC not reported; `rtl8822bu_dkms`:
  product identity ambiguity for `2357:0115` (all recorded in baseline bugs).
- Android/Termux baseline evidence names only RTL8821AU `2357:0120` (Samsung device
  and Pixel 8 Pro); it is not a 27-chip Android claim. The Rust port has no Android
  hardware evidence either (`docs/USB-ANDROID.md`).
- Capability details (RX, TX, ACKs, Port, AP, Stress) and per-card dates live in the
  baseline `docs/SUPPORTED-HARDWARE.md` and each driver's generated inventory in
  `docs/drivers/<driver>.md`; `audit/driver-matrix.csv` records the baseline snapshot
  fields (many capability cells are `pending-audit`).

## Android/Termux support

Rust port: Termux detection, `--list-usb`, the same-binary FD permission bridge, the
pure-Rust usbfs context, `TermuxManager` and `SetupTermux` exist and pass mock/fault
tests; `wifit3 --smoke` runs a same-binary descriptor-handoff self-test on device.
Gate G2 is still open because no USB adapter has been attached on Termux — the
permission dialog, real `termux-usb -r` grant, ioctl transfers and replug recovery are
unverified. See `docs/USB-ANDROID.md` for the failure matrix and device evidence.

## Claiming Rust support

A driver moves out of `not-started` only when `scripts/generate_registry.py`
regenerates `DriverMetadata` with recorded evidence: complete C branch mapping,
passing unit/replay tests in CI, explicit warm/cold lifecycle, G2 hardware validation
on Termux, and a hardware record naming device/ROM/result/date. Stress/stability
claims additionally require the soak gate in `docs/GRADING.md`. Android support is
claimed separately from desktop. Never edit
`migration/driver-parity.csv` or `docs/drivers/*.md` by hand; update the generator
inputs under `scripts/portgen/` and regenerate.

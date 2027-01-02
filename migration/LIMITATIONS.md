# Limitations — Rust port vs the wifit3-termux baseline

Phase 14 prep artefact (2027-01-02, main @ `4aa411a`). This document publishes
what the Rust port does **not** do today, so every supported claim in
`migration/feature-parity.csv` can be read against an explicit gap list. It is
hand-maintained (not a `scripts/portgen` output) and must be updated whenever a
limitation is lifted.

## 1. No TLS stack (EAP / enterprise)

The enterprise EAP port (Phase 9, via the LIVE lineage) captures cleartext
GTC/MD5 material and parses EAP payloads for real, but there is **no TLS
implementation**: no TLS crate and no openssl CLI (the packaging policy gate
forbids interpreter/shell spawning and dynamic loading). The `TlsBridge` seam
exists with a `FakeTlsBridge` for tests; real TLS yields
`CertError::NoTlsStack`. WPA2/WPA3-Enterprise sessions that need TLS cannot be
decrypted by this port.

## 2. Hardware gaps (Phases 4–6, G2 open)

No driver bring-up code exists yet. The 27 drivers are **registry metadata
only** (VID/PID claims, duplicate claims, family resolvers, firmware assets).
Everything that needs a live radio is therefore `partial` or `not-started` in
the ledger:

- scanning / band + DFS runtime, dwell timing, packet rate;
- injection, RX-ACK arming, leases, multi-card scheduling;
- live event feeds (handshake progress, PMKID sightings, client
  arrival/departure, WEP IV threshold, packet dashboard);
- warm vs cold detection, per-driver channel-capability tables;
- RX/TX/ACK labs (the `WlanTransport` seam is trait-tested only).

Bring-up waits for G2 hardware sign-off (real USB adapter in Termux).

## 3. Windows / macOS seams

- **Windows:** `windows_pnp.rs` is a typed-gap seam — `pnp_capability` reports
  `supported=false` because the cfgmgr32 `CM_Get_Device_ID_ListW` FFI is not
  ported; WinUSB/WDI lifecycle is deferred. ZeroCD eject is a typed seam
  (`ZeroCdEjector`, per-port rate limiting) with the same gap posture.
- **macOS:** `SetupMacOS` is a deliberate no-op — macOS ships no driver for
  these chips, so userland claims them directly. This is correct behaviour,
  not a gap, but it is listed so it is not mistaken for missing work.

## 4. Two-lineage drift (see `UPSTREAM-SYNC.md`)

A single diff against the pinned baseline is **not** valid: the Rust port reads
from both the baseline (`64be4a3e`) and the LIVE tree (`9f018fe2`). Ten files
drift on both sides and will conflict on any reconcile:
`campaigns/pin.py`, `chips/driver.py`, `chips/mt7601u/*`, `ui/app.py`,
`ui/focus_model.py`, `ui/screens/focus_v2/{campaign_controls,screen}.py`,
`wlan/{interface,sink}.py`. Firmware blobs also drift by representation (Ralink
live 4096 B per-chip vs baseline 8192 B shared `rt2870.bin`; mt76x0u renames
and stray `mt7610u_pcap_body.bin`; mt76x2u split vs combined); settled
2027-01-03 by plan §42.4 option C — baseline representation per family, licence
union, normalised Realtek names (see `docs/FIRMWARE.md`).

## 5. Deferred UI widgets

The `log-widgets` screen (PARITY #18) is **partial**: clipboard integration and
the selectable Rich-log widget (`clipboard.py`, `selectable_rich_log.py`) are
not ported; TUI body lines are plain text. The reserved `log-widgets` id stays
open until then.

## 6. Terminal rendering limits

Per ADR-0003 the render stack is ratatui 0.29 + crossterm 0.28 with a
colorless/16-color presentation (§28.3 usability gate); no truecolor, no
image/sixel output. Resize reflow re-queries size per frame (verified by the
reflow fixture); there is no diff-based partial repaint.

## 7. Explicitly not-started ledger rows

These rows are `not-started` in `migration/feature-parity.csv` with reasons
recorded per row: warm vs cold detection, per-driver channel capabilities,
packet rate, multiple candidate keys (vault), ZeroCD eject (typed gap),
Windows PnP/WinUSB (typed gap), radiotap/Prism/AVS header-stripping wrappers
(constants frozen + tested; stripping lives in baseline-specific code).

## 8. Cutover status

Phase 14 exit criteria are **not met**: the feature ledger is now fully
accounted for (every row has a status + evidence), but migration-owner
signoff and hardware evidence remain open; the canonical firmware bytes were
settled 2027-01-03 (plan §42.4 option C), the canonical-reference decision is
pending. The Python reference branch is retained until signoff.

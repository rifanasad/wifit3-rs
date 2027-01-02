# Upstream sync policy — composite reference and merge rules

Phase 14 prep artefact (2027-01-02). This document publishes the composite
rule for the two Python lineages (Phase 14 item 1) and the merge/rebase policy
for upstream synchronization, including per-driver source version updates. It
is hand-maintained (not a `scripts/portgen` output); `migration/BASELINE.md`
remains the generated baseline snapshot record.

## 1. The composite rule (published)

The Rust port is a **two-lineage composite** (decision record: RUST_PORTING_PLAN
§34.2, 2026-12-31). The live tree (`9f018fe2`) and the pinned audit baseline
(`64be4a3e`) diverge from merge-base `a8f5fc82` (`wifit3 0.7.3+termux.1`):

- **Baseline side** merged upstream `derv82/wifit3@ec59ca7b` (0.9.0: SAE/WPA3,
  rtl8852au/rt2870, WEP refactor; ~420 files).
- **Live side** added the EAP/enterprise/portal stack, WPS-relentless and radio
  fixes (~38 files) at version 0.7.3.

Source-of-truth per file:

| Lineage | Files the Rust port reads from it |
|---|---|
| Baseline `64be4a3e` | WEP, SAE, storage, driver registry, fingerprint assets |
| LIVE `9f018fe2` | `pbc`, `pin`, `wps/{enrollee,registrar}`, `eap`, `enterprise`, `portal` |

The per-file source is recorded in `audit/source-to-rust.csv`. **Consequence:**
a single diff against the baseline is not valid — the Rust tree reads as
"over" (eap/enterprise/portal/pin-relentless), "different" (WEP refactor) and
"under" (baseline-only SAE suite, rt2870/rtl8852au) at the same time.

## 2. Canonical-reference decision (owner, pending)

Phase 14 must choose one of:

- **(A)** merge the 30 live commits into the baseline-derived reference line, or
- **(B)** declare the Rust composite the new reference.

Until the owner decides, the working rule is: **Rust-as-composite is the
de-facto reference**; the Python baseline branch is retained read-only until
cutover signoff; no upstream commits are merged into Rust `main` without an
orchestrator review of the ten drifted files (§4 below).

## 3. Upstream sync procedure

When upstream (either lineage) receives commits that the port should absorb:

1. Fetch the upstream commit; diff it against the lineage the file belongs to
   (per §1), never against the other lineage.
2. Classify each changed file: baseline-side, live-side, or **drift** (changed
   on both sides since the merge-base).
3. Port the delta into the owning Rust crate **with tests** — never bulk-copy;
   the port is a rewrite against the Rust models, not a translation layer.
4. Regenerate the registers (`python3 scripts/generate_audit.py --baseline
   <tree>`) so `audit/*` and `migration/*` stay byte-consistent with the CI
   `--check` gate.
5. One branch/PR per sync batch; the plan's gate discipline applies (offline
   fmt/clippy/tests, policy grep, CI green, merge).

## 4. Drifted files (conflict hotspots)

These ten files drift on **both** sides and will conflict on any reconcile;
they require manual adjudication, never automatic merge:

- `campaigns/pin.py`
- `chips/driver.py`
- `chips/mt7601u/*`
- `ui/app.py`
- `ui/focus_model.py`
- `ui/screens/focus_v2/{campaign_controls,screen}.py`
- `wlan/{interface,sink}.py`

Firmware blobs drift by representation (Ralink live 4096 B per-chip vs
baseline 8192 B shared `rt2870.bin`; mt76x0u renames + stray
`mt7610u_pcap_body.bin`; mt76x2u split vs combined). Settled 2027-01-03 by
plan §42.4 option C (hybrid per driver family): baseline representation per
family, licence union, normalised Realtek licence names — see `docs/FIRMWARE.md`
"Phase 13.1 canonical firmware decision".

## 5. Per-driver source version updates

Driver source versions live in `audit/driver-matrix.csv` (generated) and
`migration/driver-parity.csv`. Rules:

- A driver source update upstream = a new row state in the matrix, regenerated
  via `scripts/portgen`, never hand-edited.
- Hardware status changes (bring-up sign-off) require G2 evidence recorded in
  the plan's driver ledger before the matrix flips a driver out of
  `not-started`.
- The 27-driver registry in `crates/wifit3-drivers` is generated; the CI
  `generate_registry.py --check` gate keeps it byte-consistent.

## 6. Cutover record

When the owner signs off: record the cutover in the plan's decision log, update
ADR-0002/0003/0005 states, the firmware canonical choice, and the release
matrix (Phase 14 item 5), then retire or archive the Python reference branch
per the signoff decision. Until then this document + `LIMITATIONS.md` are the
published cutover-prep state.

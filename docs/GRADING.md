# Grading and soak definitions (R-014 resolution)

Baseline reference: `wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`.
This document resolves R-014 / porting plan §31.4: the baseline docs name two
different soak durations without saying which gate each one serves.

## The two named gates

| Gate | Soak duration | Purpose | Baseline command | Required for |
|---|---|---|---|---|
| **Quick grading gate** | 20 minutes sustained channel hopping | Per-card grade / `Stability` score input; provisional `Stress` row when the full certification has not been run yet | `python3 scripts/rx/soak.py --skip-baseline --longrun-min 20` | A card grade in `SUPPORTED-HARDWARE.md`; automated Rust grading once the soak harness is ported (Phase 12) |
| **Full stability certification** | 30 minutes sustained channel hopping | Stability certification: no degradation trend across 60 s buckets **and** post-soak attacks pass | `python3 scripts/rx/soak.py --skip-baseline --longrun-min 30` | An unqualified `Stress ✅` / stability claim for a card or release; replaces a 20-minute row in the card's evidence |

The 30-minute certification is a superset of the quick gate. A 20-minute run may be
recorded for grading progress but must be labelled as the quick grading gate; it must
not be presented as full stability certification.

## Reading existing card rows

- Rows in `SUPPORTED-HARDWARE.md` whose notes say `20-min ... soak` are quick grading
  gate evidence (some predate the split and are accepted as such).
- Rows whose notes say `30-min ... soak` are full stability certification evidence.
- `docs/GRADING.md` in the baseline is the process doc; its 20-minute step is the quick
  grading gate. The baseline `SUPPORTED-HARDWARE.md` "Stress soak" section describes
  the 30-minute full certification; historical 20-minute entries in that table do not
  redefine the certification length.
- No new soak duration may be added to card rows, release criteria or automated grading
  without updating this table first.

## Rust port application

- Until the soak harness is ported (Phase 12), the Rust port claims no soak results.
- When automated Rust grading lands it runs the 20-minute quick grading gate by default;
  a full stability certification run (30 minutes) is required before publishing a
  `Stress`/stability pass for a card or release artifact.
- The machine-readable status of this decision is risk register row `R-014`
  (`audit/risk-register.csv`, residual status `resolved-phase-2`) and porting plan §31.4.

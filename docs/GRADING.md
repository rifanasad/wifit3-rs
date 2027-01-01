# Grading and soak definitions (R-014 resolution)

Baseline reference: `wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`.
This document resolves R-014 / porting plan §31.4: the baseline docs name two
different soak durations without saying which gate each one serves.

## The two named gates

| Gate | Soak duration | Purpose | Baseline host command | Required for |
|---|---|---|---|---|
| **Quick grading gate** | 20 minutes sustained channel hopping | Per-card grade / `Stability` score input; provisional `Stress` row when the full certification has not been run yet | `python3 scripts/rx/soak.py --skip-baseline --longrun-min 20` | A card grade in `docs/SUPPORTED-HARDWARE.md`; any later Rust grading harness |
| **Full stability certification** | 30 minutes sustained channel hopping | Stability certification: no degradation trend across 60 s buckets **and** post-soak attacks pass | `python3 scripts/rx/soak.py --skip-baseline --longrun-min 30` | An unqualified `Stress ✅` / stability claim for a card or release; replaces a 20-minute row in the card's evidence |

The 30-minute certification is a superset of the quick gate. A 20-minute run may be
recorded for grading progress but must be labelled as the quick grading gate; it must
not be presented as full stability certification.

The baseline commands above are **host-only lab recipes**. `scripts/rx/soak.py` and
its probes were dispositioned as `keep-as-host-script` in Phase 12 (see
`migration/developer-tools.csv`); they are Python hardware-measurement tooling for
the maintainer's test host and are never part of the Rust product path. No Rust
binary invokes them.

## Reading existing card rows

- Rows in `docs/SUPPORTED-HARDWARE.md` whose notes say `20-min ... soak` are quick
  grading gate evidence (some predate the split and are accepted as such).
- Rows whose notes say `30-min ... soak` are full stability certification evidence.
- The baseline `docs/GRADING.md` is the process doc; its 20-minute step is the quick
  grading gate. The baseline `SUPPORTED-HARDWARE.md` "Stress soak" section describes
  the 30-minute full certification; historical 20-minute entries in that table do not
  redefine the certification length.
- No new soak duration may be added to card rows, release criteria or automated
  grading without updating this table first.

## Rust port application

- Every grade recorded in `docs/SUPPORTED-HARDWARE.md` for the Rust port is **baseline
  Python evidence** carried over as historical context, not a Rust measurement. No
  Rust driver is ported yet (all 27 `DriverMetadata` rows are `not-started`; Phases
  4–6 are blocked on gate G2), and the Rust port claims **no soak results** of any
  length.
- The soak harness stays host-only in Phase 12 (`migration/developer-tools.csv` rows
  for `scripts/rx/`); porting its pure analysis logic to Rust devtool tests is a
  later, optional step and does not create a product runtime dependency.
- When a Rust soak/grading harness exists, it runs the 20-minute quick grading gate
  by default; a full stability certification run (30 minutes) is required before
  publishing a `Stress`/stability pass for a card or release artifact.
- The machine-readable status of this decision is risk register row `R-014`
  (`audit/risk-register.csv`, residual status `resolved-phase-2`) and porting plan
  §31.4.

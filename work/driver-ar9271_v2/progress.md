# Driver progress ledger — ar9271_v2

- Baseline commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (https://github.com/OliverRhyme/wifit3-termux)
- Source/C commit: linux-stable ath9k_htc (commit not recorded verbatim in chip doc; record before driver phase) (v6.18.12)
- Scope allowed to change: `crates/wifit3-drivers/src/ar9271_v2/**`, `crates/wifit3-drivers/tests/ar9271_v2/**`, `docs/drivers/ar9271_v2.md`, `work/driver-ar9271_v2/**`
- Device IDs: 18 supported rows, 19 catalog products, 0 ZeroCD IDs (see `docs/drivers/ar9271_v2.md`)
- Hardware/capture provenance: pending; pinned baseline does not vendor C source or USB captures
- Current source-audit counts: 25 Python source files, 5742 source lines (not yet function-audited); 36 test files, 183 test functions; 5 maintainer files; 2 asset files (52,954 bytes)
- Batch IDs / coverage / commits: none (no driver batches started)
- Replay result and first divergence: not-run (no replay harness yet)
- Test counts and untested branches: 0 Rust tests; all branches untested in Rust
- Hardware test report IDs: none in this repository; upstream baseline grade is A
- Won't-fix list with rationale: none yet
- Parked questions / settled decisions: Android USB backend ADR-0001 is Proposed; driver trait is frozen only after gate G2; shared bases preserved semantically (plan section 23)
- Handoff state: Phase 0 inventory complete; Phase 1 was not allowed to claim driver support
- Next exact action: after G2, read the pinned C source and the chip document `src/wifit3/chips/ar9271_v2/`, then start the source/C path audit batch (plan section 5.2 / 23.1)

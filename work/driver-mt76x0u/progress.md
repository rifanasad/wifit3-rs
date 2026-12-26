# Driver progress ledger — mt76x0u

- Baseline commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (https://github.com/OliverRhyme/wifit3-termux)
- Source/C commit: linux mt76 (mt76x0u) (commit not recorded verbatim in chip doc; record before driver phase) (v6.18)
- Scope allowed to change: `crates/wifit3-drivers/src/mt76x0u/**`, `crates/wifit3-drivers/tests/mt76x0u/**`, `docs/drivers/mt76x0u.md`, `work/driver-mt76x0u/**`
- Device IDs: 25 supported rows, 28 catalog products, 0 ZeroCD IDs (see `docs/drivers/mt76x0u.md`)
- Hardware/capture provenance: pending; pinned baseline does not vendor C source or USB captures
- Current source-audit counts: 17 Python source files, 6371 source lines (not yet function-audited); 20 test files, 173 test functions; 7 maintainer files; 3 asset files (161,529 bytes)
- Batch IDs / coverage / commits: none (no driver batches started)
- Replay result and first divergence: not-run (no replay harness yet)
- Test counts and untested branches: 0 Rust tests; all branches untested in Rust
- Hardware test report IDs: none in this repository; upstream baseline grade is A
- Won't-fix list with rationale: none yet
- Parked questions / settled decisions: Android USB backend ADR-0001 is Proposed; driver trait is frozen only after gate G2; shared bases preserved semantically (plan section 23)
- Handoff state: Phase 0 inventory complete; Phase 1 was not allowed to claim driver support
- Next exact action: after G2, read the pinned C source and the chip document `src/wifit3/chips/mt76x0u/`, then start the source/C path audit batch (plan section 5.2 / 23.1)

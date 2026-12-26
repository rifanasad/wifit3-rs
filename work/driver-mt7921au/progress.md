# Driver progress ledger — mt7921au

- Baseline commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (https://github.com/OliverRhyme/wifit3-termux)
- Source/C commit: linux mt76 (mt7921) (commit not recorded verbatim in chip doc; record before driver phase) (v6.18.12)
- Scope allowed to change: `crates/wifit3-drivers/src/mt7921au/**`, `crates/wifit3-drivers/tests/mt7921au/**`, `docs/drivers/mt7921au.md`, `work/driver-mt7921au/**`
- Device IDs: 5 supported rows, 6 catalog products, 0 ZeroCD IDs (see `docs/drivers/mt7921au.md`)
- Hardware/capture provenance: pending; pinned baseline does not vendor C source or USB captures
- Current source-audit counts: 16 Python source files, 3051 source lines (not yet function-audited); 5 test files, 29 test functions; 8 maintainer files; 6 asset files (894,884 bytes)
- Batch IDs / coverage / commits: none (no driver batches started)
- Replay result and first divergence: not-run (no replay harness yet)
- Test counts and untested branches: 0 Rust tests; all branches untested in Rust
- Hardware test report IDs: none in this repository; upstream baseline grade is A
- Won't-fix list with rationale: none yet
- Parked questions / settled decisions: Android USB backend ADR-0001 is Proposed; driver trait is frozen only after gate G2; shared bases preserved semantically (plan section 23)
- Handoff state: Phase 0 inventory complete; Phase 1 was not allowed to claim driver support
- Next exact action: after G2, read the pinned C source and the chip document `src/wifit3/chips/mt7921au/`, then start the source/C path audit batch (plan section 5.2 / 23.1)

# Driver progress ledger — mt7925au

- Baseline commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (https://github.com/OliverRhyme/wifit3-termux)
- Source/C commit: linux-stable mt76 (mt7925) @ `b9dbb4576bc8c69e87b4ca4caa2fb1c0db47d722` (v6.19.14)
- Scope allowed to change: `crates/wifit3-drivers/src/mt7925au/**`, `crates/wifit3-drivers/tests/mt7925au/**`, `docs/drivers/mt7925au.md`, `work/driver-mt7925au/**`
- Device IDs: 2 supported rows, 2 catalog products, 0 ZeroCD IDs (see `docs/drivers/mt7925au.md`)
- Hardware/capture provenance: pending; pinned baseline does not vendor C source or USB captures
- Current source-audit counts: 11 Python source files, 2359 source lines (not yet function-audited); 4 test files, 17 test functions; 2 maintainer files; 3 asset files (1,445,321 bytes)
- Batch IDs / coverage / commits: none (no driver batches started)
- Replay result and first divergence: not-run (no replay harness yet)
- Test counts and untested branches: 0 Rust tests; all branches untested in Rust
- Hardware test report IDs: none in this repository; upstream baseline grade is A
- Won't-fix list with rationale: none yet
- Parked questions / settled decisions: Android USB backend ADR-0001 is Proposed; driver trait is frozen only after gate G2; shared bases preserved semantically (plan section 23)
- Handoff state: Phase 0 inventory complete; Phase 1 was not allowed to claim driver support
- Next exact action: after G2, read the pinned C source and the chip document `src/wifit3/chips/mt7925au/`, then start the source/C path audit batch (plan section 5.2 / 23.1)

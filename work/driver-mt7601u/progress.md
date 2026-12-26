# Driver progress ledger — mt7601u

- Baseline commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (https://github.com/OliverRhyme/wifit3-termux)
- Source/C commit: torvalds/linux mediatek/mt7601u @ `237a1c39e8dfd3e1c6f1f023eea37a48ec04cc63` (v7.2)
- Scope allowed to change: `crates/wifit3-drivers/src/mt7601u/**`, `crates/wifit3-drivers/tests/mt7601u/**`, `docs/drivers/mt7601u.md`, `work/driver-mt7601u/**`
- Device IDs: 17 supported rows, 12 catalog products, 0 ZeroCD IDs (see `docs/drivers/mt7601u.md`)
- Hardware/capture provenance: pending; pinned baseline does not vendor C source or USB captures
- Current source-audit counts: 18 Python source files, 5174 source lines (not yet function-audited); 12 test files, 367 test functions; 9 maintainer files; 2 asset files (47,512 bytes)
- Batch IDs / coverage / commits: none (no driver batches started)
- Replay result and first divergence: not-run (no replay harness yet)
- Test counts and untested branches: 0 Rust tests; all branches untested in Rust
- Hardware test report IDs: none in this repository; upstream baseline grade is A
- Won't-fix list with rationale: none yet
- Parked questions / settled decisions: Android USB backend ADR-0001 is Proposed; driver trait is frozen only after gate G2; shared bases preserved semantically (plan section 23)
- Handoff state: Phase 0 inventory complete; Phase 1 was not allowed to claim driver support
- Next exact action: after G2, read the pinned C source and the chip document `src/wifit3/chips/mt7601u/`, then start the source/C path audit batch (plan section 5.2 / 23.1)

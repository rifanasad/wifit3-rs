# Driver progress ledger — rtl8192fu

- Baseline commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (https://github.com/OliverRhyme/wifit3-termux)
- Source/C commit: mainline rtl8xxxu (8192f) @ `b9dbb4576bc8c69e87b4ca4caa2fb1c0db47d722` (v6.19.14)
- Scope allowed to change: `crates/wifit3-drivers/src/rtl8192fu/**`, `crates/wifit3-drivers/tests/rtl8192fu/**`, `docs/drivers/rtl8192fu.md`, `work/driver-rtl8192fu/**`
- Device IDs: 6 supported rows, 6 catalog products, 0 ZeroCD IDs (see `docs/drivers/rtl8192fu.md`)
- Hardware/capture provenance: pending; pinned baseline does not vendor C source or USB captures
- Current source-audit counts: 10 Python source files, 4748 source lines (not yet function-audited); 7 test files, 39 test functions; 4 maintainer files; 2 asset files (33,251 bytes)
- Batch IDs / coverage / commits: none (no driver batches started)
- Replay result and first divergence: not-run (no replay harness yet)
- Test counts and untested branches: 0 Rust tests; all branches untested in Rust
- Hardware test report IDs: none in this repository; upstream baseline grade is A
- Won't-fix list with rationale: none yet
- Parked questions / settled decisions: Android USB backend ADR-0001 is Proposed; driver trait is frozen only after gate G2; shared bases preserved semantically (plan section 23)
- Handoff state: Phase 0 inventory complete; Phase 1 was not allowed to claim driver support
- Next exact action: after G2, read the pinned C source and the chip document `src/wifit3/chips/rtl8192fu/`, then start the source/C path audit batch (plan section 5.2 / 23.1)

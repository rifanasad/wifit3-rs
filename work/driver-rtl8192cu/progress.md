# Driver progress ledger — rtl8192cu

- Baseline commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (https://github.com/OliverRhyme/wifit3-termux)
- Source/C commit: linux-stable rtlwifi (rtl8192cu) @ `f717995cb7dcd8998ab15516b8006aea09cfde0d` (v6.12.107)
- Scope allowed to change: `crates/wifit3-drivers/src/rtl8192cu/**`, `crates/wifit3-drivers/tests/rtl8192cu/**`, `docs/drivers/rtl8192cu.md`, `work/driver-rtl8192cu/**`
- Device IDs: 72 supported rows, 71 catalog products, 0 ZeroCD IDs (see `docs/drivers/rtl8192cu.md`)
- Hardware/capture provenance: pending; pinned baseline does not vendor C source or USB captures
- Current source-audit counts: 22 Python source files, 9036 source lines (not yet function-audited); 7 test files, 76 test functions; 1 maintainer files; 4 asset files (50,463 bytes)
- Batch IDs / coverage / commits: none (no driver batches started)
- Replay result and first divergence: not-run (no replay harness yet)
- Test counts and untested branches: 0 Rust tests; all branches untested in Rust
- Hardware test report IDs: none in this repository; upstream baseline grade is not graded (matrix row has no rollup grade)
- Won't-fix list with rationale: none yet
- Parked questions / settled decisions: Android USB backend ADR-0001 is Proposed; driver trait is frozen only after gate G2; shared bases preserved semantically (plan section 23)
- Handoff state: Phase 0 inventory complete; Phase 1 was not allowed to claim driver support
- Next exact action: after G2, read the pinned C source and the chip document `src/wifit3/chips/rtl8192cu/`, then start the source/C path audit batch (plan section 5.2 / 23.1)

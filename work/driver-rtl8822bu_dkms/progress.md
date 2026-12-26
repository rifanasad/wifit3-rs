# Driver progress ledger — rtl8822bu_dkms

- Baseline commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (https://github.com/OliverRhyme/wifit3-termux)
- Source/C commit: vendor RTL8822BU DKMS (commit not recorded verbatim in chip doc; record before driver phase)
- Scope allowed to change: `crates/wifit3-drivers/src/rtl8822bu_dkms/**`, `crates/wifit3-drivers/tests/rtl8822bu_dkms/**`, `docs/drivers/rtl8822bu_dkms.md`, `work/driver-rtl8822bu_dkms/**`
- Device IDs: 36 supported rows, 36 catalog products, 0 ZeroCD IDs (see `docs/drivers/rtl8822bu_dkms.md`)
- Hardware/capture provenance: pending; pinned baseline does not vendor C source or USB captures
- Current source-audit counts: 30 Python source files, 16269 source lines (not yet function-audited); 13 test files, 139 test functions; 2 maintainer files; 2 asset files (163,355 bytes)
- Batch IDs / coverage / commits: none (no driver batches started)
- Replay result and first divergence: not-run (no replay harness yet)
- Test counts and untested branches: 0 Rust tests; all branches untested in Rust
- Hardware test report IDs: none in this repository; upstream baseline grade is A
- Won't-fix list with rationale: none yet
- Parked questions / settled decisions: Android USB backend ADR-0001 is Proposed; driver trait is frozen only after gate G2; shared bases preserved semantically (plan section 23)
- Handoff state: Phase 0 inventory complete; Phase 1 was not allowed to claim driver support
- Next exact action: after G2, read the pinned C source and the chip document `src/wifit3/chips/rtl8822bu_dkms/`, then start the source/C path audit batch (plan section 5.2 / 23.1)

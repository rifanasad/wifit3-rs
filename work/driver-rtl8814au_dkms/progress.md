# Driver progress ledger — rtl8814au_dkms

- Baseline commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (https://github.com/OliverRhyme/wifit3-termux)
- Source/C commit: vendor RTL8814AU DKMS @ `b1866ce2b857a8dfe2e147e19eb8eca0a842ce18` (v5.8.5.1)
- Scope allowed to change: `crates/wifit3-drivers/src/rtl8814au_dkms/**`, `crates/wifit3-drivers/tests/rtl8814au_dkms/**`, `docs/drivers/rtl8814au_dkms.md`, `work/driver-rtl8814au_dkms/**`
- Device IDs: 14 supported rows, 14 catalog products, 0 ZeroCD IDs (see `docs/drivers/rtl8814au_dkms.md`)
- Hardware/capture provenance: pending; pinned baseline does not vendor C source or USB captures
- Current source-audit counts: 28 Python source files, 9686 source lines (not yet function-audited); 17 test files, 130 test functions; 14 maintainer files; 2 asset files (70,435 bytes)
- Batch IDs / coverage / commits: none (no driver batches started)
- Replay result and first divergence: not-run (no replay harness yet)
- Test counts and untested branches: 0 Rust tests; all branches untested in Rust
- Hardware test report IDs: none in this repository; upstream baseline grade is D
- Won't-fix list with rationale: none yet
- Parked questions / settled decisions: Android USB backend ADR-0001 is Proposed; driver trait is frozen only after gate G2; shared bases preserved semantically (plan section 23)
- Handoff state: Phase 0 inventory complete; Phase 1 was not allowed to claim driver support
- Next exact action: after G2, read the pinned C source and the chip document `src/wifit3/chips/rtl8814au_dkms/`, then start the source/C path audit batch (plan section 5.2 / 23.1)

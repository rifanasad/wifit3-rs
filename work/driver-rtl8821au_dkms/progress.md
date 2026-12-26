# Driver progress ledger — rtl8821au_dkms

- Baseline commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (https://github.com/OliverRhyme/wifit3-termux)
- Source/C commit: vendor RTL8821AU DKMS (commit not recorded verbatim in chip doc; record before driver phase)
- Scope allowed to change: `crates/wifit3-drivers/src/rtl8821au_dkms/**`, `crates/wifit3-drivers/tests/rtl8821au_dkms/**`, `docs/drivers/rtl8821au_dkms.md`, `work/driver-rtl8821au_dkms/**`
- Device IDs: 26 supported rows, 26 catalog products, 0 ZeroCD IDs (see `docs/drivers/rtl8821au_dkms.md`)
- Hardware/capture provenance: pending; pinned baseline does not vendor C source or USB captures
- Current source-audit counts: 23 Python source files, 5159 source lines (not yet function-audited); 14 test files, 162 test functions; 7 maintainer files; 2 asset files (32,995 bytes)
- Batch IDs / coverage / commits: none (no driver batches started)
- Replay result and first divergence: not-run (no replay harness yet)
- Test counts and untested branches: 0 Rust tests; all branches untested in Rust
- Hardware test report IDs: none in this repository; upstream baseline grade is A
- Won't-fix list with rationale: none yet
- Parked questions / settled decisions: Android USB backend ADR-0001 is Proposed; driver trait is frozen only after gate G2; shared bases preserved semantically (plan section 23)
- Handoff state: Phase 0 inventory complete; Phase 1 was not allowed to claim driver support
- Next exact action: after G2, read the pinned C source and the chip document `src/wifit3/chips/rtl8821au_dkms/`, then start the source/C path audit batch (plan section 5.2 / 23.1)

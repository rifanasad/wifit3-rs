# Baseline — wifit3-termux pinned snapshot

- Repository: https://github.com/OliverRhyme/wifit3-termux
- Commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`
- Python version at baseline: `0.9.0+termux.1` (`src/wifit3/__init__.py`)
- Rust version source of truth in this repository: root `Cargo.toml` (`0.9.0+termux.1`)
- Oracle extraction: `git archive` of the pinned commit into a temp directory; the working checkout of the upstream repository is not modified.

## Tree totals

| Metric | Count |
|---|---:|
| Tracked tree entries | 1910 |
| Files | 1708 |
| Directories | 202 |
| Python files (all) | 1454 |
| `src/wifit3/` files | 888 |
| `src/wifit3/` Python files | 744 |
| `tests/` files | 518 |
| `tests/` Python files | 517 |
| `scripts/` files | 205 |
| `scripts/` Python files | 192 |
| ANSI UI resources | 46 |
| Driver packages | 27 |
| Shared driver bases | 2 |

These totals match RUST_PORTING_PLAN.md sections 1.2, 21.2 and 23. Every one of the tracked entries is dispositioned in `audit/repository-inventory.csv`.

## Drivers

| Driver | Family | Source .py | Test .py | Maintainer files | Asset files | Asset bytes | ID rows | Test functions |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `ar9271_v2` | Atheros | 25 | 36 | 5 | 2 | 52,954 | 18 | 183 |
| `mt7601u` | MediaTek | 18 | 12 | 9 | 2 | 47,512 | 17 | 367 |
| `mt76x0u` | MediaTek | 17 | 20 | 7 | 3 | 161,529 | 25 | 173 |
| `mt76x2u` | MediaTek | 15 | 19 | 5 | 3 | 110,358 | 16 | 214 |
| `mt7921au` | MediaTek | 16 | 5 | 8 | 6 | 894,884 | 5 | 29 |
| `mt7925au` | MediaTek | 11 | 4 | 2 | 3 | 1,445,321 | 2 | 17 |
| `rt2500usb` | Ralink | 10 | 5 | 2 | 0 | 0 | 29 | 89 |
| `rt2870` | Ralink | 14 | 5 | 3 | 2 | 10,295 | 6 | 95 |
| `rt3070` | Ralink | 15 | 7 | 3 | 2 | 10,295 | 4 | 75 |
| `rt3572` | Ralink | 14 | 8 | 1 | 2 | 10,295 | 1 | 121 |
| `rt5370` | Ralink | 14 | 6 | 1 | 2 | 10,295 | 1 | 65 |
| `rt5372` | Ralink | 14 | 7 | 2 | 2 | 10,295 | 4 | 63 |
| `rt5572` | Ralink | 16 | 7 | 3 | 2 | 10,295 | 1 | 66 |
| `rtl8187` | Realtek | 12 | 6 | 2 | 0 | 0 | 21 | 80 |
| `rtl8188eus_dkms` | Realtek | 26 | 20 | 5 | 2 | 17,377 | 13 | 200 |
| `rtl8188ftv_dkms` | Realtek | 37 | 24 | 4 | 2 | 23,135 | 1 | 194 |
| `rtl8192cu` | Realtek | 22 | 7 | 1 | 4 | 50,463 | 72 | 76 |
| `rtl8192eu` | Realtek | 10 | 7 | 6 | 2 | 34,401 | 7 | 26 |
| `rtl8192fu` | Realtek | 10 | 7 | 4 | 2 | 33,251 | 6 | 39 |
| `rtl8812au_dkms` | Realtek | 20 | 6 | 7 | 2 | 29,145 | 34 | 92 |
| `rtl8814au_dkms` | Realtek | 28 | 17 | 14 | 2 | 70,435 | 14 | 130 |
| `rtl8821au_dkms` | Realtek | 23 | 14 | 7 | 2 | 32,995 | 26 | 162 |
| `rtl8821cu_dkms` | Realtek | 28 | 13 | 3 | 2 | 141,099 | 15 | 121 |
| `rtl8822bu_dkms` | Realtek | 30 | 13 | 2 | 2 | 163,355 | 36 | 139 |
| `rtl8822cu` | Realtek | 23 | 18 | 5 | 7 | 573,051 | 7 | 258 |
| `rtl8852au` | Realtek | 24 | 21 | 5 | 2 | 1,960,763 | 16 | 237 |
| `rtl8922au` | Realtek | 14 | 8 | 11 | 2 | 1,851,341 | 19 | 34 |
| **Total** | | **506** | **322** | **127** | **64** | **7,755,139** | **416** | **3345** |

Supported ID rows: 416; unique VID:PID claims: 413; duplicate claims resolved by descriptor probes: 3.
The resolvers (shared family logic from `src/wifit3/device/manager.py`) are preserved in `audit/driver-matrix.csv`, `docs/DRIVER-PORTING.md` and `crates/wifit3-drivers/src/generated.rs`.

## Audit confidence and limits

- This is an exhaustive structural inventory of the pinned tree (paths, counts, hashes, AST-derived test markers/test-function counts, and direct reads of the ownership/persistence/CLI/asset surfaces), not a line-by-line review of all 744 runtime Python files.
- Capability cells that require driver deep-dives are recorded as `pending-audit`; empty is never equivalent to not-applicable.
- No code has been ported by producing these registers. Phase 1 ships CLI/registry/firmware metadata only and must not be described as driver support.
- Upstream agent configuration (`AGENTS.md`, `CLAUDE.md`, `.claude/`) and docs-only card art are intentionally excluded from the Rust repository.

## Regenerating

```sh
# CI uses the same command against a fresh archive of the pinned commit.
python3 scripts/generate_audit.py --baseline <pinned-tree> --check
python3 scripts/generate_assets.py --baseline <pinned-tree> --check
```

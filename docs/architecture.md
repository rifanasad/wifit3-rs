# Architecture — wifit3 Rust workspace

Baseline: `wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (Python
`0.9.0+termux.1`). Workspace version: `0.9.0+termux.1`, edition 2024, toolchain pinned
to `1.101.0` in `rust-toolchain.toml`. The single deliverable is the `wifit3`
executable; crates are workspace members with `publish = false`.

## 1. Crate map and dependency direction

```
                      wifit3 (src/main.rs: CLI, logging, --smoke, --list-usb)
                         │
   ┌─────────────────────┼──────────────────────────────────────────────┐
   │                     │                                              │
wifit3-platform     wifit3-devtools                                wifit3-tui
   │                                                                   │
   └──────────────┬────────────────────────────────────────────────────┘
                  │
  wifit3-firmware  wifit3-drivers  wifit3-fingerprint  wifit3-crypto
        │               │                │                 │
        │               ├─ wifit3-firmware                 │
        │               ├─ wifit3-usb                      │
        │               └─ wifit3-types                    │
  wifit3-protocol  wifit3-wireless  wifit3-storage  wifit3-vault  wifit3-audit
        │               │                │              │            │
        └───────────────┴────────────────┴──────────────┴────────────┘
                                      │
                                 wifit3-types (ids, errors, EmbeddedAsset, text)
```

Dependencies flow downward only; no core crate depends on the CLI, terminal I/O, USB
backend or an async runtime. `crates/wifit3-usb` holds the `UsbTransport` contract;
`crates/wifit3-drivers` currently declares dependencies on `wifit3-firmware` and
`wifit3-usb` for the Phase 4 driver contract.

| Crate | Plan role | Phase 1 contents |
|---|---|---|
| `wifit3` (root binary) | CLI / startup / logging / shutdown (§27) | clap CLI, tracing stderr logging, `--smoke`, `--list-usb`, no-arg exit 2 |
| `wifit3-types` | IDs, domain primitives, typed errors (§6.2) | `MacAddr`, `UsbId`, `Ssid`, `safe_ssid`, BSSID helpers, `EmbeddedAsset`, `Wifit3Error` |
| `wifit3-protocol` | `dot11/` parsers and constants (§6.1) | pcap/radiotap/Prism/AVS constants + `self_check` |
| `wifit3-firmware` | embedded firmware/chip-data/licence manifest (§11) | generated 37-asset manifest, summary, lookup, structural self-check |
| `wifit3-usb` | USB transport contract (§4, ADR-0001) | `UsbTransport`, `UsbDeviceDescriptor`, `StubBackend`, `probe_backend` |
| `wifit3-drivers` | static driver registry and driver code (§5) | generated 27-driver catalogue, 416 ID rows, resolvers, zero-CD, setup keys; no bring-up code |
| `wifit3-wireless` | `wlan/` engine (§6.3) | channel tables, frequency mapping, scan hop order, dedupe key, `StreamMerger` |
| `wifit3-fingerprint` | OUI/vendor fingerprinting | embedded 58,688-entry OUI index, longest-prefix lookup, 20 canonical-vendor rules |
| `wifit3-storage` | persistence compatibility (§7) | config path, capture filename grammar, `.meta`/`jobs.json` paths, atomic write |
| `wifit3-crypto` | offline crypto & WPS data (§8.1) | embedded WPS PIN DB parser/lookups, default-password validity; SHA-256 via `sha2` in root smoke |
| `wifit3-vault` | vault and jobs types (§8.2) | capture types, password status, tool names, job status, v1 job record shape |
| `wifit3-audit` | workflow audit & redaction (§9) | bounded in-memory audit trail, event kinds, BSSID/SSID redaction helpers |
| `wifit3-platform` | OS integration (§26) | Termux detection, `termux-usb -l` bounded runner/parser, Windows helper lookup, `self_check` |
| `wifit3-tui` | TUI screens (§10, §28) | 18-screen registry, 46 embedded UI assets, `mount_all_headless`, `self_check` |
| `wifit3-devtools` | maintainer tooling (§1.4, Phase 12) | build identity/version/target summary |

## 2. Generated code and assets

- `scripts/portgen/*.py` + thin CLI wrappers are deterministic, stdlib-only generators
  driven by the pinned baseline tree (`--baseline` or `WIFIT3_BASELINE`). CI
  materialises the pinned commit and runs all three with `--check`.
- `generate_audit.py` → `audit/*.csv`, `migration/*.csv`, `migration/BASELINE.md`,
  `docs/drivers/*.md`, `work/driver-*/progress.md`.
- `generate_assets.py` → `assets/{firmware,chipdata,licenses,ui,data,windows}` and the
  generated `EmbeddedAsset` tables (`wifit3-firmware`, `wifit3-fingerprint`,
  `wifit3-crypto`, `wifit3-tui`, `wifit3-platform` Windows-gated).
- `generate_registry.py` → `crates/wifit3-drivers/src/generated.rs` and
  `audit/firmware-manifest.csv`.

## 3. Data flow (target lifecycle)

```
hot-plug / watcher ──► platform USB backend (ADR-0001) ──► wifit3-usb transport
      │                                                         │
      ▼                                                         ▼
wifit3-drivers registry lookup + family resolver      device open/claim + firmware
      │                                                         │
      ▼                                                         ▼
wifit3-protocol parse ◄── RX readers (bounded channels) wifit3-wireless channel hop
      │                                                         │
      ▼                                                         ▼
domain/event model ──► wifit3-storage captures ──► wifit3-vault jobs
      │                                                         │
      ▼                                                         ▼
wifit3-tui (Phase 11) ◄── typed events ── wifit3-audit trail & redaction
```

Phase 1 implements only the leaf/pure pieces of this diagram plus the CLI.

## 4. CLI and startup (Phase 1)

- `wifit3 --version` prints `wifit3 0.9.0+termux.1` from the root package.
- `--quiet` / `--debug` / `--trace` are mutually exclusive; logs go to stderr through
  `tracing-subscriber` (`EnvFilter`, ANSI only when stderr is a terminal). `--quiet`
  suppresses application logs but fatal user-facing errors still print.
- `--smoke` runs a headless self-test: SHA-256 + length for all embedded assets (86 on
  non-Windows, 88 on Windows), firmware counts (26 + 5 + 6 = 37), registry counts
  (27 / 2 / 416 / 413 / 3 / 5 / 3 / 8), OUI/WPS/password data, protocol constants,
  18 headless TUI mounts, platform self-check and the truthful USB stub probe. Exit
  0 only when everything passes, else 1.
- `--list-usb` is Termux-only; it invokes `termux-usb -l` with a 5 s timeout and
  parses the JSON string array. Desktop → clear failure; missing/empty → hint.
- No arguments: the TUI is a Phase 11 deliverable, so the binary prints
  `wifit3: TUI not implemented in Phase 1 skeleton` and exits 2.

The full shutdown order (9 steps) and logging/redaction policy are specified in plan
§27; Phase 1 has no long-running tasks yet, so only logging and fatal error latching
semantics apply.

## 5. Single-binary contract

Full details in `docs/RELEASE.md` and ADR-0005. Summary: one executable per target;
all drivers, firmware, datasets and UI assets embedded; no dynamic plugin loading; no
Python/Node/shell runtime in release paths; OS-provided helpers (`termux-usb`) and
optional external tools (Hashcat/Hashtopolis) are documented prerequisites.

## 6. Phase 1 boundaries

- No driver bring-up code exists. All 27 `DriverMetadata` rows are `not-started` and
  the smoke output states that explicitly.
- No native USB library is linked; `probe_backend()` reports `available=false`.
- No TUI rendering; only the headless screen registry and assets.
- No PCAP/HC22000 parsing, no vault persistence, no cracking, no campaign workflow.
- The next gate is the Phase 2 Android USB FD proof-of-concept (ADR-0001).

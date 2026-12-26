# Architecture — wifit3 Rust workspace

Baseline: `wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (Python
`0.9.0+termux.1`). Workspace version: `0.9.0+termux.1`, edition 2024, toolchain pinned
to `1.101.0` in `rust-toolchain.toml`. The single deliverable is the `wifit3`
executable; crates are workspace members with `publish = false`.

## 1. Crate map and dependency direction

```
        wifit3 (src/main.rs: CLI, logging, --smoke, --list-usb, callback mode)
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

| Crate | Plan role | Current contents |
|---|---|---|
| `wifit3` (root binary) | CLI / startup / logging / shutdown (§27) | clap CLI, tracing stderr logging, `--smoke` (incl. bridge self-test), `--list-usb`, hidden `--termux-usb-callback`, no-arg exit 2 |
| `wifit3-types` | IDs, domain primitives, typed errors (§6.2) | `MacAddr`, `UsbId`, `Ssid`, `safe_ssid`, BSSID helpers, `EmbeddedAsset`, `Wifit3Error` |
| `wifit3-protocol` | `dot11/` parsers and constants (§6.1) | pcap/radiotap/Prism/AVS constants + `self_check` |
| `wifit3-firmware` | embedded firmware/chip-data/licence manifest (§11) | generated 37-asset manifest, summary, lookup, structural self-check |
| `wifit3-usb` | USB transport contract (§4, ADR-0001) | `UsbTransport`, `UsbDeviceDescriptor`, `GrantedFd`, pure-Rust `UsbfsContext` (control/bulk/GET_SPEED), `StubBackend`, `MockBackend`/`MockContext`, `probe_backend` |
| `wifit3-drivers` | static driver registry and driver code (§5) | generated 27-driver catalogue, 416 ID rows, resolvers, zero-CD, setup keys; no bring-up code |
| `wifit3-wireless` | `wlan/` engine (§6.3) | channel tables, frequency mapping, scan hop order, dedupe key, `StreamMerger` |
| `wifit3-fingerprint` | OUI/vendor fingerprinting | embedded 58,688-entry OUI index, longest-prefix lookup, 20 canonical-vendor rules |
| `wifit3-storage` | persistence compatibility (§7) | config path, capture filename grammar, `.meta`/`jobs.json` paths, atomic write |
| `wifit3-crypto` | offline crypto & WPS data (§8.1) | embedded WPS PIN DB parser/lookups, default-password validity; SHA-256 via `sha2` in root smoke |
| `wifit3-vault` | vault and jobs types (§8.2) | capture types, password status, tool names, job status, v1 job record shape |
| `wifit3-audit` | workflow audit & redaction (§9) | bounded in-memory audit trail, event kinds, BSSID/SSID redaction helpers |
| `wifit3-platform` | OS integration (§26) | Termux detection, `termux-usb -l` bounded runner/parser, same-binary FD bridge (`SCM_RIGHTS`), `TermuxManager` watcher/backoff/multi-context, Windows helper lookup, `self_check` |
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

Phase 1 implements the leaf/pure pieces of this diagram plus the CLI; Phase 2 adds the
pure-Rust usbfs context and the Termux FD bridge/manager. The parser, driver bring-up,
TUI and runtime pipeline are later phases.

## 4. CLI and startup (Phase 1–2)

- `wifit3 --version` prints `wifit3 0.9.0+termux.1` from the root package.
- `--quiet` / `--debug` / `--trace` are mutually exclusive; logs go to stderr through
  `tracing-subscriber` (`EnvFilter`, ANSI only when stderr is a terminal). `--quiet`
  suppresses application logs but fatal user-facing errors still print.
- `--smoke` runs a headless self-test: SHA-256 + length for all embedded assets (86 on
  non-Windows, 88 on Windows), firmware counts (26 + 5 + 6 = 37), registry counts
  (27 / 2 / 416 / 413 / 3 / 5 / 3 / 8), OUI/WPS/password data, protocol constants,
  18 headless TUI mounts, platform self-check, the USB backend probe (Linux/Android:
  `usbfs` available with hardware validation pending; other hosts: `stub` unavailable)
  and, on Unix, the same-binary Termux callback descriptor handoff self-test
  (`[ok] termux usb bridge: ...`). Exit 0 only when everything passes, else 1.
- `--list-usb` is Termux-only; it invokes `termux-usb -l` with a 5 s timeout and
  parses the JSON string array. Desktop → clear failure; missing/empty → hint.
- Hidden `--termux-usb-callback <SOCKET>` is the `termux-usb -E` callback mode: it
  forwards `TERMUX_USB_FD` to the parent over an `AF_UNIX` `SCM_RIGHTS` handshake; a
  missing environment variable prints the baseline diagnostic and exits 0. Full
  bridge/manager behavior and parity notes are in `docs/USB-ANDROID.md`.
- No arguments: the TUI is a Phase 11 deliverable, so the binary prints
  `wifit3: TUI not implemented in Phase 1 skeleton` and exits 2.

The full shutdown order (9 steps) and logging/redaction policy are specified in plan
§27; the only background thread so far is the explicitly started Termux watcher, so
logging and fatal error latching semantics still dominate.

## 5. Single-binary contract

Full details in `docs/RELEASE.md` and ADR-0005. Summary: one executable per target;
all drivers, firmware, datasets and UI assets embedded; no dynamic plugin loading; no
Python/Node/shell runtime in release paths; OS-provided helpers (`termux-usb`) and
optional external tools (Hashcat/Hashtopolis) are documented prerequisites.

## 6. Current boundaries (Phases 1–3)

- No driver bring-up code exists. All 27 `DriverMetadata` rows are `not-started` and
  the smoke output states that explicitly.
- No native USB C library is linked (ADR-0001 Option A). `wifit3-usb` implements
  `GrantedFd` and the pure-Rust `UsbfsContext` (path identity, device descriptor,
  `USBDEVFS_CONTROL` / `USBDEVFS_BULK` / `USBDEVFS_GET_SPEED`), and `wifit3-platform`
  implements the Termux FD bridge and watcher/manager with mock/fault-injection tests.
  Real authorized-device discovery and unplug/replug on hardware remain unverified
  (G2 hardware gate open; no adapter attached).
- No TUI rendering; only the headless screen registry and assets.
- Phase 3 domain model, 802.11 frame/element parsing and builders, WSC/SAE/WEP
  primitives and fingerprint rules are implemented and tested. Capture-file parsing
  (PCAP/PCAPNG/HC22000), radiotap/Prism/AVS header wrappers, vault persistence,
  cracking and campaign workflow are not yet ported (Phases 7–9).
- The next gate is G2 hardware validation on real Termux with an authorized USB device
  and replug; G2-independent persistence/analysis/audit work (Phases 7–9) can proceed,
  while driver bring-up waits for G2 sign-off (plan §40).

# Architecture — wifit3 Rust workspace

Baseline: `wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80` (Python
`0.9.0+termux.1`), with audited Phase 12 LIVE-lineage overlays. Workspace version:
`0.9.0+termux.1`, edition 2024, `rust-version = "1.85"` (MSRV), toolchain pinned to
`1.101.0` in `rust-toolchain.toml`. The single deliverable is the `wifit3`
executable; crates are workspace members with `publish = false`.

Status after Phases 0–3 and 7–10 (merged to `main`), Phase 11 (branch `phase11-tui`)
and Phase 12 (branch `phase12-tooling`): 14 workspace crates, 1,811 test cases at
Phase 12 tip. No driver bring-up exists (all 27 drivers `not-started`, Phases 4–6
blocked on gate G2); TUI rendering (11.2) is blocked on the dependency/vendor
decision; the CLI binary is still the Phase 1–2 surface.

## 1. Crate map and dependency direction

```
        wifit3 (src/main.rs: CLI, logging, --smoke, --list-usb, callback mode)
                         │
   ┌─────────────────────┼──────────────────────────────────────────────┐
   │                     │                                              │
wifit3-platform     wifit3-devtools                                wifit3-tui
   │                     │                                              │
   └──────────────┬──────┴───────────────┬──────────────────────────────┘
                  │                      │
  wifit3-firmware  wifit3-drivers  wifit3-wireless  wifit3-fingerprint  wifit3-crypto
        │               │                │                 │                 │
        │               ├─ wifit3-usb ──┴─ wifit3-types ◄──┴─────────────────┘
        │               └─ wifit3-types
  wifit3-protocol  wifit3-storage  wifit3-vault  wifit3-audit
        │               │              │            │
        └───────────────┴──────────────┴────────────┘
                                      │
                                 wifit3-types (ids, errors, EmbeddedAsset, text)
```

Dependencies flow downward only; no pure-logic crate depends on the CLI, terminal
I/O, USB backend or an async runtime (ADR-0002: std threads + blocking I/O; TUI
crates only under ADR-0003). `crates/wifit3-usb` holds the `UsbTransport` contract;
`crates/wifit3-drivers` depends on `wifit3-firmware` + `wifit3-usb` + `wifit3-types`
for the Phase 4 driver contract. `wifit3-platform` depends on `wifit3-drivers`,
`wifit3-usb` and `wifit3-types`. External dependencies are limited to the workspace
set in root `Cargo.toml` (`clap`, `libc`, `serde_json`, `sha2`, `toml`, `tracing`,
`tracing-subscriber`, `thiserror`).

| Crate | Plan role | Current contents |
|---|---|---|
| `wifit3` (root binary) | CLI / startup / logging / shutdown (§27) | clap CLI, tracing stderr logging, `--smoke` (incl. bridge self-test, 18 headless screen mounts), `--list-usb`, hidden `--termux-usb-callback`, no-arg notice + exit 2 |
| `wifit3-types` | IDs, domain primitives, typed errors (§6.2) | `MacAddr`, `UsbId`, `Ssid`, `safe_ssid`, BSSID helpers, domain models (AP, client, handshake, jobs), `EmbeddedAsset`, `Wifit3Error`, GBK/Unicode tables |
| `wifit3-protocol` | `dot11/` parsers and builders (§6.1) | 21 modules: `ap`, `auth_assoc`, `btm`, `chan`, `csa`, `deauth`, `eap`, `eapol`, `elements`, `error`, `ie`, `mac`, `packet`, `parser`, `probe`, `rsn`, `sae`, `wep`, `wpa`, `wpa_psk`, `wsc`; pcap/radiotap/Prism/AVS constants + `self_check` |
| `wifit3-crypto` | offline crypto & WPS data (§8.1) | `aes`, `crc`, `default_psks`, `dh`, `hash`, `hc22000_format`, `passwords`, `prng`, `sae`, `state_search`, `wep`, `wsc`; embedded WPS PIN DB, default-password data |
| `wifit3-firmware` | embedded firmware/chip-data/licence manifest (§11) | generated 37-asset manifest, summary, lookup, structural self-check |
| `wifit3-usb` | USB transport contract (§4, ADR-0001) | `UsbTransport`, `UsbDeviceDescriptor`, `GrantedFd`, pure-Rust `UsbfsContext` (control/bulk/GET_SPEED), `StubBackend`, `MockBackend`/`MockContext`, `probe_backend` |
| `wifit3-drivers` | static driver registry and driver code (§5) | generated 27-driver catalogue, 416 ID rows, resolvers, zero-CD, setup keys; no bring-up code |
| `wifit3-wireless` | `wlan/` engine (§6.3) | `radio` (channel tables, frequency mapping, hop order, dedupe key), `station` (`StreamMerger`, per-device leases/streams) |
| `wifit3-fingerprint` | OUI/vendor & frame fingerprinting | embedded 58,688-entry OUI index, vendor rules; `frame` walk/caps decode, `product`, `client`, `ssid`, `scan` (offline scan records/tracker from LIVE `id/scan.py`) |
| `wifit3-storage` | persistence compatibility (§7) | 19 modules: config, `.meta`/`jobs.json` paths, atomic save, pcap (`pcap.rs`, `pcap_analysis.rs`), `hc22000`, capture import/history, AP state, WEP/SAE stores, vault dirs, `zip`, `exhaustion`, `probed_ssids`, `sink`, `common` |
| `wifit3-vault` | vault and jobs (§8.2) | `manager` plus `tools/{base,cracker,cpu_crack,hashcat,hashcat_keypress,hashtopolis,hashtopolis_api,run_state,sae_crack}` |
| `wifit3-audit` | workflow audit & campaigns (§9) | 17 modules: `campaign`, `csa`, `deauth`, `decloak`, `eap`, `enterprise`, `eviltwin`, `pbc`, `pin`, `pmkid`, `portal`, `probe`, `saenguine`, `treelog`, `verify`, `wep`, `wps`; bounded redacting trail |
| `wifit3-platform` | OS integration (§26) | `setup` (per-OS capability matrix incl. Termux/Linux/Windows/macOS), `device` (manager/watch/bringup/family/eject/windows_pnp), `fd_bridge` (`SCM_RIGHTS` callback), `termux_usb` (`TermuxManager` watcher), Windows helper lookup, `self_check` |
| `wifit3-tui` | TUI screens (§10, §28) | `main`/Phase 12 branch: 18-screen registry, 46 embedded UI assets, `mount_all_headless`, `self_check`. `phase11-tui` branch adds dependency-free runtime/app/focus/modal/router/events/theme/widgets and 18 headless screen controllers (no terminal backend yet) |
| `wifit3-devtools` | maintainer tooling (§1.4, Phase 12) | `porting` (pcap/usbmon/slicer, mt76/rt2x00/rtw88 replay+verify engines, peek) and `generators` (fingerprint/scan/WPS data generators); build identity/version summary |

## 2. Generated code and assets

- `scripts/portgen/*.py` + thin CLI wrappers are deterministic, stdlib-only generators
  driven by the pinned baseline tree (`--baseline` or `WIFIT3_BASELINE`). CI
  materialises the pinned commit and runs all three with `--check`.
- `generate_audit.py` → `audit/*.csv`, `migration/*.csv`, `migration/BASELINE.md`,
  `docs/drivers/*.md`, `work/driver-*/progress.md` (67 files checked).
- `generate_assets.py` → `assets/{firmware,chipdata,licenses,ui,data,windows}` and the
  generated `EmbeddedAsset` tables (`wifit3-firmware`, `wifit3-fingerprint`,
  `wifit3-crypto`, `wifit3-tui`, `wifit3-platform` Windows-gated) (95 files checked).
- `generate_registry.py` → `crates/wifit3-drivers/src/generated.rs` and
  `audit/firmware-manifest.csv` (1 file checked).
- Phase 12 LIVE-only tool ports and script dispositions live in committed generator
  data (`scripts/portgen/phase12_dispositions.py`), so a clean checkout reproduces
  the committed registers. Generated files are never hand-edited.

## 3. Feature parity register (Rust status)

`migration/feature-parity.csv` (mirrored in `audit/feature-parity.csv`) is the
generated feature matrix: 151 feature rows across 18 domains, each with
`rust_subsystem`, `rust_path`, `rust_test`, `status` and `evidence`. Current status
distribution (Phase 12 tip): `not-started` 73, `ported-phase-3` 26,
`headless-registry-stub-phase-1` 17, `ported-phase-7` 11, `partial-phase-10` 8,
`partial-phase-1` 6, `ported-phase-9` 6, `partial-phase-7` 3, `partial-phase-9` 1.
The matrix is never hand-edited; claims move only when `scripts/portgen/audit.py`
records real test/evidence names. `port_status` in `migration/driver-parity.csv` is
the matching driver register (27 rows, all `not-started`; see
`docs/SUPPORTED-HARDWARE.md`). Platform capability gaps live in
`migration/platform-matrix.md`.

## 4. Data flow (target lifecycle)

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

Implemented so far: the pure domain/protocol/crypto/fingerprint/storage/vault/audit
layers (Phases 3, 7–9), the USB contract + pure-Rust usbfs transport and Termux FD
bridge/manager (Phase 2), the typed device manager/watch/bring-up/setup seams
(Phase 10), and the headless TUI runtime/controllers on `phase11-tui`. The driver
bring-up block and live RX/TX pipeline are Phases 4–6 (blocked on G2); terminal
rendering is 11.2 (blocked on dependency/vendor decision).

## 5. CLI and startup (Phase 1–2 surface, current)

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
  (`[ok] termux usb bridge: ...`). It still prints
  `[ok] drivers: Phase 1 static registry only; no driver bring-up code is claimed`.
  Exit 0 only when everything passes, else 1.
- `--list-usb` is Termux-only; it invokes `termux-usb -l` with a 5 s timeout and
  parses the JSON string array. Desktop → clear failure; missing/empty → hint.
- Hidden `--termux-usb-callback <SOCKET>` is the `termux-usb -E` callback mode: it
  forwards `TERMUX_USB_FD` to the parent over an `AF_UNIX` `SCM_RIGHTS` handshake; a
  missing environment variable prints the baseline diagnostic and exits 0. Full
  bridge/manager behavior and parity notes are in `docs/USB-ANDROID.md`.
- No arguments: no TUI is wired into the binary yet, so it prints
  `wifit3: TUI not implemented in Phase 1 skeleton` (+ hint) and exits 2. The
  `phase11-tui` branch carries the runtime/screens library work but does not change
  this CLI entry point.

The full shutdown order (9 steps) and logging/redaction policy are specified in plan
§27; the only background thread so far is the explicitly started Termux watcher, so
logging and fatal error latching semantics still dominate.

## 6. Single-binary contract

Full details in `docs/RELEASE.md` and ADR-0005. Summary: one executable per target;
all drivers, firmware, datasets and UI assets embedded; no dynamic plugin loading; no
Python/Node/shell runtime in release paths (Phase 12 dispositions keep Python as
maintainer/host tooling only); OS-provided helpers (`termux-usb`) and optional
external tools (Hashcat/Hashtopolis) are documented prerequisites.

## 7. Current boundaries

- No driver bring-up code exists. All 27 `DriverMetadata` rows and
  `migration/driver-parity.csv` rows are `not-started`; no hardware or soak claim is
  made for the Rust port. Phases 4–6 wait on G2 sign-off.
- No native USB C library is linked (ADR-0001 Option A). `wifit3-usb` implements
  `GrantedFd` and the pure-Rust `UsbfsContext` (path identity, device descriptor,
  `USBDEVFS_CONTROL` / `USBDEVFS_BULK` / `USBDEVFS_GET_SPEED`); `wifit3-platform`
  implements the Termux FD bridge, watcher/manager, typed device manager/watch/bring-up
  seams and per-OS `Setup` capabilities with mock/fault-injection tests. Real
  authorized-device discovery, interface claim/release and unplug/replug on hardware
  remain unverified (G2 open; no adapter attached). `libusb`, `nusb` and JNI are not
  linked.
- TUI rendering does not exist on `main` (only the headless 18-screen registry and
  assets); the `phase11-tui` branch adds a dependency-free runtime, focus/modal/router
  and screen controllers with tests, still headless. ADR-0003 accepts ratatui +
  crossterm for the eventual backend; 11.2 is blocked on the dependency/vendor
  decision (crates are not in the offline cache/vendor tree).
- Phases 3, 7–9 are implemented and tested: domain models, 802.11 frame/element
  parsing and builders, WSC/SAE/WEP primitives and fingerprint rules; PCAP/PCAPNG/
  HC22000 parsing, metadata/config compatibility, capture history/import, AP state,
  WEP/SAE stores; vault/job/tool adapters; campaign workflows (EvilTwin, Enterprise/
  EAP, Portal, WPS PIN/PBC, WEP, SAE, PMKID, probe/deauth/decloak/verify).
- Phase 12 maintainer-tool ports (merged): `id/frame.py` →
  `wifit3-fingerprint::frame`, `id/scan.py` offline parts → `wifit3-fingerprint::scan`,
  generator ports under `wifit3-devtools::generators`/`porting`, and dispositions for
  all 241 baseline developer-tool rows. Live hardware/lab scripts stay host-only.
- Phase 10 platform setup seams cover Linux (`udev`/modprobe/pkexec), Termux
  (permission dialog), Windows (typed gaps, helper assets referenced not invoked) and
  macOS (typed no-op); see `migration/platform-matrix.md`.
- Phase 13 is in progress: firmware canonical set settled (plan §42.4 option C),
  release matrix (Windows/macOS included), SBOM/licence/provenance gates and
  single-binary packaging merged; Termux artifact validation and Phase 13 exit
  remain. Phase 14 final cutover requires the canonical-reference decision,
  hardware evidence, limitations acceptance and operator approval.

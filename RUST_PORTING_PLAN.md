# Wifit3 Termux → Rust: Comprehensive Porting Blueprint v2

**Status:** Proposed engineering plan, not an implementation report; v2 expands the repository audit and adds traceability registers  
**Audit baseline:** `OliverRhyme/wifit3-termux`, branch `termux-port`  
**Baseline commit:** `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`  
**Baseline version:** `0.9.0+termux.1`  
**Audit date:** 26 December 2026  
**Upstream parent:** `derv82/wifit3`  
**Primary target:** Android ARM64 / Termux; secondary targets Linux x86_64, Linux ARM64, Windows x86_64, macOS universal2  
**Distribution contract:** one standalone executable per OS/architecture, with all 27 chipset drivers, both shared driver bases, firmware, protocol tables, vendor fingerprints and UI assets embedded.

---

## 0. Executive decision

Port the application and its maintained developer tooling to Rust as a **Cargo workspace that produces a single application executable per target**. The workspace is a source-organization and testing boundary only; it is not a multi-binary runtime distribution.

Do not translate Python modules mechanically. Reconstruct explicit Rust domain contracts, platform boundaries, driver interfaces, data schemas, task lifecycles and a native TUI. Preserve the existing behavior and on-disk formats where practical, and use the Python baseline as a behavioral oracle during migration.

The hardest risk is not Rust or the TUI. It is **Android USB access in Termux**. The current Termux port obtains a permission-granted file descriptor using `termux-usb`, forwards it over a Unix-domain socket using `SCM_RIGHTS`, and creates a separate libusb context for each granted descriptor. A desktop USB backend cannot simply be reused on Android. Prove the Android path before migrating the chipset families.

The second major risk is driver correctness. The project contains 27 chipset-specific driver packages and two existing shared bases. Each chipset package must remain independently represented and must be ported against its corresponding kernel/vendor C source and its recorded USB behavior—not approximated from another chip's implementation.

### Non-negotiable outcomes

1. All 27 driver implementations are present in every applicable release executable; no runtime plugin or external driver directory.
2. Both existing shared bases are retained.
3. Firmware and required chipset data are embedded; checksums and provenance are verified.
4. The Termux executable works without Python, pip, uv, proot or a separate app-specific `.so` supplied by this project.
5. Android's own USB authorization service remains a platform prerequisite. `termux-usb` and the Termux:API Android app are not chipset drivers and cannot realistically be embedded into the executable.
6. All user data formats, captures and vault data remain readable, or an explicit tested migration is supplied.
7. No chipset is marked supported merely because it compiles or appears in the static registry.
8. All features are mapped and accounted for. Active wireless operations are subject to explicit authorization and safety controls; this plan does not specify attack procedures.
9. CI builds and smoke-tests the actual artifacts for each target, including Android ARM64.
10. The Python baseline is not deleted until Rust reaches documented feature parity and regression gates pass.

---

## 1. Repository baseline and audit scope

### 1.1 Pinned revision

The audited branch points at:

- Commit: `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`
- Commit message: `chore(release): wifit3 0.9.0+termux.1`
- Commit date: 25 December 2026
- Git tree: `e1df3390f81a9d4053920fb8a6e10c7d2abb3d2c`

The plan must be tied to this exact commit. If the branch moves before implementation starts, regenerate the inventory and review all changed paths before porting.

### 1.2 Inventory observed in the pinned tree

| Area | Inventory |
|---|---:|
| Git tree entries | 1,910 (recursive tree not truncated) |
| Python files across the entire repository | 1,454 |
| Files under `src/wifit3/` | 888 total: 744 Python + 144 non-Python assets/data/docs |
| Files under `tests/` | 518 total: 517 Python + 1 JSON fixture |
| Files under `scripts/` | 205 total: 192 Python + 13 supporting files |
| Root build / metadata Python file | `hatch_build.py` (1) |
| Files under `docs/` | 18 Markdown documents |
| Files under `.github/` | 9 (3 workflows, 4 issue templates, 2 repository config files) |
| Files under top-level `assets/` | 53 (51 PNG, 1 GIF, 1 ICO) |
| Chipset directories | 29 = 27 driver packages + 2 existing shared bases |
| Actual chipset driver packages | 27 |
| Existing shared driver bases | 2 (`rtl88xxau_base`, `rtw88_base`) |
| Python source files under `src/wifit3/chips/` | 527 (506 inside the 27 chip packages; remainder shared/root modules) |
| Per-chip test Python files | 322 in the 27 package directories; `tests/chips/` contains 327 overall |
| Per-chip maintainer files | 127 under `scripts/chips/` |
| Files under per-chip `assets/` directories | 64 (not all are firmware blobs) |
| `.bin` / `.fw` files under chipset assets | 36 paths |
| Firmware blobs documented in `docs/FIRMWARE.md` | 26 logical entries |
| Chipset binary asset bytes | 7,696,654 bytes (~7.34 MiB) |
| `id/vendors.py` data file | 2,059,964 bytes (~1.96 MiB) |
| Windows `wdi-simple.exe` helpers | 2 files, ~14.7 MB combined |
| Runtime dependencies declared in `pyproject.toml` | libusb-package (conditional), platformdirs, pyusb, rich, textual |

The 36 chipset `.bin`/`.fw` paths are not equivalent to 36 unique firmware images: some paths are shared copies or device tables. The firmware provenance document records 26 logical firmware entries and their vendor licensing. Keep that distinction in generated manifests.

### 1.3 Source directory map

| Existing Python path | Responsibility | Rust destination |
|---|---|---|
| `device/` | USB backend, enumeration, device manager, hotplug, ZeroCD/PnP handling | `wifit3-usb`, `wifit3-platform`, `wifit3-core` |
| `chips/` | driver contract, 27 device drivers, two shared bases, RX reader/logging | `wifit3-drivers` |
| `dot11/` | 802.11 structures, parsers, information elements, RSN/WPA/WSC/SAE/WEP primitives | `wifit3-protocol` |
| `wlan/` | interface array, channel model, station/AP aggregation, packet sink, leases, counters | `wifit3-wireless` |
| `models/` | AP, client, device, identity, handshake and job types | `wifit3-types` |
| `campaigns/` | workflow orchestration and campaign state | `wifit3-audit` |
| `crack/` | offline credential/capture verification and conversion | `wifit3-crypto` |
| `vault/` | capture inventory, job orchestration and external-tool adapters | `wifit3-vault` |
| `persist/` | configuration, AP state, captures, PCAP, vault and metadata | `wifit3-storage` |
| `id/` | vendor/OUI, product, SSID and client identity data | `wifit3-fingerprint` |
| `watchers/` | AP/event watcher | `wifit3-wireless` or `wifit3-audit` |
| `setup/` | Linux, Windows, macOS and Termux device setup | `wifit3-platform` |
| `ui/` | Textual app, screens, widgets, modals, themes and ANSI artwork | `wifit3-tui` |
| `__main__.py`, `host.py`, `errors.py`, `text.py` | entry point, platform detection, error types and text helpers | `wifit3-app`, `wifit3-platform`, `wifit3-types` |

### 1.4 Developer tooling is part of the port scope

The 205 files under `scripts/` are not application runtime modules, but they are essential to developing, validating and maintaining the driver ports. They include:

- ACK and hardware diagnostics;
- AP and station probes;
- Linux baseline capture and comparison;
- USB capture, PCAP slicing and driver replay;
- chipset register/table extractors and generators;
- RX/TX diagnostics and verification;
- Termux release helpers;
- UI and protocol diagnostics;
- WEP/WPS/SAE research and regression utilities.

Create Rust maintainer binaries/modules or test-support crates for the tools still needed after the migration. Do not accidentally bundle developer-only hardware tools into the end-user executable. It is acceptable to keep a small number of one-off source archaeology scripts outside the production Rust app temporarily, but they must be listed in `migration/developer-tools.csv` with an owner, reason and disposition. “Forgotten Python script” is not an acceptable final state for a claimed 100% Rust port.

---

## 2. Feature parity map

The port needs a feature ledger rather than a vague “same features” claim. Every row must have: source path(s), Rust module, data dependencies, platform support, parity status, test references and evidence.

| Feature group | Current locations | Required Rust destination | Parity conditions |
|---|---|---|---|
| Startup/CLI/version/logging | `__main__.py`, `host.py`, `errors.py` | `wifit3-app`, `wifit3-platform` | CLI flags, exit codes, TTY checks, log levels and diagnostics retained |
| USB discovery and multiple adapters | `device/backend.py`, `manager.py`, `watch.py`, `termux_usb.py` | `wifit3-usb` | enumerate, identify, attach, detach, reconnect, multiple devices and per-platform errors |
| Device identity and matching | `models/device_id.py`, chip `__init__.py`, `manager.py` | `wifit3-drivers::registry` | every VID:PID, shared-ID resolver and setup key preserved |
| Chipset driver lifecycle | `chips/<driver>/` | `wifit3-drivers` | independent state per adapter, correct bring-up, receive path, channel support, shutdown and reattach |
| Embedded firmware/data | `chips/*/assets/` | `wifit3-firmware` generated module | byte-for-byte checksum parity and provenance/licence retained |
| 802.11 parsing | `dot11/` | `wifit3-protocol` | identical normalized fields and robust malformed/truncated frame handling |
| AP/client models | `models/`, `wlan/station.py`, `wlan/array.py` | `wifit3-types`, `wifit3-wireless` | stable identity, deduplication, updates and multi-device aggregation |
| Channel model and scanning state | `wlan/channels.py`, `interface.py`, `array.py` | `wifit3-wireless` | supported-channel intersection, per-adapter state and timer behavior preserved |
| Passive recon/packet dashboard | `wlan/sink.py`, `packet_stats.py`, `ui/` | `wifit3-wireless`, `wifit3-tui` | event throughput, counters, filters, sort order and rendering parity |
| AP/client fingerprinting | `id/`, `vendors.py`, `product.py`, `ssid.py` | `wifit3-fingerprint` | exact vendor table, update workflow, deterministic lookup results |
| Capture formats | `persist/pcap.py`, `hc22000.py`, `capture_*`, `crack/hc22000_format.py` | `wifit3-storage`, `wifit3-protocol` | existing captures import/export and remain byte/semantically compatible |
| Configuration and settings | `persist/config.py`, `ui/pref.py`, `ui/themes.py` | `wifit3-storage`, `wifit3-tui` | old config loads, defaults preserved, unknown keys handled predictably |
| Capture history and AP state | `persist/ap_state.py`, `capture_history.py`, `save.py` | `wifit3-storage` | no data loss, atomic writes and recovery after interrupted process |
| Vault | `persist/vault.py`, `vault/manager.py`, `ui/screens/vault/` | `wifit3-vault`, `wifit3-storage`, `wifit3-tui` | import, search, annotate, status, verify and display old vault entries |
| Offline analysis/crypto | `crack/`, relevant `dot11/` modules | `wifit3-crypto` | fixed vectors, exact format handling, bounded CPU/RAM and error parity |
| Campaign orchestration | `campaigns/` | `wifit3-audit` | state transitions, cancellation, progress and cleanup retained; active functions safety-gated |
| WEP/WPS/SAE campaign state | `campaigns/wep/`, `campaigns/wps/`, `campaigns/saenguine.py` | `wifit3-audit` | preserve documented state, storage and audit reporting; implementation details restricted to authorized validation |
| External cracking adapters | `vault/tools/` | `wifit3-vault::adapters` | executable discovery, argument-safe process launch, pause/resume/result parsing and graceful absence |
| Linux device setup | `setup/linux.py`, `device/zerocd.py` | `wifit3-platform::linux` | privilege boundary, rules, backup/restore and uninstall parity |
| Windows setup/PnP | `setup/windows.py`, `windows_pnp.py`, `setup/bin/` | `wifit3-platform::windows` | WinUSB/PnP lifecycle; embedded helper only in Windows build if still required |
| macOS setup | `setup/macos.py` | `wifit3-platform::macos` | permission behavior and user-facing guidance |
| Termux setup | `setup/termux.py`, `device/termux_usb.py` | `wifit3-platform::android` | `termux-usb` permission, FD passing, reconnect and no root/proot |
| TUI screens | `ui/app.py`, `screens/*` | `wifit3-tui` | Splash, Scanner, Focus, Vault, error/replug/setup screens and modals |
| UI artwork/themes | `ui/assets/`, `ansi_art.py`, `themes.py`, `colors.py` | `wifit3-assets`, `wifit3-tui` | embedded assets; theme selection and persistence retained |
| Maintainer/dev utilities | `scripts/` | `wifit3-devtools` and Rust integration tests | each script ported, replaced, or explicitly retired with rationale |
| Release and CI | `.github/workflows/*`, `wifit3.spec`, `pyproject.toml` | Cargo manifests + GitHub Actions | Rust-only build and test pipelines; Android release binary added |

### Active wireless workflows

The source tree has campaign modules for deauthentication, PMKID collection, WPS, EvilTwin, WEP, probing and related functions. Keep these represented in the feature ledger so feature parity is honest. Their port must be reviewed as **active wireless functionality**, not treated as ordinary parsing or UI work. Require explicit user-selected authorized test targets, clear warning/confirmation, bounded job lifetime, cancellation, visible transmit status and a safe default that does not initiate disruptive operations automatically. The engineering plan does not prescribe attack sequences or implementation steps.

---

## 3. Target Rust architecture

### 3.1 Cargo workspace and single-executable output

Use a workspace for maintainability, but ship only the `wifit3` executable for each target. Internal crates are statically linked into that executable. No runtime `dlopen`, driver plugins, Python runtime, Node runtime, or per-chip `.so` modules.

```text
wifit3-rs/
├── Cargo.toml                  # workspace; root release profile
├── Cargo.lock
├── rust-toolchain.toml
├── .cargo/config.toml
├── migration/
│   ├── feature-parity.csv
│   ├── driver-parity.csv
│   ├── data-assets.csv
│   ├── developer-tools.csv
│   └── schema-compatibility.md
├── crates/
│   ├── wifit3-types/            # shared IDs, AP/client/job models, typed errors
│   ├── wifit3-protocol/         # frame structures, parsers and protocol encoders
│   ├── wifit3-firmware/         # generated embedded firmware manifest and byte slices
│   ├── wifit3-usb/              # transport trait, handles, endpoint and transfer abstractions
│   ├── wifit3-drivers/          # static registry, driver contract, all chipset modules
│   ├── wifit3-wireless/         # WLAN interfaces, AP/client aggregation, event stream
│   ├── wifit3-fingerprint/      # vendor/OUI/product database and lookups
│   ├── wifit3-storage/          # config, captures, metadata, vault and compatibility
│   ├── wifit3-crypto/           # offline parsing/verification and bounded CPU jobs
│   ├── wifit3-vault/            # vault domain and external-tool adapters
│   ├── wifit3-audit/            # workflow state machines and cancellation
│   ├── wifit3-platform/         # Android/Termux, Linux, Windows, macOS integration
│   ├── wifit3-tui/              # component tree, layout, state, events and screens
│   └── wifit3-devtools/         # maintainer-only CLI and test helpers
├── src/main.rs                 # sole production binary entry point
├── assets/                     # source assets; generated into firmware/assets modules
└── .github/workflows/           # lint/test/build/release and asset verification
```

### 3.2 Dependency direction

```mermaid
flowchart TD
  APP["wifit3 executable"] --> TUI["TUI / component system"]
  APP --> AUDIT["Audit workflow coordinator"]
  APP --> PLATFORM["Platform services"]
  TUI --> WIRELESS["Wireless domain"]
  TUI --> STORAGE["Storage / vault"]
  AUDIT --> WIRELESS
  AUDIT --> PROTO["Protocol + models"]
  AUDIT --> VAULT["Vault / offline jobs"]
  WIRELESS --> DRIVERS["Static driver registry"]
  WIRELESS --> PROTO
  DRIVERS --> USB["USB transport abstraction"]
  DRIVERS --> FW["Embedded firmware/data"]
  PLATFORM --> USB
  STORAGE --> TYPES["Shared domain types"]
  PROTO --> TYPES
  DRIVERS --> TYPES
  WIRELESS --> TYPES
```

Rules:

- `wifit3-types` must not depend on UI, platform or driver implementations.
- `wifit3-protocol` must be pure where possible: no terminal, OS, USB or async-runtime dependency.
- `wifit3-drivers` may depend on protocol, types, firmware and USB traits; it must not depend on the TUI.
- `wifit3-wireless` coordinates drivers but does not import screen/UI types.
- `wifit3-storage` owns file-format compatibility and should not depend on a live USB device.
- `wifit3-audit` coordinates domain services; UI only starts/cancels jobs and renders their events.
- Platform-specific code is isolated behind traits and `cfg(target_os = ...)` modules.
- No circular crate dependencies.

### 3.3 Suggested core contracts

Define and document these contracts before porting large modules:

1. `UsbTransport`: enumerate/open a USB device, expose descriptor identity, claim/release an interface, perform supported control/bulk/interrupt transfers, clear endpoint halt where supported, report disconnect and close resources.
2. `UsbDeviceHandle`: owns the platform handle and its lifetime. It must not be freely cloneable unless the underlying backend explicitly supports shared ownership and synchronized access.
3. `DriverDescriptor`: stable chipset key, supported VID:PID entries, product labels, supported bands/channels, required firmware assets, platform capability flags, and a static constructor.
4. `ChipDriver`: per-device instance with explicit attach/bring-up, receive lifecycle, channel configuration, transmit abstraction, event callback/sink, disconnect handling and deterministic shutdown.
5. `DeviceManager`: static registry lookup, duplicate VID:PID resolution, per-device instances, attach/detach/replug state and multi-adapter aggregation.
6. `WirelessEvent`: typed AP/client/frame/statistics/device events; bounded queues and backpressure policy.
7. `AuditJob`: explicit state machine, progress, cancellation token, target scope and completion/error result.
8. `StorageRepository`: atomic save/load, schema version and compatibility/migration logic.
9. `PlatformSetup`: permission/setup/uninstall capabilities; unsupported operations return typed capability errors rather than silently succeeding.

Do not leak PyUSB-shaped objects, Python exception semantics or dynamic import patterns into Rust interfaces.

---

## 4. USB architecture: make-or-break subsystem

### 4.1 Current Termux behavior to preserve

`src/wifit3/device/termux_usb.py` currently:

- lists visible USB node paths through `termux-usb -l`;
- requests permission per device with `termux-usb -r`;
- starts a callback and transfers the granted descriptor over an AF_UNIX socket using `SCM_RIGHTS`;
- keeps one entry and one USB backend context per granted FD;
- checks descriptors for hangup/error and removes stale entries;
- polls for device arrival/departure in the background;
- applies retry backoff after denied/failed permission requests;
- aggregates multiple device contexts;
- avoids blocking the UI while waiting on USB permission.

All those semantics are part of the Termux port's behavior. A simplified “run termux-usb once at startup” implementation is not feature parity.

### 4.2 Android FD bridge in the Rust executable

Implement an internal-only command mode such as `wifit3 __termux-usb-callback --socket <path>`. The normal executable and callback mode must use the same built artifact. The callback process reads the environment-provided granted FD and sends it through a Unix-domain socket using ancillary FD passing. The parent receives the descriptor, validates the control message, adopts ownership exactly once and closes it on every failure path.

Important implementation requirements:

- Use argument arrays with `std::process::Command`; do not shell-interpolate device paths or callback arguments.
- Bind the socket before spawning the permission command to avoid callback races.
- Use a unique socket path under the Termux prefix/runtime temp location, restrictive permissions, cleanup on every exit and a bounded timeout.
- Validate ancillary message length, credentials/peer expectations where feasible, and received FD count.
- Never accidentally close an FD still owned by a live USB context.
- Handle denial, timeout, process exit, malformed callback, stale socket, unplug and replug.
- Keep the permission watcher independent from the TUI event loop.
- Do not busy-loop; retain bounded exponential retry behavior.
- Keep each granted device context independent, then aggregate device enumeration at the manager boundary.

### 4.3 USB backend decision gate

Do not assume `nusb` automatically solves Android Termux. Its supported platform set does not establish compatibility with Termux's permission-granted FD handoff. Evaluate these approaches with a small proof of concept:

**Option A — pure Rust backend:** implement the Android USBFS/FD path natively in Rust, with an explicit transport implementation for the required descriptor and transfer operations. This best satisfies a strict pure-Rust goal but has the largest correctness burden. It must pass device discovery, descriptor parsing, interface ownership, transfers, timeout, disconnect/replug and multi-device tests before it becomes the chosen architecture.

**Option B — statically linked libusb compatibility layer:** build/patch libusb for Android and link it statically into the Rust executable, while the Rust bridge owns the `termux-usb` permission and descriptor handoff. This can still ship as one executable and avoids requiring a separate app-specific `.so`, but it is not a strictly 100% Rust implementation because the USB engine contains C. Record that trade-off explicitly; do not describe it as pure Rust.

**Option C — desktop backend versus Android backend:** use a Rust-native USB backend on desktop and a separate Android-specific implementation. This is acceptable if both satisfy the same `UsbTransport` contract and both are fully included in the one executable.

The selected option must be based on a tested spike, not preference. Decision record must include API coverage, supported platforms, binary dependencies, Android ROM compatibility, test results and maintenance cost.

### 4.4 Desktop backends

- Linux: device permission model, interface claiming, kernel-driver ownership/conflict detection and disconnect handling.
- Windows: WinUSB binding, PnP arrival/removal and ZeroCD handling; never assume Linux USB node semantics.
- macOS: USB authorization and system permission handling.
- Android/Termux: `termux-usb`, callback FD bridge, no root/proot and no Linux udev/modprobe operations.

Do not put Linux-specific setup assumptions in the generic USB layer.

---

## 5. Driver migration program

### 5.1 Full static catalogue

The audited tree contains 29 directories under `src/wifit3/chips/`: 27 driver packages and two existing shared bases. The Rust `DriverRegistry` must include all of them explicitly.

**Atheros (1)**
- `ar9271_v2`

**MediaTek (5)**
- `mt7601u`
- `mt76x0u`
- `mt76x2u`
- `mt7921au`
- `mt7925au`

**Ralink / RT2x00 (7)**
- `rt2500usb`
- `rt2870`
- `rt3070`
- `rt3572`
- `rt5370`
- `rt5372`
- `rt5572`

**Realtek (14)**
- `rtl8187`
- `rtl8188eus_dkms`
- `rtl8188ftv_dkms`
- `rtl8192cu`
- `rtl8192eu`
- `rtl8192fu`
- `rtl8812au_dkms`
- `rtl8814au_dkms`
- `rtl8821au_dkms`
- `rtl8821cu_dkms`
- `rtl8822bu_dkms`
- `rtl8822cu`
- `rtl8852au`
- `rtl8922au`

**Existing shared bases (2)**
- `rtl88xxau_base`
- `rtw88_base`

Keep the two shared bases because they already exist in the source and are part of several driver paths. Do not create new generic cross-chip bases just because two chips look similar. The current porting methodology explicitly warns that apparently identical register sequences diverge and can introduce regressions when merged.

### 5.2 Per-chip work package

Every driver gets its own migration issue/PR and its own `migration/driver-parity.csv` row. Required contents:

1. Source driver provenance: exact Linux mainline tag or vendor/DKMS commit.
2. Original chipset package path and complete file list.
3. Every VID:PID, product mapping, shared-ID ambiguity and resolver.
4. Firmware and non-firmware binary assets, checksums and licence references.
5. Register constants, tables and branch conditions mapped to source C references.
6. Driver state model and per-device state ownership.
7. Bring-up, warm/cold attach, channel, RX, TX and shutdown behavior mapped to Rust functions.
8. Every path/branch in the relevant C source accounted for; not just the path observed on one adapter.
9. Replay/golden fixtures and Rust regression tests.
10. Hardware verification record, platform tested, adapter tested, limitations and grade.

### 5.3 Migration order

Order is based on dependency and diagnostic value, not a claim that the first driver is “most important”. Use one representative with a strong existing baseline from each major family to validate the core contract, then expand within that family. The final release still requires every driver.

**Wave A — contract and reference driver:** validate the USB/driver interfaces and test harness with one well-documented driver; ensure the method supports cold and warm lifecycle where applicable.

**Wave B — Ralink family:** port each RT2x00 package independently; verify family-specific shared register/data behavior without merging driver identities.

**Wave C — MediaTek family:** cover MT7601U, MT76x0U, MT76x2U, MT7921AU and MT7925AU, preserving each package's MCU/firmware and attach behavior.

**Wave D — Realtek 802.11n/legacy family:** RTL8187, RTL8188EUS, RTL8188FTV, RTL8192CU, RTL8192EU and RTL8192FU.

**Wave E — Realtek 802.11ac/ax/be family:** RTL8812AU, RTL8814AU, RTL8821AU, RTL8821CU, RTL8822BU, RTL8822CU, RTL8852AU and RTL8922AU.

**Wave F — full sibling/variant audit:** review every branch, VID:PID alias, silicon cut, EFUSE/EEPROM path, thermal/power path, channel capability and device-specific quirk not exercised by the representative card.

The precise per-driver order should be confirmed after the source capture and test fixture audit. Never claim a driver works on Android solely because the equivalent desktop backend passed.

### 5.4 Driver correctness rules inherited from upstream documentation

- The corresponding kernel/vendor C source is the implementation reference; a USB capture is a verification oracle, not a source from which to copy unexplained bytes.
- Preserve source ordering where device state can be affected by read/write order.
- Do not omit a branch merely because the currently owned physical card does not trigger it. Keep the real runtime condition and unit-test the branch when possible.
- Do not hardcode one adapter's EFUSE, EEPROM, MAC, cut, crystal, thermal or power values.
- No module-global mutable state shared between two instances of the same chipset.
- Make warm/cold attach behavior explicit and test repeated app launches.
- Keep RX processing off the TUI event loop; use a bounded reader/channel strategy that prevents UI load from starving capture.
- Treat disconnect as a normal lifecycle event, not an unhandled exception.
- Keep frame parsing and device-specific RX descriptor decoding separable.
- Do not write one-time EFUSE/EEPROM fuses. Preserve the repository's existing prohibition.
- Any change to the driver contract requires a full regression run across existing driver packages.

### 5.5 Registry and linker guarantees

Python currently discovers driver packages through a package walk and imports a driver only after a matching VID:PID. The Rust executable must replace that with a static registry.

The registry must contain:

- stable chipset key;
- exact set of VID:PID entries;
- product descriptions and setup keys;
- constructor function/reference;
- firmware/data dependencies;
- capability metadata;
- platform availability and known limitations.

Use an explicit generated table or a compile-time macro that expands to direct static references. Do not depend on runtime dynamic library loading. Link-time dead-code elimination must not remove a driver simply because CI hardware is absent. A registry completeness test must assert the expected exact catalogue and driver count, not merely “non-empty”.

---

## 6. Protocol, models and wireless engine

### 6.1 `dot11/` → `wifit3-protocol`

Port the 27 source paths in this group, including packet representation, parser, information elements, RSN/WPA/EAP/EAPOL, WSC, SAE-related structures, PMF, channel switching, BTM/CSA, AES-CMAC and WEP primitives.

Requirements:

- use checked slices and explicit endianness;
- validate length before every offset access;
- preserve FCS/no-FCS conventions consistently;
- handle unknown information elements without panicking;
- preserve raw bytes when a parser encounters an extension it does not understand;
- ensure malformed frames cannot create unbounded allocations or CPU loops;
- build parser golden tests from anonymized frame fixtures;
- compare normalized parser output with Python on the same fixtures.

### 6.2 `models/` → `wifit3-types`

Port the AP, client, device, handshake, identity and job types. Define stable IDs and explicit update semantics. Decide which values are owned, shared or reference-counted; do not scatter `Arc<Mutex<_>>` as a substitute for a domain model.

### 6.3 `wlan/` → `wifit3-wireless`

Port:

- adapter/interface aggregation;
- channel support and channel state;
- AP and client registry;
- station handling;
- duplicate-frame/event suppression;
- packet sink and fan-out;
- packet statistics;
- interface leases and state transitions;
- WEP capture storage where applicable.

Use a bounded async event pipeline. Define explicit policies for slow consumers: coalesce replaceable telemetry, count drops, and never silently discard critical device-disconnect or job-state events. Ensure one adapter's error does not collapse unrelated adapter state.

---

## 7. Persistence and data compatibility

The port must not force users to start with an empty vault.

### 7.1 Inventory existing data formats

Audit every reader/writer in `persist/`, `vault/` and `crack/` and record:

- configuration TOML keys and defaults;
- platform-specific data/config/cache paths;
- AP state and metadata schema;
- capture history and timestamps;
- PCAP/PCAPNG inputs and output conventions;
- HC22000/hashline import/export;
- WPS/SAE capture metadata;
- vault entry fields, status values, annotations and credential records;
- wordlist and probed-SSID files;
- job history/progress persistence;
- file naming, backup and temporary-file behavior.

Do not assume SQLite unless the source uses it. Preserve the actual current file formats.

### 7.2 Compatibility strategy

- Rust reads existing Python-generated files before it writes any replacement format.
- Keep stable filenames, extensions and field semantics by default.
- Add explicit schema versions for any new Rust-only format.
- Unknown config keys must be retained or reported safely, not silently dropped.
- Write via temp file + fsync where appropriate + atomic rename.
- Protect secrets/credentials with restrictive file permissions where supported.
- Test interrupted writes and corrupted partial records.
- Provide backup before any one-way conversion.
- Never rewrite imported capture bytes unnecessarily.

### 7.3 Golden compatibility suite

Create sanitized fixtures for each persisted format. For each fixture:

1. parse with Python baseline and record normalized domain output;
2. parse with Rust and compare normalized output;
3. write back using Rust;
4. reopen the Rust output with Rust;
5. compare with the original or document intentional canonicalization;
6. verify no identifiers or real user network data entered the repository.

---

## 8. Offline analysis and job management

### 8.1 `crack/` → `wifit3-crypto`

Migrate pure parsing, offline validation, format conversion and cryptographic verification into isolated Rust modules. Define stable input/output types, deterministic test vectors and bounded CPU/memory usage. Avoid coupling the cryptographic functions to USB, TUI or storage paths.

Port fixed vectors and regression tests before replacing live callers. Use established Rust cryptographic primitives where possible, but verify algorithm parameters, byte ordering and serialization with known vectors rather than assuming similarly named APIs are interchangeable.

### 8.2 `vault/` → `wifit3-vault`

Split the vault domain from tool adapters:

- domain layer: capture entries, identity, status, annotations, result association and history;
- job layer: queued/running/paused/cancelled/failed/completed states;
- adapter layer: CPU worker and optional external tools;
- presentation layer: emitted events, not UI references.

For external programs, use `Command` with explicit argument vectors, controlled working directories, bounded output capture, cancellation and process cleanup. Do not interpolate user-controlled paths into a shell command. Hashcat/Hashtopolis are integrations; a one-binary wifit3 build does not imply those external tools are embedded. Their absence must degrade gracefully with a precise UI explanation.

### 8.3 CPU and mobile resource policy

- Use `spawn_blocking` or a bounded worker pool for CPU-heavy operations; never block the async runtime or TUI renderer.
- Provide cancellation and progress checkpoints.
- Use configurable worker ceilings, with mobile-safe defaults.
- Avoid automatic “use all CPU cores” behavior on low-RAM Android.
- Measure RSS, CPU, battery/thermal behavior and cold-start time on representative devices.
- Test process shutdown while a worker is active; do not leave orphaned child processes.

---

## 9. Campaign/workflow orchestration and safety policy

`campaigns/` includes workflow families such as deauth, decloak, EvilTwin, PBC, PIN, PMKID, probing, verification, WEP and WPS. Port the **workflow engine architecture** as explicit state machines with typed events, cancellation, target scope, timeouts, cleanup and audit logs.

The TUI must never own the workflow logic. Closing a modal must not accidentally detach a running job; cancelling a job must release resources and return the device to a known state.

Active wireless functions require an additional safety design review:

- passive observation is the default startup mode;
- active tasks require explicit user action and explicit authorized target selection;
- show the selected adapter, target scope and impact class before execution;
- have a global stop/cancel path;
- apply conservative rate/time bounds and avoid automatic retries that can disrupt bystanders;
- make background/automatic active execution opt-in and visible;
- record task start/stop/result without logging credentials or private network identifiers unnecessarily;
- test only against controlled equipment and networks the operator owns or is authorized to assess.

This is a release-policy requirement, not merely a README disclaimer.

---

## 10. TUI migration: Textual → native Rust UI

### 10.1 Do not translate screens as terminal print statements

The current UI has substantial stateful behavior: Splash/device discovery, Scanner filtering and sorting, Focus view, packet dashboard, client list, campaign controls, Vault browsing, job panes, modals, themes, clipboard and terminal-aware setup prompts.

Ratatui is a rendering/widget toolkit, not a direct replacement for Textual's full reactive component framework. Build an internal retained component/state layer above Ratatui so screens do not become one giant `draw()` function.

### 10.2 TUI subsystems

1. **Application state:** one root model for device state, selected adapter, screen route, AP selection, preferences, vault and jobs.
2. **Component tree:** parent/child composition, reusable components, stable IDs and local component state.
3. **Layout:** responsive constraints, row/column, panels, split views, scroll areas and breakpoints. Evaluate Taffy or an internal constraint engine; do not claim full CSS Flexbox if only Ratatui constraints are used.
4. **Renderer:** render to a buffer and let Ratatui/Crossterm present the diff efficiently.
5. **Event loop:** keyboard, mouse, resize, timer, device, wireless and job events; prioritize shutdown and disconnect events.
6. **Focus manager:** tab order, modal focus trapping, focus restoration and keyboard-only navigation.
7. **Theme system:** named theme definitions, semantic colors, contrast checks and persisted theme selection.
8. **Widgets:** AP table, signal bar, logs, packet dashboard, client list, capture/vault table, job pane, text input, selection list, modal, toast and progress view.
9. **Terminal lifecycle:** raw mode, alternate screen, panic hook and guaranteed terminal restoration on normal exit, panic or signal.
10. **Text/Unicode:** grapheme width, truncation, ANSI artwork, color capability detection and narrow terminal behavior.
11. **Clipboard/path picker:** platform-specific adapters with graceful fallback.

### 10.3 Screen migration order

- Splash: device list, permission/help messages, adapter select and bring-up progress.
- Scanner: live AP table, filters, sorting, channel/status summary and packet dashboard.
- Focus: selected AP, client list, capture/vault association, logs, safe task controls and verify menus.
- Vault: list, detail, handshakes, hashlines, job pane, import/add credential modals and filters.
- Shared UI: confirmation/error dialogs, replug, setup errors, preferences, themes, toasts, clipboard, path picker.

Every screen must have keyboard navigation and narrow-screen tests. Mouse support is additive, not mandatory for basic operation.

---

## 11. One-binary packaging contract

### 11.1 What is embedded

The release executable must include:

- all 27 chipset implementations;
- both existing shared driver bases;
- all 26 logical firmware entries and all required chipset data files;
- static VID:PID registry and product metadata;
- vendor/OUI fingerprint data currently represented by `id/vendors.py`;
- default password/wordlist assets that are part of the application;
- ANSI logos, adapter art, themes and other UI assets;
- platform-specific installer/helper resources only in the matching platform build;
- version/build metadata and licence/provenance notices.

### 11.2 What is not realistically embedded

- Android's Termux:API app and Android OS permission service;
- the `termux-usb` command supplied by the installed Termux:API package;
- OS-level drivers such as WinUSB/USB host services;
- optional external tools such as Hashcat or remote Hashtopolis services.

The one-binary promise applies to the wifit3 application and its own driver/firmware/assets, not to the operating system or external third-party programs.

### 11.3 Generated asset manifest

Add a build-time generator that emits a checked manifest containing:

- logical asset ID;
- source path;
- asset kind (firmware, register table, vendor DB, ANSI art, helper binary, wordlist);
- byte length;
- SHA-256;
- chipset/platform association;
- source provenance;
- redistribution licence reference;
- whether included in every target or conditionally included.

The generator must fail if an expected file disappears, a checksum changes unexpectedly, or an asset lacks provenance. Build output exposes an internal self-test that verifies embedded hashes without enumerating USB hardware.

### 11.4 Binary layout and linking

- One executable per OS/architecture, not one universal file for all operating systems.
- Linux: choose a static/musl strategy only after confirming the chosen USB backend and libc dependencies support it. If using a static libusb backend, ensure its build and licensing are accounted for.
- Android: build `aarch64-linux-android` with the NDK toolchain; target Android's Bionic environment. Verify the USB bridge and Termux command invocation on real Termux.
- Windows: use the correct MSVC/Windows target and include only Windows helper assets.
- macOS: build Intel + Apple Silicon slices and merge/test universal2 only if all native dependencies contain both architectures.
- Release profile: LTO, one codegen unit, strip symbols and optimize for size after correctness is established. Do not use aggressive optimization to hide UB or driver timing mistakes.

Keep `panic = "unwind"` during development so terminal restoration and cleanup can run; review whether `abort` is appropriate only for final release and only with a deliberate panic strategy.

---

## 12. Test and verification strategy

### 12.1 Test inventory and ownership

The current tree has 518 files under `tests/`, including 327 chipset test files. Port test semantics and fixture coverage, not merely the filenames. Some tests are pure unit tests, some test driver contracts, some replay captures and some require physical hardware. Label each test `unit`, `golden`, `replay`, `integration`, `platform`, `hardware` or `manual`.

### 12.2 Test layers

**Layer 1 — pure unit tests**

- frame and IE parsers;
- model identity and state transitions;
- channel calculations;
- deduplication and counters;
- config, serialization and persistence;
- error mapping and CLI parsing;
- fingerprint database lookup;
- firmware manifest/hash validation.

**Layer 2 — golden parity tests**

- same anonymized input fixture through Python and Rust;
- compare normalized model/parser output;
- compare capture and hashline format output;
- compare state transition sequences;
- maintain intentional-difference records with rationale.

**Layer 3 — mocked transport tests**

- USB descriptors, control/bulk/interrupt transfer abstraction;
- timeouts, short transfers and endpoint failures;
- device gone, reconnect and multiple handles;
- permission denied, permission timeout and FD transfer failure;
- callback and Unix socket cleanup;
- two instances of the same chipset without shared mutable state.

**Layer 4 — replay tests**

- keep the existing chipset USB capture/replay fixtures and verifier concepts;
- replay every available capture, not only one “happy path”;
- drive the driver's own public bring-up/channel/read/write paths through the test harness;
- compare the implementation's observable USB behavior to the reference while allowing documented asynchronous traffic;
- mutation tests must prove the verifier notices changed table values, reordered operations and missing reads;
- replay success is necessary but not proof of hardware timing correctness.

**Layer 5 — platform integration tests**

- Android Termux binary launch, `--version`, `--list-usb`, permission acceptance/denial, unplug/replug, multiple devices;
- Linux device permission and kernel-driver-conflict diagnostics;
- Windows WinUSB/PnP/ZeroCD lifecycle;
- macOS USB authorization behavior.

**Layer 6 — controlled hardware validation**

- one card for every supported chipset package;
- cold start and repeated warm attach where applicable;
- per-band RX baseline and supported-channel coverage;
- sustained soak and reconnect;
- device shutdown and resource release;
- only controlled, explicitly authorized test networks for any active validation;
- record test hardware, OS/kernel/ROM, date, result, sample size and known limitations.

**Layer 7 — actual binary smoke tests**

Run the built release executable—not `cargo test` alone—to validate:

- `--version` and help;
- embedded driver count exactly equals expected catalogue;
- all firmware/data hashes pass;
- UI can render in a headless test mode;
- no Python/Node runtime is invoked;
- expected dynamic library dependencies are absent or explicitly allowed;
- Android callback mode can be launched as a child of the same executable.

### 12.3 Regression gates

- no driver is missing from registry;
- no existing supported VID:PID disappears;
- no firmware byte changes without a documented reason;
- no user-data format becomes unreadable;
- no panic on malformed packet or device removal;
- no terminal left in raw mode on exit;
- no unbounded queue or worker growth during sustained scan;
- no hanging child process after cancellation;
- no active operation begins automatically on launch;
- no real SSID/BSSID/MAC/credential appears in committed fixture/log.

---

## 13. CI/CD and release pipeline

Replace Python CI and PyInstaller release packaging with Rust workflows. Keep a Termux-specific job; the current workflow tests Termux detection and wheel metadata but does not publish a Termux executable.

### 13.1 Pull request CI

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets --all-features -- -D warnings`
3. `cargo test --workspace`
4. run integration tests for the USB mock backend;
5. exact driver-registry count and VID:PID snapshot;
6. asset manifest generation/check and firmware SHA-256 verification;
7. golden parser/storage compatibility tests;
8. Linux x86_64 compile;
9. Android ARM64 cross-compile;
10. dependency/license audit (`cargo deny` or equivalent);
11. `cargo audit` or equivalent vulnerability scan;
12. verify no forbidden dynamic plugin loading and no Python runtime invocation in release paths.

### 13.2 Release matrix

| Runner/build target | Artifact |
|---|---|
| Linux x86_64 | `wifit3-linux-x64` |
| Linux ARM64 | `wifit3-linux-arm64` |
| Android ARM64 / NDK | `wifit3-android-arm64` |
| Windows x86_64 | `wifit3-windows-x64.exe` |
| macOS universal2 | `wifit3-macos-universal` |

Each build must:

- verify tag/version;
- build release profile;
- run artifact `--version` and headless `--self-test`;
- validate embedded driver and asset counts;
- inspect dynamic library dependencies;
- generate checksums and build metadata;
- attach licence notices and source references;
- upload one executable per target.

Android release validation needs a real Termux device lane in addition to the cross-compile. Cross-compilation alone does not test Termux permission flow.

### 13.3 Provenance and reproducibility

- Pin Rust toolchain and dependency lockfile.
- Record target triple, toolchain version, commit SHA and build flags.
- Build from a clean checkout.
- Publish SHA-256 for every artifact.
- Preserve GPL-2.0-only source obligations and firmware vendor licences.
- Keep a source archive and all build scripts alongside binary release assets.

---

## 14. Security, reliability and maintainability review

1. **Memory and bounds:** parsers must reject malformed lengths safely; no unchecked offsets from USB/frame bytes.
2. **FD ownership:** every Android descriptor has one owner; close exactly once; no use-after-close or leak.
3. **Concurrency:** no global mutable state for per-device driver state; use clear ownership and bounded channels.
4. **Process safety:** never pass user-controlled text through a shell; use explicit executable and argument vectors.
5. **Filesystem:** validate imported paths; use atomic writes; avoid world-readable credential/capture files.
6. **Logging:** redact sensitive values; never log captured credentials or full private network identifiers by default.
7. **USB errors:** distinguish denied permission, no device, busy interface, unsupported chipset, disconnect, transfer timeout and firmware/bring-up failure.
8. **Terminal safety:** always restore TTY state even on panic or signal.
9. **Wireless safety:** passive by default; active functions explicit, target-scoped, visible, cancellable and tested only under authorization.
10. **Licence provenance:** GPL-2.0-only code and vendor firmware redistribution must remain distinguishable in source and release bundles.
11. **Driver hardware risk:** do not write EFUSE/EEPROM fuses; hardware testing can brick adapters, so only use test devices the operator can afford to lose.
12. **Upstream maintenance:** preserve source C references, per-chip documentation and maintainers' ability to update driver ports when upstream changes.

---

## 15. Performance and footprint plan

No honest binary-size or RAM target can be guaranteed before a Rust prototype is measured. The 7.34 MiB of chipset binary assets plus ~1.96 MiB vendor data and platform-specific support assets already contribute a non-trivial minimum before code and UI. The Windows helper executables are platform-specific and should not be included in Android/Linux artifacts.

Measure Python baseline and Rust build using the same device, adapter, terminal size, workload and observation window:

- executable size (compressed release artifact and on-disk size);
- cold-start time and warm-start time;
- idle RSS after the TUI stabilizes;
- scanning RSS and CPU;
- one adapter versus multiple adapters;
- peak memory during capture/vault load;
- CPU worker concurrency and cancellation;
- sustained event rate, dropped/coalesced UI events and RX reader lag;
- Termux battery/thermal behavior;
- no-adapter startup behavior;
- device disconnect/reconnect resource recovery.

Use LTO, strip, codegen-units and asset compression only after measurements. Do not compress firmware in a way that changes the bytes sent to hardware; decompress into memory if a compressed embedded representation is chosen.

---

## 16. Phased execution plan and exit criteria

### Phase 0 — Freeze and machine-readable inventory

**Work:** pin commit; generate complete tree manifest; identify all runtime modules, tests, scripts, data assets, licenses, driver source provenance, supported IDs and known limitations. Build `feature-parity.csv`, `driver-parity.csv`, `data-assets.csv`, `developer-tools.csv`.

**Exit:** every tracked runtime file, driver directory, test file, asset and developer script has an owner/disposition. No unknown assets or unexplained omissions.

### Phase 1 — Rust skeleton and build matrix

**Work:** create Cargo workspace, toolchain pin, app CLI, logging, typed errors, release profile, CI skeleton and artifact self-test. Create only the static registry metadata initially; do not claim drivers ported yet.

**Exit:** all release targets compile a minimal executable; the Android ARM64 artifact launches on Termux and prints version/help without Python.

### Phase 2 — Android USB proof of concept

**Work:** implement internal callback mode, FD transfer, FD ownership, device listing, permission denial/timeout/backoff, unplug/replug and multi-device context. Decide pure Rust vs statically linked libusb path via written ADR.

**Exit:** the executable can discover and hold an authorized USB device on real Termux, recover from disconnect, and pass mocked fault-injection tests. No full chipset migration before this gate.

### Phase 3 — Domain model and protocol compatibility

**Work:** port `models/`, `dot11/`, simple `id/` logic and frame normalization. Add Python-vs-Rust golden tests.

**Exit:** all existing anonymized parser/model fixtures match; malformed input is panic-free; no UI or USB dependency leaks into protocol.

### Phase 4 — Device manager and driver contract

**Work:** implement static registry, VID:PID resolution, driver instance ownership, async lifecycle and generic transport. Preserve ambiguous/shared VID:PID resolver logic.

**Exit:** exact 27 driver keys + 2 base modules are expected by tests; each VID:PID maps to the same logical package; mock transport can instantiate and cleanly close test drivers.

### Phase 5 — Driver-family migration

**Work:** port driver packages in waves and one package per review unit. Reuse each chip's documentation, source C, firmware provenance and replay fixtures. Add exact status per driver.

**Exit:** every driver compiles, passes its unit/replay suite and has a hardware status; no unported branches hidden behind misleading support claims. Drivers with missing hardware validation remain explicitly “compiled/replay-tested, hardware validation pending”.

### Phase 6 — Wireless engine and watchers

**Work:** port `wlan/`, `watchers/`, packet fan-out, multi-adapter aggregation, dedupe and device events.

**Exit:** mock and replay loads demonstrate bounded queues, stable state, no UI starvation and independent adapter failure handling.

### Phase 7 — Persistence, fingerprint and compatibility

**Work:** port config, capture history, PCAP, HC22000, AP state, vault and metadata; embed vendor data; implement schema compatibility.

**Exit:** old user data opens; round-trip/golden tests pass; interrupted writes recover; vendor lookup output matches.

### Phase 8 — Offline analysis, vault and external adapters

**Work:** port offline crypto/format modules and vault job states; add safe child-process adapters for optional external tools; bound CPU resources.

**Exit:** known vectors pass; job cancellation/cleanup passes; absence of optional tools is handled cleanly; no external tool is misrepresented as embedded.

### Phase 9 — Audit workflow orchestration

**Work:** port campaign state machines and reporting at the workflow boundary, with explicit authorization and impact controls. Keep UI independent of implementation.

**Exit:** all workflows in the feature ledger have an implementation status and controlled test plan; active jobs cannot start automatically; cancellation releases resources.

### Phase 10 — Platform setup

**Work:** Linux, Windows, macOS and Termux setup abstractions; platform capability detection; Windows helper asset handling; remove Python-specific startup paths.

**Exit:** each OS reports accurate supported setup actions; Termux requires no root/proot/Python; unsupported operations are explicit.

### Phase 11 — TUI replacement

**Work:** build component/state/event/focus/theme layer; migrate Splash, Scanner, Focus, Vault and shared widgets; embed assets.

**Exit:** screen and widget parity checklist passes; keyboard-only navigation works; terminal restores after panic/exit; rendering does not block device I/O.

### Phase 12 — Maintainer tooling and documentation

**Work:** port/replace 205 developer scripts; move hardware/replay tools to Rust dev binaries/tests; update driver docs, Termux docs, supported hardware, firmware manifest, feature matrix and contributor guide.

**Exit:** every old script has a disposition; there are no undocumented Python runtime dependencies; contributors can add a driver using Rust instructions.

### Phase 13 — Single-binary packaging and release hardening

**Work:** static registry link guarantee, embed all assets, target-specific helper inclusion, static-link strategy, checksums, SBOM/licence review and GitHub release matrix.

**Exit:** each artifact is one executable; expected driver count and asset hash validation pass; no unapproved runtime libraries, Python or Node are required; Termux artifact tested on hardware.

### Phase 14 — Cutover and upstream synchronization

**Work:** compare Rust against pinned Python baseline; publish limitations; retain Python reference branch until signoff; establish upstream merge/rebase policy and per-driver source version updates.

**Exit:** feature ledger is fully accounted for; no critical regression; every supported claim has evidence; migration owners approve cutover.

---

## 17. Required planning artefacts in the Rust repository

Create these before implementation becomes large:

- `migration/BASELINE.md` — repository URL, commit SHA, version, source ancestry and audit notes.
- `migration/feature-parity.csv` — every feature and its Rust implementation/test state.
- `migration/driver-parity.csv` — 27 drivers, source C version, VID:PIDs, assets, replay and hardware status.
- `migration/data-assets.csv` — all binary/text assets, hashes, provenance, licence and inclusion target.
- `migration/developer-tools.csv` — all 205 scripts and their port/replace/retire decision.
- `migration/schema-compatibility.md` — persisted formats, field maps, versioning and migration test references.
- `migration/platform-matrix.md` — OS/arch USB and setup capability matrix.
- `docs/architecture.md` — crate boundaries and lifecycle diagrams.
- `docs/USB-ANDROID.md` — FD/permission/Termux behavior and tested ROM/device matrix.
- `docs/DRIVER-PORTING.md` — Rust driver contract and chip-specific port method.
- `docs/RELEASE.md` — artifact matrix, build provenance and one-binary definition.
- Per-driver docs retaining original source references, evidence and limitations.

---

## 18. Risks and decision log

| Risk | Severity | Why it matters | Required mitigation / decision |
|---|---|---|---|
| Termux FD and USB context behavior | Critical | All hardware support depends on Android permission handoff | Build and validate USB spike first; ADR for pure Rust vs static libusb |
| Incorrect driver port despite compiling | Critical | Device may not initialize, may lose RX or become unstable | C source mapping, replay fixtures, per-driver hardware evidence |
| Missing drivers from linker | High | App launches but cannot recognize hardware | explicit registry and exact-count self-test |
| Firmware omission or licence error | High | hardware fails to initialize or binary redistribution is non-compliant | generated manifest, checksum and provenance gate |
| Incomplete parser parity | High | AP/client classification and capture interpretation regress | golden fixtures and malformed-input tests |
| Old vault/config incompatibility | High | users lose history or cannot access credentials/captures | read-old/write-compatible, atomic persistence and backups |
| TUI event-loop starvation | High | scan loses events or app appears frozen | separate RX processing, bounded event pipeline and performance tests |
| Android ROM/kernel variance | High | USB permissions and kernel driver binding differ | real-device matrix and explicit compatibility status |
| Desktop setup regressions | Medium/High | Windows/Linux/macOS no longer claim USB device correctly | per-platform integration runners and rollback tests |
| Oversized binary | Medium | distribution and update friction | measure first; conditionally embed platform-only helper binaries |
| External tool assumptions | Medium | optional cracking UI reports false success/failure | adapters and clear capability detection; do not imply included binary |
| Upstream drift | High | fork diverges while Rust work is underway | pinned baseline plus scheduled upstream change review |
| Incomplete maintainer utilities | Medium | future drivers become hard to validate | explicit inventory and disposition for all 205 scripts |

### Decision log template

For every unresolved architectural decision, record: context, options, constraints, experiment, measurements, decision, rejected alternatives, consequences and date. The Android USB backend must have an ADR before Phase 5 begins.

---

## 19. Definition of Done

The Rust port is not “done” when it builds. It is done only when all of the following are true:

### Source and feature completeness
- [ ] All runtime Python modules have a Rust implementation or an explicitly accepted disposition.
- [ ] All feature groups are accounted for in `feature-parity.csv`.
- [ ] All 27 chipset driver packages are represented in Rust.
- [ ] Both shared bases are represented.
- [ ] All 205 maintainer scripts have a Rust replacement, test/tool equivalent or documented retirement decision.
- [ ] No Python runtime path remains in the production executable.

### One-binary integrity
- [ ] Driver registry is static and complete.
- [ ] Firmware and required assets are embedded.
- [ ] Embedded asset hashes match the manifest.
- [ ] No driver plugin directory or per-chip shared library is required.
- [ ] No app-specific external `.so` is required for the selected release USB backend.
- [ ] Only OS/Android services and explicitly optional third-party tools remain external.
- [ ] Each platform release consists of one wifit3 executable.

### Functional correctness
- [ ] Parser/model golden tests pass.
- [ ] Storage compatibility tests pass against real anonymized legacy fixtures.
- [ ] USB mock/fault tests pass.
- [ ] Driver replay tests pass for all available fixtures.
- [ ] Hardware support claims are backed by dated evidence.
- [ ] Multi-device, detach/replug and shutdown tests pass.
- [ ] TUI navigation, focus, modal and terminal restoration tests pass.
- [ ] Job cancellation and external process cleanup pass.

### Platform and release
- [ ] Android ARM64 executable runs in Termux without Python/proot/root.
- [ ] Termux USB permission/FD path has real-device test evidence.
- [ ] Linux, Windows and macOS builds pass their target smoke tests.
- [ ] Release dependencies are reviewed; embedded firmware licences are preserved.
- [ ] Checksums, source code and build provenance are published.
- [ ] README, Termux guide, supported hardware matrix, firmware provenance and contributor docs are updated.

### Safety and maintenance
- [ ] Passive mode is the startup default.
- [ ] Active wireless jobs require explicit target selection and confirmation.
- [ ] Every active job can be stopped and cleans up its resources.
- [ ] Logs and test fixtures contain no real private network identifiers or credentials.
- [ ] Upstream synchronization policy and driver source provenance are documented.

---

## 20. Immediate implementation order

Do these in order; do not start with TUI redesign or attempt to port all chipset code at once:

1. Freeze the audited commit and generate the four migration manifests.
2. Build a minimal Rust executable for `aarch64-linux-android` and run it inside Termux.
3. Prove `termux-usb` callback/FD transfer from the same executable.
4. Complete the USB backend ADR and test the chosen backend on real hardware.
5. Implement domain types, error model, protocol golden tests and static driver registry.
6. Port one representative driver per family with its verification harness.
7. Expand to every driver one package at a time.
8. Port WLAN engine and persistence before the full TUI; this keeps UI work grounded in stable services.
9. Port offline analysis, vault and campaign state machines with bounded jobs and safety gates.
10. Replace Textual with the native TUI component layer.
11. Port maintainer tools, rewrite CI/release and publish the one-binary artifacts.
12. Cut over only after the complete Definition of Done is satisfied.

**Final recommendation:** Rust workspace + one statically linked executable per target + explicit static driver registry + embedded firmware/assets + dedicated Termux FD bridge. Treat Android USB as the first engineering proof, every chipset as a separate verified migration, and the Python implementation as a reference oracle until parity is demonstrated.


---

# v2 audit expansion: missing maps and implementation controls

The sections below are additive to Sections 0–20. They make the plan actionable at file-family level, capture the non-runtime repository surface, and add explicit migration controls that were too implicit in v1. Where a source file has not been read line-by-line, this document records the *inventory and responsibility*, not a fabricated function-level description. The implementer must still perform the source-to-Rust trace before implementing that file.

## 21. Audit confidence, corrections and limits

### 21.1 What was actually audited

The pinned Git tree was fetched recursively and was not truncated. Counts, directory topology, extensions, all 27 per-chip source/test/tool counts, the complete docs listing, and the complete maintainer-script path listing were derived from that tree. The following high-value documents and source areas were read directly: `README.md`, `CONTRIBUTING.md`, `pyproject.toml`, `hatch_build.py`, `wifit3.spec`, all three GitHub workflow files, `docs/TERMUX.md`, `docs/GRADING.md`, `docs/LINUX-PERMISSIONS.md`, `docs/ACKS.md`, `docs/DEFAULT-PSKS.md`, `docs/THEMES.md`, `docs/SUPPORTED-HARDWARE.md`, `docs/porting/METHODOLOGY.md`, `docs/porting/GOTCHAS.md`, `docs/porting/SET-CHANNEL-INJECT-FRAME.md`, `docs/porting/FINAL-CHECKLIST.md`, `docs/planning/FEATURES.md`, `docs/planning/BUGS.md`, `docs/planning/DECLOAK.md`, `docs/planning/FAKEAP-RESEARCH.md`, and selected entry point / USB / driver contract / persistence / vault / model / UI sources.

This is an exhaustive *structural* inventory at the pinned tree, not a claim that every line of all 744 Python runtime files, 517 tests and 192 scripts has been manually reviewed. The implementation must close that gap using the traceability workflow in Sections 30–33. No code has been ported by producing this plan.

### 21.2 Corrections to avoid carrying forward

1. The repository has 1,454 Python files total, not 1,453; the total is 744 under `src/wifit3/`, 517 under `tests/`, 192 under `scripts/`, and one root `hatch_build.py`.
2. `src/wifit3/` has 888 files in total, of which 744 are Python. The other 144 include 46 ANSI files, 35 `.bin`, 34 Markdown files, 20 text files, 3 MediaTek-named data files, 2 Ralink-named firmware files, 2 Windows `.exe` helpers, one Atheros firmware-named file and one `.fw` file.
3. The 29 chipset directories mean 27 drivers plus two existing shared support packages—not 29 drivers.
4. The 64 files under per-chip `assets/` are not all firmware. A generated manifest must label each asset by semantic role and provenance.
5. There are 322 Python tests inside the 27 individual driver test packages; the overall `tests/chips/` subtree has 327 Python files. Preserve the extra top-level test files too.
6. The full test suite's default command deliberately ignores `tests/chips/` and slow tests. Green `cargo test` equivalent must not silently omit either class.
7. The Termux implementation is experimental and hardware evidence currently names only RTL8821AU `2357:0120` on a Samsung device and Pixel 8 Pro. Do not advertise 27-chip Android support from static code presence.
8. Existing Termux distribution is a Python wheel, not an Android executable. Android binary release is a new release target, not a simple repackaging of the existing wheel workflow.
9. A single *wifit3 executable* is achievable as the distribution unit. It does not mean Android permission broker, Termux:API app, Android system libraries, or optional Hashcat/Hashtopolis services can be embedded into it. The selected libusb strategy must state whether Termux's `libusb` package remains required or libusb is statically linked into the executable.

## 22. Complete source-surface ownership map

### 22.1 Runtime code under `src/wifit3/`

| Path / package | Observed size | Porting obligation | Rust owner |
|---|---:|---|---|
| `__init__.py`, `__main__.py` | 2 files | version constant, command parser, signal path, `--smoke`, `--list-usb`, app launch | `app-cli` |
| `host.py`, `errors.py`, `text.py` | 3 files | Termux detection, typed error taxonomy, shared text rules | `platform`, `domain` |
| `device/` | 8 files | backend selection, device identity, USB scans, hotplug, setup orchestration, Windows PnP and ZeroCD | `usb`, `platform` |
| `chips/` root | shared modules | `Driver` contract, registry support, RX reader, products mapping, trace logging | `drivers-api`, `drivers-registry`, `drivers-runtime` |
| 27 `chips/<driver>/` dirs | 506 Python files | per-chip independent implementation and tables | 27 dedicated driver modules/crates under `drivers` |
| `chips/rtl88xxau_base/`, `chips/rtw88_base/` | 16 Python files combined | preserve existing family support code and all its current semantics | `drivers::rtl88xxau_base`, `drivers::rtw88_base` |
| `dot11/` | 27 Python files | raw frame model, parser, IE/RSN/WPA/EAP/EAPOL/SAE/WSC/PMF/BTM/CSA/crypto primitives | `protocol` |
| `wlan/` | 10 Python files | interface array, channel plan, leases, dedupe, packet sink, station tracking, packet counters, WEP IV state | `wireless` |
| `models/` | 7 Python files | AP/client/device identity/handshake/job domain schemas | `domain` |
| `campaigns/` | 37 Python files | long-lived state machines, event subscriptions, resource arbitration, campaign logs | `audit-workflows` |
| `crack/` | 11 Python files | handshake eligibility, PMK derivation/verification, WEP/SAE/PRNG/PSK functions, HC22000 formatting, default PSK catalogue | `analysis` |
| `vault/` | 12 Python files | tool registry, process/API adapters, job polling and restart reconciliation | `vault` |
| `persist/` | 14 Python files | TOML config, AP meta, save paths, PCAP/PCAPNG, import, capture index/history, HC22000, SAE capture, exhaustion, AP state | `storage` |
| `id/` | 6 Python files | vendor OUI lookup and product/client/SSID identity fingerprints | `fingerprints` |
| `watchers/` | 2 Python files | AP event watcher and event derivation | `wireless-events` |
| `setup/` | 6 Python files | common setup contract + Linux/Windows/macOS/Termux behavior | `platform-setup` |
| `ui/` | 70 Python files + 47 non-Python files | app, view models, all screens/modal/widgets, themes, clipboard, card/mascot art | `tui` + embedded assets |
| `scripts/capture.py` under package | 1 Python file | durable USB capture tool consumed by driver verification workflow | `capture-tool` (ship only if its runtime use remains intended) |

The `scripts/capture.py` package exception is important. The other 205 files under top-level `scripts/` are maintainer tools and are not imported by the application. Preserve that separation rather than embedding development probes into the production binary.

### 22.2 `dot11/` file-level decomposition

| Existing file | New module / responsibility | Compatibility tests required |
|---|---|---|
| `packet.py`, `parser.py`, `ap.py`, `mac.py` | frame structures, typed packet variants, parser dispatch and MAC addressing | all management/data/control frame fixture variants; malformed/truncated input |
| `ie.py`, `rsn.py`, `chan.py` | information elements, RSN suite decode and channel/frequency utilities | unknown IE, repeated IE, invalid length, unknown suite, channel edge cases |
| `wpa.py`, `eapol.py`, `eap.py` | WPA state and EAP/EAPOL parsing and classification | all EAPOL message classes, key-info bits, MIC lengths and unsupported AKM cases |
| `wsc/element.py`, `messages.py`, `assoc_ie.py`, `identity.py`, `crypto.py` | WPS/WSC element and message schema, association IE, identity exchange and WSC cryptographic helpers | ordering, duplicate attributes, unknown attributes, invalid lengths, byte-exact parse/build |
| `sae.py`, `pmf.py`, `aes_cmac.py` | SAE and PMF classification / cryptographic primitive support | RFC vectors and project-collected frame fixtures |
| `btm.py`, `csa.py`, `probe.py`, `auth_assoc.py`, `deauth.py` | typed protocol elements and builders | exact wire encoding and validation; no accidental mutation of caller buffers |
| `wep/crypto.py` | WEP frame/ICV helper primitives | independent known-answer vectors and malformed packet tests |

Keep raw protocol parsing free of `USB`, UI and campaign imports. Parser output must be usable by file-based offline analysis with no adapter attached.

### 22.3 `wlan/` and watcher decomposition

| Existing module | Rust service | Non-obvious behavior that must survive |
|---|---|---|
| `array.py` | `RadioArray` | aggregate multiple adapters without collapsing same-model instances; select RX/TX roles and preserve per-radio channels |
| `interface.py` | `WirelessInterface` | per-radio current channel, leases, channel hopping, TX arbitration and frame fan-out |
| `channels.py` | `ChannelPlan` | bands, DFS and regulatory/capability distinctions; a driver's silicon channel list is not a legal transmit policy |
| `lease.py` | `RadioLeaseManager` | exclusive/compatible ownership between scanner and long-running jobs; RAII release on error/cancel |
| `sink.py` | `PacketSink` | update AP/client models, handshakes, counters and events from parsed packets without UI dependency |
| `station.py` | `StationTracker` | client identity, AP relation, timestamps and stale-entry policy |
| `dedupe.py` | `FrameDeduper` | bounded cache and time window; test duplicate and sequence rollover |
| `packet_stats.py` | `PacketRateWindow` | exact sampling window and rate calculation used by dashboard |
| `wep_store.py` | `WepIvStore` | IV uniqueness and bounded state; ensure no runaway memory |
| `watchers/ap_watcher.py` | `ApEventService` | derive events for AP state change, decloak and WPS PBC window; consumers should receive typed events, not poll UI internals |

### 22.4 Models and domain schema

| Existing model | Required Rust type | Fields/semantics to inspect and freeze |
|---|---|---|
| `AccessPoint` | `AccessPoint` | BSSID identity, raw SSID bytes + display SSID, hidden state, channel, signal, encryption/AKM/PMF, WPS, vendor/product fingerprint, sibling relationships, first/last seen, decloak provenance |
| `Client` | `ClientStation` | client MAC (possibly randomized), associated AP, vendor and category, signal/last seen, capability and frame-derived identity |
| `DeviceID` | `UsbDeviceIdentity` | VID/PID, bus/address and stable instance key, manufacturer/product/serial, driver key, products; distinguish catalog identity from live instance |
| `Handshake` / `HandshakeMessage` | `EapolHandshake` | station/AP address direction, ANonce/SNonce, replay counter, MIC, key-info, timestamp, authorization/completeness and crackability reason |
| `Identity` | `ApIdentity` / `ClientIdentity` | fingerprint key, source, confidence and display label |
| `JobState` / `ToolResult` | `JobRecord`, `JobProgress` | status, job id, input capture path, hashline path, percent, detail, tool-specific state, recovered keys, action capabilities |
| Persisted capture types | `PersistedCapture`, `CaptureKind` | legacy capture kind strings and file extensions; stable serialization is mandatory |

Use newtypes for `MacAddress`, `Bssid`, `SsidBytes`, `Channel`, `FrequencyMhz`, `UsbVid`, `UsbPid`, `Timestamp`, and `CaptureId`. `SSID` must preserve arbitrary bytes and never be represented only by a normalized display `String`.

## 23. Per-driver work register and migration granularity

Every driver is an independent work package. Counts are inventory signals only—not a measure of complexity or proof of coverage. The source count includes only Python files inside that driver package; the test count includes only its package-local test files; maintainer count is the number of files directly under `scripts/chips/<driver>/` recursively; asset counts are all files below that driver's `assets/` directory.

| Family | Driver package | Source `.py` | Test `.py` | Maintainer files | Asset files | Asset bytes (all asset files, not just firmware) | Port status gate |
|---|---|---:|---:|---:|---:|---:|---|
| Atheros | `ar9271_v2` | 25 | 36 | 5 | 2 | 52,954 | source/C path audit + replay + hardware |
| MediaTek | `mt7601u` | 18 | 12 | 9 | 2 | 47,512 | source/C path audit + replay + hardware |
| MediaTek | `mt76x0u` | 17 | 20 | 7 | 3 | 161,529 | source/C path audit + replay + hardware |
| MediaTek | `mt76x2u` | 15 | 19 | 5 | 3 | 110,358 | source/C path audit + replay + hardware |
| MediaTek | `mt7921au` | 16 | 5 | 8 | 6 | 894,884 | source/C path audit + replay + hardware |
| MediaTek | `mt7925au` | 11 | 4 | 2 | 3 | 1,445,321 | source/C path audit + replay + hardware |
| Ralink | `rt2500usb` | 10 | 5 | 2 | 0 | 0 | source/C path audit + replay + hardware |
| Ralink | `rt2870` | 14 | 5 | 3 | 2 | 10,295 | source/C path audit + replay + hardware |
| Ralink | `rt3070` | 15 | 7 | 3 | 2 | 10,295 | source/C path audit + replay + hardware |
| Ralink | `rt3572` | 14 | 8 | 1 | 2 | 10,295 | source/C path audit + replay + hardware; status currently unsupported/untested in docs |
| Ralink | `rt5370` | 14 | 6 | 1 | 2 | 10,295 | source/C path audit + replay + hardware |
| Ralink | `rt5372` | 14 | 7 | 2 | 2 | 10,295 | source/C path audit + replay + hardware |
| Ralink | `rt5572` | 16 | 7 | 3 | 2 | 10,295 | source/C path audit + replay + hardware |
| Realtek | `rtl8187` | 12 | 6 | 2 | 0 | 0 | source/C path audit + replay + hardware |
| Realtek | `rtl8188eus_dkms` | 26 | 20 | 5 | 2 | 17,377 | source/C path audit + replay + hardware |
| Realtek | `rtl8188ftv_dkms` | 37 | 24 | 4 | 2 | 23,135 | source/C path audit + replay + hardware |
| Realtek | `rtl8192cu` | 22 | 7 | 1 | 4 | 50,463 | source/C path audit + replay + hardware |
| Realtek | `rtl8192eu` | 10 | 7 | 6 | 2 | 34,401 | source/C path audit + replay + hardware |
| Realtek | `rtl8192fu` | 10 | 7 | 4 | 2 | 33,251 | source/C path audit + replay + hardware |
| Realtek | `rtl8812au_dkms` | 20 | 6 | 7 | 2 | 29,145 | source/C path audit + replay + hardware |
| Realtek | `rtl8814au_dkms` | 28 | 17 | 14 | 2 | 70,435 | source/C path audit + replay + hardware |
| Realtek | `rtl8821au_dkms` | 23 | 14 | 7 | 2 | 32,995 | only presently documented Android-tested chipset; other ROMs still require proof |
| Realtek | `rtl8821cu_dkms` | 28 | 13 | 3 | 2 | 141,099 | source/C path audit + replay + hardware |
| Realtek | `rtl8822bu_dkms` | 30 | 13 | 2 | 2 | 163,355 | source/C path audit + replay + hardware |
| Realtek | `rtl8822cu` | 23 | 18 | 5 | 7 | 573,051 | source/C path audit + replay + hardware |
| Realtek | `rtl8852au` | 24 | 21 | 5 | 2 | 1,960,763 | source/C path audit + replay + hardware |
| Realtek | `rtl8922au` | 14 | 8 | 11 | 2 | 1,851,341 | source/C path audit + replay + hardware |
| Shared | `rtl88xxau_base` | 10 | — | — | shared | — | preserve as-is semantically; do not expand into new shared abstraction |
| Shared | `rtw88_base` | 6 | — | — | shared | — | preserve as-is semantically; do not expand into new shared abstraction |

**Totals:** 506 driver-package source files, 322 package-local driver tests, 127 chip-specific maintainer files, 64 per-chip asset files (7,755,139 bytes across those paths, including non-firmware files and possible duplicates). The separately inventoried 36 `.bin`/`.fw` paths account for 7,696,654 bytes. In addition, `chips/driver.py`, `chips/log_trace.py`, `chips/products.py` and `chips/rx_reader.py` are shared/root driver files and must be accounted for separately. `tests/chips/` has 327 Python files overall, so do not use only the sum of package-local rows as the complete test count.

### 23.1 Per-driver audit sheet template

Create one record for each of 27 drivers with these columns:

`driver, vendor_family, source_repo, source_commit, source_tree_hash, supported_vidpids, device_variants, silicon_cuts, usb_speed_modes, eeprom_efuse_fields, firmware_assets, cold_attach, warm_attach, monitor_entry, supported_channels, dfs_behavior, tx_behavior, tx_sequence_policy, rx_descriptor_format, fcs_policy, qos_padding, ack_rx_admission, hw_ack_retry, sw_ack_detection, active_monitor, tx_lock, watchdog_periodic_work, power_calibration, replay_capture_ids, unit_test_count, hardware_test_date, tested_roms, tested_adapters, supported_grade, known_deviations, license_review, status`.

A driver can be marked `ported` only when all applicable cells have evidence or an explicit per-driver waiver. Empty is not equivalent to not applicable.

## 24. Feature parity: full behavior inventory, not just README bullets

The README is not a full specification. The parity register must include these individual feature domains and the sub-behaviors beneath them:

| Domain | Features that must be mapped separately | Required Rust subsystem |
|---|---|---|
| App lifecycle | first-run startup, splash, signal handling, graceful shutdown, terminal restore, fatal vs recoverable errors, `--version`, `--quiet`, `--debug`, `--trace`, `--smoke`, Termux-only `--list-usb` | app/CLI/runtime |
| Device enumeration | enumerate all supported VID/PIDs, distinguish same VID/PID by endpoint signature, same-model multi-instance identity, hot plug/unplug, permission-denied state, ZeroCD mode, Windows PnP / WinUSB state | USB/platform |
| Device bring-up | driver selection, progress events, setup/permission prompt, warm vs cold detection, replug flow, bring-up failure stage and recovery | drivers/platform |
| Multi-adapter | several simultaneous RX adapters, channel split, per-device leases, dedicated TX selection, multi-card cleanup and detach survival | wireless/resource manager |
| Discovery/scanner | 2.4 GHz and 5 GHz, per-driver channel capabilities, DFS preference, dwell/sort delay, AP dedupe, hidden APs, AP/client counts, RSSI/signal presentation, filters, packet rate | scanner/wireless |
| Fingerprinting | OUI vendor table, product mapping, client category, WPS manufacturer/model, vendor-specific IEs, router/chipset identification, SSID-based rules | fingerprint |
| Security classification | open/WEP/WPA/WPA2/WPA3, AKM, transition mode, PSK-SHA256, FT-PSK, EAP enterprise, PMF capable/optional/required, WPS flags and lock states | protocol/domain |
| Packet processing | raw MPDU, beacon/probe/auth/association, control frames, QoS, EAPOL, WSC, SAE commit/confirm, CSA, BTM, PMF, FCS, radiotap/Prism/AVS wrappers | protocol/wireless |
| Event observation | handshake message progress, PMKID sighting, hidden SSID discovery, AP decloak, WPS PBC window, client arrival/departure, WEP IV threshold, packet dashboard | event model |
| Capture persistence | raw PCAP output, capture timestamp, aggregate HC22000, split/legacy file compatibility, dedupe, metadata, capture history, import and export | storage |
| Offline analysis | handshake pair validation, authorized vs incomplete pair, MIC / PMKID hashline conversion, WEP analysis, SAE capture/recovery, PRNG recovery, default PSK candidates, wordlist generation | analysis |
| Vault | capture index, CURRENT/STALE/NOT VERIFIED PSK status, nickname, manually-added credentials, imported keys, job persistence, auto-crack, multiple candidate keys, wordlist history/exhaustion | vault/storage |
| Cracking adapters | internal CPU WPA PSK, SAE CPU, Hashcat, Hashcat console/process, Hashcat keypress control, Hashtopolis API; optional external tool discovery | vault/process |
| Job lifecycle | queued/running/success/failure/error/stopped, pause/resume/skip/stop/clear, singleton jobs, killable/adoptable jobs, resume/reconcile after app restart, progress and logs | jobs |
| Audit workflow | explicit campaigns, eligibility reason, exclusive radio resource, active campaign ownership, start/progress/stop/final result, event correlation | workflow |
| UI | Splash, Scanner, Focus, packet dashboard, campaign controls, client list, AP/router/card endpoint, Decloak/EvilTwin dialogs, Verify menu, Vault drawer/tables/rows/job pane, handshake/hashline/SAE views, preferences, themes, path picker, clipboard, toasts, focus and key bindings | TUI |
| OS integration | Termux FD handoff, Termux permission prompt, Linux udev + modprobe, Windows WinUSB / WDI and PnP, macOS device access, terminal and clipboard adapters | platform |
| Maintainer UX | USB capture recording, driver replay, PCAP slicer, register/table extraction, baseline comparison, RX/TX/ACK labs, firmware checks, release versioning | developer tools |

### 24.1 Explicit behavior that is easy to lose

- **AP identity is not just SSID text.** Keep BSSID + raw SSID bytes, display encoding and source/provenance separate. Empty SSID is meaningful for hidden BSSIDs.
- **Capture status is multi-axis.** `CURRENT`, `STALE`, `NOT VERIFIED`, handshake completeness and crackability reason must not be collapsed into a single boolean.
- **Handshake authorization matters.** An M1+M2 or incomplete pair cannot automatically override a stronger M2+M3/M4 record for the same ANonce. Preserve this dedupe hierarchy.
- **Timestamp fidelity matters.** Per-frame capture times are used by downstream EAPOL pairing and must not be flattened to a single PCAP export timestamp.
- **SSID is a byte sequence.** 802.11 permits up to 32 octets; a Rust string-only design corrupts non-UTF-8 SSIDs and breaks filenames/hashlines.
- **AP/client MAC randomization is normal.** Do not assume client OUI is a permanent identity.
- **Device instance identity includes bus and address.** Two identical adapters must be independently addressable. Replug may change the USB address and must produce a departed + arrived lifecycle.
- **Jobs outlive UI components.** UI unmounting must not accidentally destroy a subprocess that the job manager intends to adopt after restart.
- **A denied Android USB permission must not prompt in a tight loop.** Preserve bounded backoff and give the user a way to retry or relaunch.
- **Scanner channel hopping and campaigns contend for radio ownership.** Use a lease/resource manager, not independent timers that race.

## 25. Persistence schema and backward compatibility specification

### 25.1 File inventory and intended handling

| Existing format/path | Current role | Rust rule |
|---|---|---|
| `config.toml` | user preferences, captures dir, theme, scanner settings, decloak/silence data and other toggles | Parse old TOML with defaults; preserve unknown future keys where practical; atomic write; never silently reset on a parse error |
| AP-specific `*.meta` JSON | BSSID, SSID, SSID bytes, capture hashline dates, verification metadata, exhaustion/wordlist data and manual captures | preserve JSON key names and merge/remove semantics; temp-file + atomic rename; corrupt JSON must not crash entire Vault |
| `jobs.json` | persisted job records | preserve field names and enum strings; retain legacy aliases and startup reconciliation |
| `*.hc22000` | aggregate and split Hashcat 22000 hashlines | exact parse/serialize; retain timestamps/sidecar dates where tracked; dedupe PMKID and ANonce with authorization-strength semantics |
| `*_handshake.pcap`, `*_pmkid.pcap` | per-capture raw frames | same timestamp precision, link type and per-frame MPDU bytes; preserve read/write interop |
| `*_sae.json` | SAE commit capture data | schema version + backward-compatible reader; stable binary-to-hex/byte representation |
| `*_wep_key.txt`, `*_wps_pin.txt`, `*_wps_pbc.txt`, `*_wpa_psk.txt` | legacy human-readable credential records | keep reading old text formats; do not drop during migration; new write format decision must be explicit |
| `*_meta`, imported `.meta` | transferable AP state | merge conflict rules and filename/BSSID consistency checks remain strict |
| Hashcat potfiles and WPA-Sec-style potfiles | imported recovered key formats | keep parser boundaries and malformed-line handling |
| capture directory naming | AP identity, epoch, type and extension encoded in names | preserve safe SSID sanitization, dashed BSSID, suffix spelling, epoch collision handling |

### 25.2 `jobs.json` versioning

Implement `JobRecordV1` as an explicit deserialization type. Preserve:

- `job_id`, `tool_name`, `capture_path`, `hashlines_path`, `status`, `progress_msg`, `display_name`;
- `percent`, `detail`, `key`, `auto_crack`;
- `pid`, `log_path`, `api_id`, `config`, `tool_state`;
- actions are derived at runtime and are **not persisted**.

Legacy behavior to test: when `automatic` exists and `auto_crack` does not, map the old value; when `hashlines_path` is missing, default it from `capture_path`; when `config` or `tool_state` is null, normalize to empty objects; unknown keys are ignored. Persisted status strings must remain stable. Introduce a version field only with a migration reader that can consume the current unversioned schema.

Startup reconciliation must distinguish at least:
- a process that can be adopted and is still alive;
- an unadoptable tool that was `RUNNING` at the prior shutdown (mark stopped with a user-facing reason);
- a `RUNNING` record with no process/API/tool state (mark interrupted/error);
- completed/failed state persisted after tool poll;
- process identity reuse (PID alone is insufficient; include process start time or another stable token where the OS supports it).

### 25.3 PCAP / PCAPNG exactness

The existing parser understands:
- classic PCAP in both endiannesses and microsecond/nanosecond magic values;
- PCAPNG Section Header, Interface Description and Enhanced Packet blocks;
- link types: raw IEEE 802.11 (105), Prism (119), radiotap (127), plus existing AVS handling;
- radiotap presence flags including FCS-present and bad-FCS metadata;
- interface FCS length, timestamp resolution, timestamp offset and per-interface metadata.

Required Rust tests include big/little-endian files, nano/microsecond timestamps, several interfaces with different linktypes, unsupported link type, truncated block, malformed radiotap extended presence, Prism/AVS header lengths, FCS-present and invalid-FCS frames, timestamp overflow/underflow and zero-length packet. Keep the current tolerance for unreadable/corrupt entries where it is intentional, but return diagnostics to the user rather than silently losing the whole import.

### 25.4 Capture import safety and robustness

Current import accepts `.hc22000`, `.pcap`, `.cap`, `.pcapng`, selected `.txt`, `.meta` and `.potfile` types; recursively imports selected directories; reads ZIPs in memory; skips nested ZIPs; skips anything already under the configured captures directory; reports per-file problems; merges metadata. Rust import must enforce path traversal defenses for ZIP member names, reject symlink escapes, cap decompressed bytes / item counts, handle UTF-8 replacement consistently for legacy files, and make an import transaction recoverable if the process stops halfway. Do not implement the separate backlog request for arbitrary file-drop indexing as if it were already current behavior.

### 25.5 Atomicity and concurrency

Centralize persistence behind a repository API. Requirements:
- write temp in the same filesystem directory, flush and sync when the data-loss profile requires it, then rename;
- serialize concurrent writes by AP identity / job file rather than a single global lock;
- never hold a file lock while doing USB I/O or waiting for an external tool;
- avoid duplicate hashline insertion when scanner and import paths race;
- recover or clean orphan `.tmp` files on startup;
- preserve original unknown JSON/TOML fields when doing read-modify-write, where compatibility demands it.

## 26. USB and OS platform integration: complete contract

### 26.1 Common `UsbBackend` contract

Required operations are enumeration, exact match by VID/PID plus optional bus/address, find-all, optional node path, and a platform status hint. Driver code must not call `termux-usb`, invoke shell commands or inspect sysfs directly. Platform backends return a common `UsbDeviceHandle` with an explicit lifetime and per-device identity.

### 26.2 Termux implementation parity

Port and test the complete lifecycle, not only “open one USB file”:
1. call `termux-usb -l` and parse the exposed device paths defensively;
2. request permission using `termux-usb -r <device-path>`;
3. consume the permission callback and retrieve the granted FD through the local Unix-domain socket / `SCM_RIGHTS` transfer;
4. validate the received descriptor and ensure ownership/close semantics are unambiguous;
5. create a separate libusb context for that FD because the patched Termux libusb reads `TERMUX_USB_FD` at context initialization;
6. enumerate the device through that context and aggregate visible devices from all contexts;
7. maintain path ↔ FD ↔ context ↔ device-instance mapping;
8. detect detach and invalid FD, stop the corresponding RX task and release all interface/endpoint/context resources;
9. watch for replug, request permission again when needed, and bring the new instance up;
10. deny/failure backoff: initially 30 seconds and bounded up to 600 seconds, without repeated dialogs;
11. app shutdown cancels the watcher, closes sockets, contexts and child processes, and restores the terminal;
12. permission prompts and shell invocation never run on the TUI render/event thread.

**Resource ownership invariant:** one granted FD is owned by exactly one context/handle bundle; one USB interface claim is released exactly once; one endpoint reader is stopped before its handle closes. Use RAII plus cancellation tokens. A stale callback must not resurrect a removed device.

### 26.3 Android target and ABI gate

Primary target: `aarch64-linux-android` for Termux ARM64. A separate ABI decision is required before promising Android 32-bit ARM, x86_64 or emulator support. The release must declare its Android API level / NDK baseline, minimum Termux version assumptions, architecture and dynamic dependency list. Build host architecture must not decide target link flags implicitly.

The `termux-usb` executable and the Termux:API Android app are external Android services. The executable cannot bundle Android package privileges, USB host permission dialogs or a different app's signer/UID authority. Document these as install prerequisites. The Termux `libusb` package remains an external dependency unless the Android backend links a verified, license-compliant libusb build into the wifit3 executable. This is an ADR, not an assumption.

### 26.4 Linux / Windows / macOS are separate parity targets

- **Linux:** current setup installs udev access and modprobe blacklists; it can require pkexec/sudo and a physical replug. Preserve exact detection, generated files, idempotency, rollback, sibling/shared module handling and uninstall semantics. `docs/LINUX-PERMISSIONS.md` describes a *proposed* per-kernel-module redesign, not current behavior: do not mix that redesign into a parity port without a distinct decision.
- **Windows:** preserve WinUSB installation/uninstallation through WDI, UAC elevation, WDI error translation, x64/arm64 helper selection, PnP re-scan and ZeroCD eject logic. The two `wdi-simple.exe` files are platform-specific helper binaries, not Rust driver plugins. Decide whether to retain WDI helper subprocesses or replace them with a native API; test both install and rollback. Preserve terminal hand-off during password/elevation prompts.
- **macOS:** no-op setup behavior plus USB device access and permission/error surfacing. Build universal2 only if it remains a supported target; verify x86_64 and arm64 slices independently.
- **Unsupported OS:** must fail with explicit message, not fall through to a false success setup.

## 27. CLI, startup, logging and shutdown contract

Implement and test this exact product CLI surface before the UI port:

| Option | Behavior | Notes |
|---|---|---|
| `--version` | print `wifit3 <version>` and exit | version from one Cargo package source; tag gate reads same source |
| `--quiet` | suppress app logs | not the same as suppressing fatal user-facing errors |
| `--debug` | verbose diagnostic logs | log formatting and level policy must be stable |
| `--trace` | highly verbose trace logs | should be compile/runtime gated to avoid performance penalty when off |
| `--smoke` | headless packaging/self-test then exit | prove embedded assets, USB backend loadability, driver registry non-empty and all UI screens can mount without hardware |
| `--list-usb` | Termux-only list of currently exposed USB paths and exit | clear failure/help if run on desktop or no Termux:API device paths visible |

Retain `wifit3` console entry point behavior and support launching as the single binary; `--help` should list stable descriptions and examples. Do not invent new command names for features formerly only available through the TUI unless an intentional CLI expansion is separately approved.

Logging requirements:
- structured logs internally with time, level, target subsystem and device instance key;
- human-readable terminal logs by default;
- never log passphrases, PSKs, WPS PINs, API keys, full WPA handshakes or personally identifying network data at INFO;
- redact BSSID/SSID in debug bundles by default, with opt-in raw diagnostics only;
- per-chip trace output can be enabled without affecting unrelated drivers;
- rotate/limit persistent logs; do not put giant USB payloads into the main app log.

Shutdown order:
1. stop accepting new UI actions / campaign launches;
2. mark application as shutting down and cancel event producers;
3. stop active workflow tasks and await bounded cleanup;
4. stop RX readers before closing endpoints;
5. stop/reap child processes and external tool jobs according to their adoption contract;
6. release radio leases and device interfaces;
7. close Termux contexts, socket and permission watcher;
8. persist job/config state;
9. restore signal handlers and terminal state.

A fatal USB backend error must be latched and shown once, matching the current `DeviceWatch` behavior; a temporary single-device disconnect must not be promoted to a global fatal state.

## 28. Full TUI migration map

Textual provides reactive properties, message bubbling, timers, workers, widgets, focus, bindings, modal screen stack, CSS layout, themes and terminal lifecycle. Ratatui alone is not the behavioral equivalent. Build an app framework around it before reproducing screens.

### 28.1 Required native TUI runtime services

| Textual capability used by current app | Rust-side replacement |
|---|---|
| `App`, screen stack, mount/unmount | `AppRuntime`, `ScreenRouter`, explicit lifecycle hooks |
| Reactive attributes / watchers | store + typed actions + derived view state |
| Message bus / posted messages | bounded typed event channel with backpressure policy |
| `set_interval`, timers | Tokio interval or one central tick scheduler with cancellation |
| `@work(thread=True)` / workers | structured task supervisor with join handles and cancellation |
| `call_from_thread` | event dispatch to UI thread only |
| modal screen / dismiss callback | modal stack with typed result channel |
| bindings / keyboard actions | keymap registry, context-sensitive actions and help labels |
| focus / tab navigation | focus tree, traversal and visible focus ring |
| CSS layout / widgets | explicit component tree and layout constraints |
| Textual Theme | semantic color palette mapped to terminal capabilities |
| Rich markup / logs | typed styled spans, not raw unchecked markup |
| notifications / Toasts | bounded notification queue with priority/expiry |
| terminal selection / clipboard | platform-specific clipboard adapter with graceful fallback |

### 28.2 Screens and components to migrate

| Existing screen/component | Rust screen/component | State/actions that must be tested |
|---|---|---|
| `SplashView` | `SplashScreen` | list devices, status, setup/uninstall actions, progress, retry/replug and keyboard navigation |
| `ScannerView` | `ScannerScreen` | AP table, live sort, filters, channel controls, AP selection, refresh and transition into Focus |
| `FocusViewV2` / `screen.py` | `FocusScreen` | selected AP model, endpoint info, campaign eligibility, logs, transition back to Scanner |
| `campaign_controls.py` | `CampaignControlPanel` | disabled reasons, ownership, selected radio, confirmations, action lifecycle |
| `clients_list.py` | `ClientList` | stable sort, stale clients, MAC randomization display, selection |
| `packet_dashboard.py` | `PacketDashboard` | rate windows, peak scaling, WEP-vs-EAPOL row selection |
| `card_endpoint.py`, `router_endpoint.py` | endpoint cards | selected RX/TX card and router-specific identity/status |
| `decloak_modal.py`, `eviltwin_modal.py` | typed dialogs | editable inputs, visible planned action, validation, cancel, explicit target confirmation |
| `tx_picker.py`, `verify_menu.py` | action dialogs | eligible device list and explicit operation state |
| `VaultDrawer` | `VaultScreen` / drawer | current capture index, AP grouping, opening/closing without blocking scanner |
| `table.py`, `rows.py`, `item.py`, `key_row.py` | tables/row components | sorting, selection, clipping, status indicators and keyboard operations |
| `handshakes.py`, `hashlines.py`, `sae_commits.py` | capture detail views | type-specific metadata and import/export actions |
| `job_pane.py`, `global_tracker.py` | job monitor | progress, controls, status, tool ownership and persistence |
| `add_credential.py`, `import_results.py`, `confirm.py` | modal components | validation, error recovery and duplicate handling |
| `pref.py`, `nickname.py`, `path_picker.py` | settings and picker modals | current config defaults, safe path selection and atomic saves |
| `bringup_progress.py`, `setup_error.py`, `replug.py`, `confirm_install.py`, `confirm_uninstall.py`, `new_device.py` | platform/device dialogs | real state machine, cancellation, replug, failure, rollback |
| `themes.py`, `colors.py`, `ansi_art.py`, `signal_bar.py`, `wiffy.py`, `toasts.py` | theme/assets/visual widgets | theme persistence, ANSI rendering, terminal color fallback, mascot/toast behavior |
| `clipboard.py`, `selectable_rich_log.py`, `capture_log.py`, `pmkid_log.py`, `eapol_aggregate.py` | copy/log/detail widgets | copy fallback, safe styled text, aggregation and scroll behavior |

### 28.3 TUI parity gates

- Every screen has a headless test with mocked services.
- All keyboard shortcuts and context bindings have tests.
- Focus traversal is deterministic; dialogs trap focus and return focus to the invoking component.
- Resize/reflow: narrow phone terminal, 80×24, 120×40, and very small terminal.
- No long filesystem operation, `termux-usb` subprocess, or external tool polling in render path.
- Log buffers and AP/client tables are bounded; rendering a large network does not cause unbounded allocations.
- Colorless terminals and 16-color terminals remain usable; all status is conveyed without color alone.
- TUI shutdown can happen while bring-up, import, capture, or tool launch is in progress.

## 29. Configuration, data tables and generated source

### 29.1 Configuration model

Before migration, extract every field from `persist/config.py` into `config-schema.csv` with: key, TOML section, type, default, allowed range/enum, migration, consumers, whether secret, platform-specific status, UI control, tests. Do not implement from memory or only the Preferences screen: other features write config directly.

Requirements:
- unknown TOML keys should be retained where safe, so newer config is not destroyed by an older binary;
- parse errors should surface a recoverable error and preserve the original file;
- use atomic writes and a schema migration sequence;
- defaults must be explicit and versioned;
- secrets (Hashtopolis API keys or future service keys) must never be written into ordinary logs;
- user-configured paths must not be canonicalized in a way that changes user intent unexpectedly;
- persist selected theme and scanner sort delay exactly.

### 29.2 Static data and generator provenance

| Dataset | Existing source | Required handling |
|---|---|---|
| OUI/vendor database | `id/vendors.py`, generated from Wireshark `manuf` data | keep source URL, retrieval date, upstream license, generated timestamp and deterministic generator; compare table counts and representative lookups |
| chipset product catalog | `chips/products.py` | compile-time static table and exact VID/PID/product mapping |
| default PSK schemes | `crack/default_psks.py` plus data tables | retain scheme-specific applicability, candidate count/cost ceilings and known bug vectors; separate WPA PSK, raw PMK and WEP key candidate types |
| WPS PIN database | `scripts/generators/gen_wps_pindb.py` and packaged data | keep generator provenance, normalization and generated file hash |
| default passwords / wordlist seeds | `crack/default_psks.py`, `DEFAULT-PSKS.md` | distinguish built-in candidate generation from an external user wordlist; bounded memory and work |
| chipset firmware | each chip's `assets/`, `docs/FIRMWARE.md` | manifest entries with SHA-256, source, vendor/version, redistribution terms and driver references |
| chipset constant/register tables | per-chip source modules and `scripts/chips/*/gen_*.py` / `extract_*.py` | regenerate from pinned C source; store source commit, generator version and produced hash; never hand-copy addresses from memory |
| ANSI card artwork | `ui/assets/cards/*.ans`, card art mapping | embed with a registry keyed by product id; fallback generic art when unavailable |
| UI/mascot assets | `ui/assets/`, top-level `assets/` | include required resources; explicitly exclude screenshots used only by docs if they are not needed at runtime |

Do not blindly port the full vendor table as hand-authored Rust code. Generate a versioned static data module or embed a verified data blob; keep runtime lookup O(1) or bounded and avoid a giant startup parse.

### 29.3 Generated-file determinism

CI must regenerate datasets and fail if the working tree changes unexpectedly. A manual refresh workflow like `update-fingerprint-data.yml` can open a PR; it must not publish generated source directly to a release branch without review. Store data source commit/hash and licensing record with every generated table.

## 30. Complete maintainer tooling plan

The 205 top-level `scripts/` files are part of the engineering lifecycle. The goal is not to bundle them into the app; it is to replace or preserve their *verification function* so future Rust driver work remains tractable.

### 30.1 Tooling families and Rust disposition

| Existing path family | Count / examples | Required Rust-side equivalent |
|---|---|---|
| `scripts/porting/` | USB capture, PCAP slicer/peek, USB speed, family replay engines, generic verify dispatcher | standalone dev tool or test-support crate; keep binary capture input compatible with existing fixtures |
| `scripts/chips/<driver>/` | 127 files: `verify_pcap.py`, hardware bring-up, extractors, table generators, RF/RX/TX probes | preserve per-chip verification recipe; port data extractors where generated source needs them; live hardware labs may remain scripts but must have documented interface |
| `scripts/baseline/` | Linux and wifit3 benchmark capture, diff and helpers | deterministic structured output (JSON/CSV) plus diff tool; retain baseline interchange format |
| `scripts/rx/` | beacon watch, trends, soak, probes and report | Rust lab binaries or Python-free host scripts if they remain test-only; same metrics/schema |
| `scripts/ack/` | RX auto-ACK and TX retry labs | hardware test harness; preserve separate ACK semantics and sample counts |
| `scripts/wps/`, `scripts/wep/`, `scripts/sae/` | validation labs and sample capture conversion | protocol regression tools and offline fixture generators; no test target may depend on production-only behavior |
| `scripts/decloak/`, `scripts/ap/`, `scripts/station/`, `scripts/bcom/` | packet/protocol diagnostic labs | dev-only utilities with fixture output; do not add them to production binary by default |
| `scripts/campaigns/` | workflow lab / test twin harness | replace with local isolated test harness and mock AP fixtures where possible |
| `scripts/ui/` | Textual benchmarks, fixtures, card art renderer, mascot preview | native TUI benchmark and deterministic fixture renderer |
| `scripts/generators/` | OUI and WPS PIN table generation | deterministic host tools and provenance tests |
| `scripts/id/` | identity packet capture and probes | fixture-generation tool with anonymization checks |
| `scripts/dev.py`, `scripts/bringup.py`, `scripts/release.py`, `scripts/termux/*` | shared environment, bring-up and release helpers | Rust-aware build/release tools; Termux installer retained as a small shell bootstrap if still needed |
| `src/wifit3/scripts/capture.py` | shipped USB capture recorder | decide explicitly: keep as a dev-only binary subcommand or separate dev tool; preserve output contract consumed by `verify_pcap` |

### 30.2 Full top-level script path inventory

Maintain a checked-in script inventory file generated from the audited tree. At minimum it must include these groups (the 127 `scripts/chips/<driver>/` files are listed under each driver in the audit CSV, not collapsed into a single generic tool):

- `ack/`: `rx_autoack.py`, `tx_retries.py`.
- `ap/`: `crack.py`, `fake_ap.py`, `twin_sniffer.py`.
- `baseline/`: `BASELINING.md`, `baseline_diff.py`, `baseline_linux.py`, `baseline_wifit3.py`, `shared.py`.
- `bcom/`: `beacon_dump.py`, `fingerprint.py`, `fragment_probe.py`.
- root: `bringup.py`, `dev.py`, `release.py`.
- `campaigns/eviltwin/`: `twin.py`; `campaigns/`: `wps_probe.py`.
- `decloak/`: `assoc_oracle_lab.py`, `decloak_lab.py`.
- `generators/`: `gen_fingerprint_vendors.py`, `gen_wps_pindb.py`, `scan_fingerprint_rules.py`.
- `id/`: `frame.py`, `scan.py`, `test_frame.py`, `test_scan.py`.
- `porting/`: `mt76_verify_replay.py`, `mt76usb_pcap_replay.py`, `pcap_slicer.py`, `peek_frame.py`, `rt2x00_pcap_replay.py`, `rtw88_pcap_replay.py`, `usb_capture.py`, `usb_speed.py`, `verify_pcap.py`.
- `rx/`: `beacon_trend.py`, `beacon_watch.py`, `beacon_watch_usbcap.py`, `dump.py`, `hop_errors.py`, `plot_trend.py`, `report.py`, `soak.py`, `soak_all.py`, plus `README.md`, `probes/` and `reports/` assets.
- `sae/`: `crack_sae.py`, `pcap2hashcat.py`, `pcap_to_sae.py`, `SAENGUINE-HNP.md`, `README.md`, and sample captures.
- `station/`: `assoc.py`.
- `termux/`: `install.sh`, `release.py`.
- `tx/`: `tx_lab.py`.
- `ui/`: `bench_scanner.py`, `bench_vault_add_psk.py`, `bench_vault_handshake.py`, `bench_vault_job_end.py`, `bench_vault_open.py`, `bench_vault_scroll.py`, `make_vault_fixture.py`, `render_cardart.py`, `vault_bench.py`, `wiffy_preview.py`.
- `wep/`: `wep_lab.py`.
- `wps/`: `pbc_probe.py`, `wps_lab.py`, `wps_probe.py`.

### 30.3 Per-driver script/test rule

For each driver, do not merely port `verify_pcap.py`. Its maintainer files may include register extractors, RF table generators, warm-boot probes, firmware analyzers, concurrency checks, channel validation and hardware bring-up. Create a disposition per file: `port-to-Rust`, `keep-as-host-script`, `replace-by-test`, `obsolete-with-evidence`, or `blocked-by-hardware`. The Rust driver package is not considered maintainable until its register-table generation and replay recipe have a reproducible path.

## 31. Testing: expand beyond “unit tests pass”

### 31.1 Test suite partition must remain visible

| Existing suite | Approx count from tree | Rust destination | Gate |
|---|---:|---|---|
| `tests/chips/<27 packages>/` | 322 package-local Python tests | 27 Rust driver unit suites | all run in CI; no package omitted |
| `tests/chips/` extra package/root tests | 5 Python tests beyond per-driver sums | driver API/registry/replay tests | always run |
| other `tests/` | 190 Python tests (517 total minus 327 chip tests) | protocol, wireless, storage, vault, UI, setup and CLI tests | all run in PR CI |
| slow-marked tests | count must be extracted from source during Phase 0 | slow integration suite | nightly/release; explicit manual command |
| hardware labs | not all represented as pytest | per-driver lab report and raw structured measurement | required before support claims |

The 190 number above is derived as 517 - 327, not a claim that all tests have been functionally classified. Add exact test-name and marker inventory in Phase 0.

### 31.2 Mandatory property and fuzz tests

- 802.11 parser: random byte strings, truncated headers, invalid frame control, every IE length boundary, nested/extended radiotap metadata.
- `SSID`, `MacAddress`, BSSID and channel newtypes: invalid length, all-byte content, normalization and display round trip.
- PCAP/PCAPNG: fuzz block lengths, endianness, timestamp resolution and offset; do not panic on corrupt user files.
- HC22000: parser/serializer property tests, extra tab/timestamp fields, invalid hex, empty SSID, malformed line boundaries.
- Config and metadata: random unknown keys, corrupted JSON/TOML, concurrent writes, crash between temp write and rename.
- Capture importer: ZIP traversal, decompression bombs, nested archives, symlink escape, path collision and duplicate hashline imports.
- USB: device disappears between enumerate/open/claim/read/write/release, permission denial, endpoint stall, short transfer and context teardown.
- Driver registry: no duplicate VID/PID unless a resolver exists; resolver deterministic under descriptor-read errors; every entry lazily imports correct driver.
- Job manager: PID reuse, process killed externally, child survives TUI exit, duplicate launch and crash reconciliation.

### 31.3 Hardware evidence schema

Each measurement must carry: driver revision, wifit3 revision, kernel/ROM, Android API level, device model, USB host path/controller, OTG/hub/power supply, adapter exact model/board revision, VID/PID, silicon cut and EFUSE summary (redacted where needed), regulatory domain, channel list, capture ids, timestamp, operator and test method. Capture the raw baseline plus summary values.

Do not collapse Port fidelity (wifit3 vs vendor/Linux driver on the same card) and hardware ceiling (absolute capability) into one grade. The existing `GRADING.md` defines separate concepts.

### 31.4 Resolve timing contradiction before automated grading

The current docs contain at least two soak durations: `docs/GRADING.md` uses a 20-minute sustained hop while `docs/SUPPORTED-HARDWARE.md` labels a 30-minute stress soak. Decide whether one is a quick grading gate and the other a full stability certification; name them separately, update docs and make the test manifest authoritative before automating the Rust score.

**Resolved in Phase 2 (R-014, status `resolved-phase-2`):** the two gates are named
separately in `docs/GRADING.md`:

- **Quick grading gate** — 20-minute sustained channel hop
  (`soak.py --skip-baseline --longrun-min 20`): the per-card grade/`Stability` input
  and the default automated Rust grading soak once the harness is ported.
- **Full stability certification** — 30-minute sustained hop
  (`soak.py --skip-baseline --longrun-min 30`, flat 60 s buckets plus post-soak
  attacks): required for an unqualified `Stress ✅`/stability claim and supersedes a
  20-minute row in the same card's evidence.

Historical 20-minute rows in `SUPPORTED-HARDWARE.md` are accepted as quick-grading
evidence, not full certification; 30-minute rows are full certification. No new soak
duration may be added without updating `docs/GRADING.md` and the risk register.

## 32. Contributor workflow and engineering review contract

The Rust port does not need AI-agent configuration, prompt directories, or tooling-specific instruction files. Do not add such infrastructure to the target repository. Keep authoritative engineering guidance in ordinary source-controlled documentation (for example, `CONTRIBUTING.md` and `docs/porting/`), and enforce requirements through tests and CI.

### 32.1 Required review responsibilities for one driver package

These are engineering responsibilities, not separate tooling or configuration requirements. One person may cover multiple responsibilities; parallel reviewers may be used when available.

1. Planner: freeze exact chip IDs, C source commit, capture set and allowed files.
2. Source auditor: walk all C functions/branches reachable for the target IDs and conditions (cut, package, EFUSE, RFE, USB speed, path count).
3. Protocol/trace reviewer: map USB transactions, async traffic, response timing and PCAP evidence.
4. Implementer: port one bounded C function group in original order; no unrelated shared refactors.
5. Test author: create unit tests and update replay harness before claiming progress.
6. Debug/log analyst: diagnose first divergence and hardware failure with original source lines attached.
7. Security/reliability reviewer: audit buffer boundaries, concurrency, lock order, credential exposure and cancellation.
8. Edge-case reviewer: check untested silicon variants, invalid descriptors, warm/cold and error paths.
9. Regression reviewer: run all relevant prior driver tests and comparative hardware lab.
10. Refactor reviewer: ensure names/contracts are idiomatic Rust without obscuring correspondence to C.

### 32.2 Required per-driver progress ledger

`work/driver-<name>/progress.md` should include:
- baseline commit and source/C commit;
- scope + files allowed to change;
- device IDs and hardware/capture provenance;
- current source-audit counts by functional area;
- batch IDs, file/function coverage and commits;
- replay result and first divergence per capture;
- test counts and untested branches;
- hardware test report IDs;
- won't-fix list with rationale and scope;
- questions parked and decisions already settled;
- handoff state and next exact action.

A new session must resume from the first unfinished batch and must not re-open decisions that are already recorded.

### 32.3 Driver source mapping rules

- C/vendor source commit is immutable input; do not cite a moving `master` branch as proof.
- Record all compiler flags that change behavior, firmware file hash, USB mode and vendor driver version.
- Each register constant/table must be generated or copied from a reviewed source range; store source `file:line` or generator rule.
- Keep read/write ordering, delays, retries, ACK wait, poll mask and error propagation faithful to C.
- Port every runtime branch the chip can reach; branch not tested on this hardware is `ported-untested`, not omitted.
- If one branch is not applicable, document exact reason and IDs/conditions that exclude it.
- Do not program EFUSE/EEPROM one-time fuses. Treat any write-path to these fuses as a hard review blocker.
- No mutable global state; two same-chip adapters in one process must have isolated runtime state.
- Replay is a verification oracle, not the source of initialization bytes.

## 33. Safety and authorization policy as an explicit subsystem

The application includes features that can transmit management frames, impersonate an AP, interact with client association state, or run credential recovery. In Rust, safety checks must be centralized rather than scattered across UI button callbacks.

### 33.1 Policy service

Create `OperationPolicy` with typed operation categories: `PassiveObserve`, `LocalFileAnalysis`, `CredentialVerification`, `ActiveTransmit`, `NetworkServiceEmulation`, and `ExternalCredentialSubmission`. The policy layer must decide:
- whether the operation is read-only or transmits;
- which explicitly authorized target is selected;
- whether the requested operation is supported by the current radio/driver;
- whether the user has confirmed the target and impact;
- whether a maximum duration/rate is configured and bounded;
- whether another task holds the radio lease;
- whether a cancel/stop path exists and is live;
- whether data leaves the device (especially third-party API upload).

### 33.2 UX and audit log

- Start in passive observation mode.
- Show the selected target, operation category and TX-capable adapter before any active operation.
- Require explicit confirmation for operations that transmit or host a network service.
- Provide a persistent active-state indicator and immediate stop control.
- Record only the minimum audit metadata needed to explain what ran; avoid logging credentials or unredacted network identity by default.
- Make third-party upload opt-in with endpoint, file/metadata scope and retention disclosure; the WPA-Sec feature is backlog and requires operator permission before being shipped.
- Fail closed if the policy service or capability check cannot determine the authorization state.

This section defines software guardrails and UI controls, not a set of offensive radio instructions.

## 34. Backlog: preserve separation from strict port parity

A complete plan must list backlog work so it is not forgotten, but must not silently promote proposals into current release requirements. Each item should be one of `existing-parity`, `known-bug`, `planned-feature`, `deferred`, `undecided`, or `rejected`.

### 34.1 Known bugs from `docs/planning/BUGS.md`

| Issue | State in the pinned docs | Rust requirement |
|---|---|---|
| EFUSE-derived antenna/TX power values hard-coded to tested unit | known defect | design EFUSE reader as first-class; don't copy one-card constants |
| PSK-SHA384 / FT-PSK-SHA384 unsupported | known feature gap | preserve unsupported reason; add only with correct crypto/hashcat compatibility and test vectors |
| WPA Enterprise credential capture/verification gap | known feature gap | separate capture type and data model; do not force into HC22000 schema |
| Missing TX locks in `rt3572`, `rtl8187` | known concurrency bug | per-device TX serialization and ordering tests; document if hardware-safe lock semantics differ |
| Focus UI CPU use | known performance issue | profile after parity; use derived view state and dirty rendering |
| RTL8821CU silicon MAC not reported | known driver bug | regression test in driver bring-up result |
| MT7612U LOAD_CR timeout | intermittent bring-up issue | exact timeout/retry/state test and real replug/warm-cycle evidence |
| ACK filter differences across chips | incomplete survey | maintain four-way ACK capability matrix |
| WEP work continues after device loss | cancellation bug | device-loss token cancels dependent tasks and releases leases |
| MT7601U burst TX drops | measured driver limitation/bug | preserve baseline and quantify throughput without overclaiming |
| RTL8822BU device model ambiguity (`2357:0115`) | identification limitation | represent ambiguous product identity instead of inventing model |

### 34.2 Planned / undecided / deferred features from `FEATURES.md`

| Feature | Classification | Porting handling |
|---|---|---|
| About screen / check for updates | planned | optional opt-in network check; not a parity blocker |
| WPA-Sec submission/polling | planned + external approval required | leave disabled until provider permission, secret storage and explicit upload consent exist |
| Consolidate keys/PINs/WEP in `.meta`, preserve reading legacy text files | planned data cleanup | compatibility reader first; migration with backup and roundtrip tests |
| Save every PSK found by a single job | planned correctness improvement | model multi-key job results; test no result is lost |
| Show probed SSIDs | planned UI improvement | add display/export of session set; avoid logging secrets |
| AP count in encryption/channel filters | planned UI improvement | derive counts from scanner snapshot |
| Drag/drop arbitrary `.pcap/.cap` into capture directory and auto-index by contents | planned | keep distinct from existing explicit `CaptureImport` behavior |
| Auto-decloak known APs | opt-in planned | preserve user setting and candidate confirmation; no implicit network TX on app load by default |
| Enterprise EAP-MSCHAPv2 / PEAP | ported-phase-9 (via LIVE HEAD) | ported in batch 17 from the live tree (absent from the baseline): `wifit3-audit::eap` + `::enterprise`, 108 tests. Real TLS is a typed gap (`TlsBridge` seam + `FakeTlsBridge`; `CertError::NoTlsStack`) — no TLS crate, no openssl CLI; cleartext GTC/MD5 capture is real and tested |
| Windows timer precision experiment | planned performance investigation | measure CPU/battery before adopting |
| AutoDeauth settings modal / Focus TX method dropdown | planned UI | expose typed settings only after policy/authorization review |
| Remappable keybindings | planned UI | config schema + conflict detection |
| Preferences full-screen mode | planned UI | UX change, not required for feature parity |
| Per-channel RX compare script | planned tooling | include in maintainer lab suite |
| Very large wordlist seeking | planned performance | use bounded streaming and byte offsets, not load entire list |
| Captive Portal | ported-phase-9 (via LIVE HEAD) | ported in batch 17 from the live tree (absent from the baseline): `wifit3-audit::portal` (netstack ARP/IP/UDP/TCP/DHCP/DNS/HTTP/captive + responder + campaign), 63 tests; PSK verification reuses the hashcat-identical `crackable_pairs`→`hc22000_line`→`psk_matches` path |
| Online brute-force campaign | undecided | not porting requirement; exclude unless separately approved and scoped |
| Multi-threaded CPU Crack | deferred | keep single-thread behavior initially; benchmark before enabling parallelism |
| Hashcat v3 nonce correction before hashcat 8 | deferred compatibility item | document supported external Hashcat versions; don't silently change hashes |
| WPS improvement bundle | deferred | keep known tests/capabilities; no scope creep |

**Decision record — Phase 9 is a two-lineage composite (drift review, 2026-12-31).** The
live tree (`9f018fe2`) and the pinned audit baseline (`64be4a3e`) are **not** linear: they
diverge from merge-base `a8f5fc82` (`wifit3 0.7.3+termux.1`). The baseline side merged
upstream `derv82/wifit3@ec59ca7b` (0.9.0: SAE/WPA3, rtl8852au/rt2870, WEP refactor; ~420
files), while the live side added the EAP/enterprise/portal stack, WPS-relentless and radio
fixes (~38 files) at version 0.7.3. Phase 9 therefore ports from **both** lines and records
the source per file: baseline for WEP/SAE/storage/driver registry, LIVE HEAD for
`pbc`/`pin`/`wps/{enrollee,registrar}`/`eap`/`enterprise`/`portal`. Consequence for Phase 14:
a single diff against the baseline is **not** valid — Rust will read as "over" (eap/
enterprise/portal/pin-relentless), "different" (WEP refactor) and "under" (baseline-only SAE
suite, rt2870/rtl8852au) at once. Phase 14 must either merge the 30 live commits into the
reference line or re-pin Rust-as-composite as the new reference; 10 files drift on **both**
sides (`campaigns/pin.py`, `chips/driver.py`, `chips/mt7601u/*`, `ui/app.py`,
`ui/focus_model.py`, `ui/screens/focus_v2/{campaign_controls,screen}.py`,
`wlan/{interface,sink}.py`) and will conflict on any future reconcile. Ralink firmware blobs
also drift by byte (live 4096 B per-chip vs baseline 8192 B shared `rt2870.bin`) — one
canonical set must be chosen before the Phase 13 manifest is finalised.

### 34.3 Research notes that must not be interpreted as shipped code

- `docs/planning/DECLOAK.md` distinguishes implemented Focus decloak from missing candidate modal, candidate source UX and persistence behaviors; it also identifies future CSA-based discovery as invasive and unimplemented. Preserve only currently implemented behavior in initial parity; track candidate modal as planned. Additional passive discovery sources such as Multiple BSSID, RNR, OWE Transition and FILS are ideas, not existing behavior.
- `docs/planning/FAKEAP-RESEARCH.md` is comparative research and test notes, not the executable implementation spec. It distinguishes push and pull behaviors and records client-specific test observations. Do not copy comparative tool behaviors into Rust unless they are present in current `campaigns/eviltwin/` code and explicitly approved.
- `docs/LINUX-PERMISSIONS.md` target design (one rule pair per kernel module) is a proposal only. The parity port must first mirror current code; a future permissions redesign requires a separate change record.

## 35. Licensing, attribution and supply-chain gates

### 35.1 Three separate license classes

1. **Application and driver code:** repo's stated license is GPL-2.0-only. Confirm each Rust translation's derived-code provenance and include required GPL license/copyright notices.
2. **Firmware and opaque binary blobs:** do not label these GPL by association. Retain vendor source, exact redistribution terms, checksum and attribution from firmware provenance records. A firmware blob with unresolved redistribution status is excluded from release until legal review.
3. **Generated datasets/assets:** vendor/OUI feeds, default PSK tables, card artwork and generated register tables may have separate source terms. Record these individually.

### 35.2 Source and build provenance

- Pin upstream Linux/vendor C tree commit, source archive hash and build flags per driver.
- Generate SBOM for Rust crates and native linked libraries.
- Record Rust toolchain, target triple, linker, NDK version (Android), build flags and source commit.
- Use locked dependencies in CI; audit advisories and license texts before release.
- Validate all executable assets and firmware checksums from a manifest.
- Sign release checksums; preserve reproducible build metadata where platform toolchains allow it.
- Do not bundle maintainer-only binaries, shell probes, or developer credentials into production distribution.

## 36. Performance and resource budget — measurable targets, not invented numbers

The existing application is a TUI with substantial packet parsing and live state; a Rust rewrite should be measured against a fixed representative workload, not asserted to be “lighter” without evidence.

Collect before implementation:
- idle process RSS after first render;
- steady scanner RSS with 1, 2 and 4 USB devices;
- CPU time over a fixed 5-minute scanner run and fixed Focus run;
- parser throughput (frames/s) with identical PCAP input;
- event queue high-water mark and packet drops under UI load;
- p50/p95/p99 USB receive-to-model latency;
- cold start time and time-to-first-screen;
- binary on-disk size (compressed release and uncompressed executable if applicable);
- peak memory while importing largest fixture ZIP and PCAPNG;
- CPU/RAM for CPU cracker separately from main app;
- energy/thermal behavior on a real Android device over a fixed 20-minute scanner soak.

Resource rules for low-memory Android:
- bounded channels between RX reader, parser, model reducer and UI;
- backpressure policy per event class (never drop durable handshake/capture events merely to keep UI smooth; coalesce replaceable signal/rate updates);
- cap AP/client history and stale-object retention;
- stream large wordlists and PCAP imports instead of buffering the whole file;
- separate CPU-intensive offline analysis from packet RX scheduling;
- avoid spawning one thread per adapter if an async driver can multiplex safely; preserve dedicated blocking RX threads for hardware where needed;
- expose memory and packet-drop diagnostics.

No exact RAM/CPU/binary-size promise should be written until actual target devices run the benchmark suite.

## 37. Delivery sequence refinement and dependency gates

The 14-phase outline in Section 16 remains, but the following *hard gates* should control whether the next stage may begin:

| Gate | Required evidence | Blocks |
|---|---|---|
| G0 — Inventory lock | tree hash, generated manifests, file disposition for all 1,910 entries | source refactor / deleting Python files |
| G1 — Native Android artifact | Rust binary starts in Termux, `--version`, `--help`, `--smoke`, correct ABI | claiming Android binary feasible |
| G2 — Android USB permission FD | permission prompt, FD handoff, separate context, replug and cleanup on actual Android | all chip bring-up migration |
| G3 — Driver API freeze | typed `Driver` trait, cancellation/lifetime rules, fake USB backend | porting all 27 drivers |
| G4 — Protocol golden parity | parse/build golden fixtures, fuzzing and PCAP semantics | migrating campaign logic and AP state |
| G5 — Representative family drivers | one complete validated driver per family with replay/hardware evidence | mass driver porting |
| G6 — Complete 27-driver audit | no unreviewed C paths; replay + unit coverage + docs for each driver | deprecating Python implementation |
| G7 — Storage migration | legacy fixtures read/write, job adoption and rollback verified | release candidate with existing users' data |
| G8 — Wireless/app services | multiradio, watchers, resource leases and job supervision pass stress tests | native TUI full integration |
| G9 — TUI and platform parity | all screens, shortcuts, modals, setup and shutdown behavior pass | feature-complete RC |
| G10 — Release proof | per-target actual binaries smoke-tested, hashes/SBOM/license review | publish release |

### 37.1 Pilot driver selection

Do not choose a pilot only because its code is smallest. Select one driver with available C source + USB capture + reliable hardware lab for each family, and a second pilot representing a distinct USB/firmware path. A suggested set for assessment (not an order mandated by the repo) is AR9271, one RT2x00 model, one mt76 model, one MT792x model, one RTL88xxAU model and RTL8922AU. Final pilot choices require source/capture availability and a device that can be physically tested.

### 37.2 Rollout and cutover

- Keep Python and Rust side-by-side during parity work, but never have both processes claim the same physical USB device concurrently.
- Add a data-only dry-run mode for importing existing captures/config without launching hardware.
- Run Python and Rust against the same PCAP fixtures and compare model events and saved artifacts.
- During real radio testing, assign one adapter to one process at a time and label the test run.
- Do not migrate the user's capture directory in place until backup, dry-run diff and rollback have been tested.
- Do not remove Python CI until Rust CI covers equivalent test classes and driver hardware acceptance evidence exists.

## 38. Required machine-readable deliverables

These must be checked into the Rust repo (or a dedicated `porting/` directory) before the first driver migration:

1. `audit/repository-inventory.csv`: every tracked path, file class, owner, disposition, size and hash.
2. `audit/source-to-rust.csv`: every runtime Python module mapped to Rust module(s), status and reviewer.
3. `audit/test-inventory.csv`: every test path, marker, suite, migrated Rust test path and execution tier.
4. `audit/maintainer-tools.csv`: every one of 205 top-level scripts/docs/assets, disposition and evidence.
5. `audit/driver-matrix.csv`: 27 driver source/test/tool/assets counts plus C source provenance, chipset variants, capabilities and support state.
6. `audit/feature-parity.csv`: every existing feature, current evidence, Rust path, test and status.
7. `audit/config-schema.csv`: every TOML key and migration rule.
8. `audit/storage-schema.csv`: every persisted format/key/enum/filename rule.
9. `audit/firmware-manifest.csv`: asset hash/provenance/license/consumer mapping.
10. `audit/risk-register.csv`: risk, probability, impact, owner, mitigation, trigger and residual status.
11. `audit/decisions/ADR-*.md`: Android USB, async runtime, TUI framework, crypto implementation, static linking and binary packaging decisions.

A document with prose descriptions alone is not sufficient. The CSVs allow an implementation team to resume, track coverage and prove what remains.

## 39. Expanded Definition of Done (additive)

- [ ] Every one of 1,910 tree entries has a recorded disposition: keep in app, migrate to dev tooling, preserve as documentation, preserve as source/fixture, generate from provenance, or intentionally retire.
- [ ] Every one of 744 runtime Python files under `src/wifit3/` maps to a Rust file/module or a written retirement decision; all 46 ANSI resources, 35 `.bin`, docs/data files and platform helpers are classified separately.
- [ ] `persist/config.py` fields have a complete schema table; no config key is silently lost.
- [ ] PCAP/PCAPNG and HC22000 parity includes malformed-file behavior and byte-level output checks.
- [ ] Job persistence adopts or safely stops every job according to its tool capability; PID reuse is handled.
- [ ] Termux USB ownership, backoff, multiple context behavior and replug lifecycle pass on real Android; static registry alone is not accepted as hardware support.
- [ ] Every UI screen and modal has a native replacement or documented removal approved as scope change.
- [ ] Every existing maintenance script has an explicit disposition; no future driver port depends on an undocumented Python-only lab.
- [ ] Known bugs and backlog remain visible; the Rust port does not claim to fix them unless the corresponding regression test and evidence are present.
- [ ] The 20-minute vs 30-minute soak definition has been reconciled.
- [ ] Firmware and external dataset licensing reviewed per asset, not blanket-inferred from repository license.
- [ ] Android binary dependency list states Termux:API / `termux-usb` / libusb responsibilities explicitly.

## 40. Next engineering action — create the audit registers before writing drivers

The next actual development PR should not start by translating `rtl8821au` or rebuilding the TUI. It should add the machine-readable audit skeletons, generate exact path manifests from the pinned commit, establish the Rust workspace and toolchain lock, and implement the smallest Android CLI proof (`--version`, `--help`, `--smoke`). Then prove the Termux descriptor handoff independently. Only after G2 is green should the team freeze the driver trait and start a family pilot.

**What this v2 adds over v1:** exact source/test/tool counts and per-chip register; corrections to the “single binary” and Android support assumptions; module-level protocol/wireless/model mapping; persistence schema, PCAPNG and import edge cases; full Termux FD lifecycle; OS setup parity; CLI/logging/shutdown contract; full TUI service and screen map; generated data lineage; maintainer-tool disposition; fuzz/property/hardware test plans; existing bug/backlog separation; contributor/review workflow; licensing/SBOM; benchmark metrics; release gates; and machine-readable coverage artefacts.

---

## 41. Implementation progress and decision log

_Last updated: 2027-01-03 (**Phases 0–3, 7–12 merged; Phase 13.1–13.4 complete pending G2 hardware smoke** — PR #24 (`4d4b168`, merge `f352595`) settled the Phase 13.1 canonical firmware set with plan §42.4 option C (hybrid per driver family) and synced `docs/RELEASE.md` with the release matrix/SBOM packaging gates; CI run 53339542720 all jobs green; workspace tests 2189/0; Termux artifact validation recorded in §41.10; Phases 4–6 still blocked on G2 hardware; Phase 14 cutover owner decisions pending)._

### 41.1 Phase status

| Phase | Status | Evidence |
|---|---|---|
| Phase 0 — Freeze and machine-readable inventory | **Complete (G0)** | Pinned baseline `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`; all 1,910 tree entries dispositioned in `audit/repository-inventory.csv`; 11 audit registers (`source-to-rust.csv` 744 rows, `test-inventory.csv` 518, `maintainer-tools.csv` 205, `driver-matrix.csv` 27, `risk-register.csv` 46, `feature-parity.csv` 149, `firmware-manifest.csv` 31 blobs, `config-schema.csv` 42, `storage-schema.csv` 43), `migration/BASELINE.md`, 5 ADRs in `audit/decisions/`, 27 driver ledgers under `work/driver-*/progress.md`. CI job `Audit registers and policy gates` re-runs all three generators with `--check` against the pinned baseline and passes the packaging policy greps. |
| Phase 1 — Rust skeleton and build matrix | **Complete (G1)** | 14 member crates at version `0.9.0+termux.1`, Rust edition 2024, toolchain pinned to `1.101.0`, committed `Cargo.lock`; CLI contract (`--version`, `--help`, `--smoke`, `--list-usb`, `--quiet/--debug/--trace`); 86 embedded assets (9,410,818 B) SHA-256 verified at run time; static driver registry (27 drivers / 2 shared bases / 416 ID rows / 413 unique / 3 duplicate claims / 5 zero-CD / 3 family resolvers / 8 setup keys); fingerprint (58,688 OUI entries), crypto data (7 model / 235 OUI algos / 605 OUI pins; 2,300 default passwords), protocol constants, TUI screen registry (18 screens / 46 ANSI assets), platform host detection + bounded Termux:API runner, USB stub backend. CI run 51879348125 is green on all 7 jobs: audit-verify, formatting, clippy `-D warnings` + 58 unit tests, cargo-deny supply chain, and builds/smoke tests for all three targets. |
| Phase 2 — Android USB proof of concept | **Implementation complete; G2 hardware sign-off open** | ADR-0001 Option A: `GrantedFd` RAII + pure-Rust `UsbfsContext` (`/proc/self/fd/<fd>` identity, `USBDEVFS_CONTROL`/`BULK`/`GET_SPEED`, 18-byte descriptor parse, hangup poll) and `MockBackend`/`MockContext`; same-binary Termux FD bridge (`--termux-usb-callback <socket>`, `AF_UNIX` `SCM_RIGHTS`, strict cmsg validation, `MSG_CMSG_CLOEXEC`, 0600 socket under `$PREFIX/tmp` bound before spawn, 120 s acquire timeout, SIGTERM→5 s→SIGKILL reap before unlink) and `TermuxManager` (2 s / 15 s reconcile, 30 s→600 s denial backoff, multi-context enumeration/lookup, explicit watcher thread). ADR-0002 deferred Tokio (std threads/blocking I/O only); R-014 resolved as quick 20-min grading gate vs 30-min full stability certification in `docs/GRADING.md`. CI run 51918188370 (commit `875f5be`, code identical to `d429d83`) is green on all 7 jobs (audit-verify, fmt, clippy `-D warnings`, workspace tests, cargo-deny, 3 target builds). Termux artifact smoke passes including `[ok] termux usb bridge: same-binary callback descriptor handoff verified`; real authorized USB device permission dialog/discovery/ioctl transfers/replug not yet exercised (no adapter attached) → gate G2 remains open. |
| Phase 3 — Domain model and protocol compatibility | **Complete** | 41 baseline source paths marked `ported` in `audit/source-to-rust.csv` (`text.py`, 27 `dot11/*`, 7 `models/*`, 6 `id/*` incl. generated OUI dataset). Golden/oracle tests in `crates/wifit3-protocol/tests/phase3_*.rs`, `crates/wifit3-fingerprint/tests/phase3_id.rs` and crate unit tests cover parser elements, WSC/SAE/WEP/CSA/BTM/EAPOL, models and fingerprint rules; malformed random/prefix/mutation battery is panic-free. Protocol dependencies are only `wifit3-crypto` + `wifit3-types`; fingerprint depends only on `wifit3-types`; no UI/USB leak. Feature-parity ledger updated via generator: 26 `ported-phase-3` rows (Fingerprinting 7, Security classification 8, Packet processing 11); `radiotap/Prism/AVS wrappers` remain `not-started` (constants only). Merged to `main` via PR #1 as merge commit `aa0f2dd`; CI run 51968940036 on `main` is green on all 7 jobs. |
| Phase 7 — Persistence, fingerprint and compatibility | **Complete (vault auto-crack coupling deferred to Phase 8)** | Branch `phase7-persistence` (PR #2). Batches 1–9 port 20 baseline sources plus partial `crack/passwords.py`, `crack/sae_recovery.py`, `wlan/sink.py` and `persist/vault.py` into `wifit3-crypto`/`wifit3-protocol`/`wifit3-storage` with baseline-mirrored unit tests; latest CI run 52096886952 (commit `6e4a88e`) green on all 7 jobs. The `JobManager` auto-crack submissions land with Phase 8's `wifit3-vault` (§41.7). |
| Phase 8 — Vault, jobs and external-tool adapters | **Complete** | Branch `phase8-vault` (PR #3), batches 1–4 (§41.8). Batch 1: the offline `crack/` surface (native PTW WEP cracker, default PSKs, SSID variants/wordlist reading) + the 63-test handshake-crackability oracle suite. Batch 2: `wifit3-vault` core — `VaultTool` contract, shared cracking queue/state machine, built-in CPU + SAE crackers, `JobManager` over the `VaultAccess` trait (jobs.json with legacy fields, reconcile, submit/poll/actions, cracked-key persistence). Batch 3a/3b: external adapters — Hashcat (explicit-argument-vector process, status-json log, potfile keys, named-pipe keypresses, quit-grace kill escalation) and Hashtopolis (User API + JSON:API v2 client over an injectable transport, hand-rolled HTTP/1.1, background worker, ADOPTABLE re-attach). Batch 4: auto-crack wiring — the `_auto_crack`/`_auto_crack_sae` triggers cross the crate boundary as `AutoCrackRequest`s over an mpsc channel (manager owns the Vault; the reverse edge would cycle), drained at the top of `poll_jobs` with the tool-side gates. Exit criteria met: known vectors pass; cancellation/cleanup passes (stop/skip/pause, quit escalation, zombie reaping, stop-archives, jobs-dir file cleanup); absent optional tools degrade to precise errors; no external tool is misrepresented as embedded. Final CI run 52147758445 (commit `498c1cc`) green on all 7 jobs; vault 180 + storage 346 tests. |
| Phase 9 — Audit workflow orchestration | **Complete** | PR #4 merged to `main` as merge commit `ed32ff9` (2026-12-30); branch `phase9-campaigns` (80 commits). All campaign families ported in batches 1–19 (§41.9): EvilTwin (`eviltwin::{punter,fake_ap,campaign}`), Enterprise/EAP (`eap::*` 13 modules + `enterprise::{responder,campaign}`, TLS as injectable `TlsBridge` seam with typed gap `CertError::NoTlsStack`), Captive Portal (`portal::*` incl. `netstack` 9 modules), WPS PIN/PBC/lock/pixie, WEP/SAE/PMKID workflows, reporting. Audit registers regenerated (67 audit + 95 asset + 1 registry files, `--check` pass); `migration/feature-parity.csv` records the new families. Local `wifit3-audit` 452 tests green (443 unit + 9 evil twin integration). CI run 52833907033 on commit `e3c9dec` green on all 7 jobs; post-merge CI run on `ed32ff9` green. Two-lineage composite decision record added to §34.2. |
| Phase 10 — Platform setup | **Complete** (merged `cbac691`, PR #7) | Batches 10.1–10.5 (§42.1): typed `DeviceManager`/`DeviceWatch`/bringup over injectable `UsbBackend` (sysfs + Termux, 49 fault-injection tests); per-OS `Setup` capability seams (`SetupTermux` supported, `SetupLinux` udev+blacklist via pkexec/sudo, `SetupWindows`/`SetupMacOS`/ZeroCD/PnP typed gaps with `CapabilityReport` reasons); capability matrix `migration/platform-matrix.md` §5 + `docs/USB-ANDROID.md` §5–6; `PHASE10_FEATURES` register (8 `partial-phase-10`, ZeroCD/PnP `not-started` typed gaps); CI 7/7 green (run `53047123957`); two CI findings fixed in-lane (`a142a56` needless_return, `3740ef7` platform override flaky) + peap flake on main (`3b01c09`). |
| Phases 11–13 | **Phase 11–12 complete; Phase 13.1–13.4 complete (G2 hardware smoke open) — §41.10** | Phase 11 TUI runtime foundation + batches 11.5/11.6 (worktree `phase11-tui` tip `665cce2`, ADR-0003 `a81b91e`: dep-free runtime + screen lifecycle + Focus/Vault controllers + modals + `VaultWorkspace` + batch 11.6 parity gates — modal focus trap/invoker restore, bounded event drain, shutdown cancel seam, colorless/16-color theme, scanner AP eviction, binding-action coverage, 18-screen `PARITY.md` tied to the registry + module split complete (no wifit3-tui production file >250 LOC; registry moved to `registry.rs`) + DeviceDialogs headless port + EAPOL aggregator/capture_log/PMKID-log/ENCRYPT-cell models + AP-table sort comparators + APRow/diff engine + focus guard chain/counting/beacon_rate + status composers/headline state machine + device_on_channel/router_identity_details + pbc_ignore_reasons + property-test deepening (`665cce2`, 306 tests, merged PR #5 `abcb38f`); render backend 11.2–11.6 complete via increments 1–11 (PRs #11–#17, #20–#23, tip `981312a`: ratatui 0.29 + crossterm 0.28, 18 screens, WiFFy 4-frame animation, idle-wait runtime loop, pty smoke, tui 375 tests); Phase 12 dev-tools (worktree `phase12-tooling` tip `63276ba`, PR #6: merged `main` as `e9602d7`; `porting::{peek,slicer,usbmon,rtw88,rt2x00,mt76}` + `generators` full-feed parity + batch 12.6 `id/frame.py` → `wifit3-fingerprint::frame` (39/39 mirrored + 8 contract) + batch 12.7 `id/scan.py` offline tracker/WPS M1 harvest → `wifit3-fingerprint::scan` (20/20 mirrored + 9 contract, parity oracle 30 fixture lines diff 0 vs LIVE) + batch 12.5 docs (`63276ba`: README/CONTRIBUTING/architecture/RELEASE/GRADING/DRIVER-PORTING/USB-ANDROID refreshed, new `docs/SUPPORTED-HARDWARE.md` + `docs/FIRMWARE.md`), 1,811 workspace tests passed/0 failed, 116 fingerprint + 143 devtools tests; ledger `7ac982d` + `f4099bb`; batch 12.4 disposition table done on `main` `df98aa2`: all 152 inventory-only rows now carry rationale + I/O contract or Rust test target, 10 reclassified to `keep-as-host-script`, ledger 136 keep / 49 replace-by-test / 34 port-to-Rust / 22 preserve); Phase 13: 13.1 canonical firmware option C merged PR #24 (`f352595`); 13.2 static registry + runtime asset SHA-256 checks; 13.3 release matrix PR #9 + packaging/SBOM PR #10; 13.4 Termux artifact validation §41.10 (hardware smoke blocked on G2). Expanded batches in §42. |
| Phases 4–6 | **Blocked on G2 hardware** | No driver bring-up code exists; all 27 drivers remain `not-started` in `audit/driver-matrix.csv`. Driver bring-up waits for G2 hardware sign-off (real USB adapter in Termux, plan §40). With Phases 0–3, 7–13 complete, only Phase 14 cutover planning remains G2-independent. |
| Phase 14 | Pending (owner-gated) | Canonical firmware bytes resolved by 13.1 (option C); cutover still requires the canonical-reference decision (§34.2), limitations acceptance, hardware evidence for driver claims, and migration-owner signoff. |

### 41.2 G1 artifact evidence (run 51879348125, commit `7c438bc`)

| Target | Artifact | `file` result | SHA-256 |
|---|---|---|---|
| `aarch64-linux-android` (API 24) | `wifit3-android-arm64` | ELF 64-bit LSB pie, ARM aarch64, dynamically linked `/system/bin/linker64`, stripped, NDK r30 | `15c2928426706c01f41737d0c8776be1210370a02525e0997c8ada933e8fb6e8` |
| `x86_64-unknown-linux-musl` | `wifit3-linux-x64` | ELF 64-bit LSB pie, x86-64, static-pie linked, stripped | `0823d4816fe722b182f897e8c970c35d42f7ab589a5b26fd9652d8d96d8a9462` |
| `aarch64-unknown-linux-musl` | `wifit3-linux-arm64` | ELF 64-bit LSB executable, ARM aarch64, statically linked, stripped | `32fe71d37e6c2f894ed76ac2f81ae10c20fdc78d13f5a4232dff2517d31fcbc7` |

Termux (Android ARM64) verification of the downloaded `wifit3-android-arm64`:

- `--version` → `wifit3 0.9.0+termux.1` (exit 0)
- `--help` → full CLI contract (exit 0)
- `--smoke` → all ten `[ok]` sections and `smoke: PASS` (exit 0); `platform: host detection active (termux)`; `usb backend probe: name=stub available=false`
- `--list-usb` → invokes real `termux-usb -l`; no device paths returned on this device → exit 1 with hint
- no arguments → `wifit3: TUI not implemented in Phase 1 skeleton` (exit 2)
- sha256sum matches the uploaded `.sha256` sidecar; the CI Linux x64 artifact was also smoke-tested natively by CI (version, help, smoke, `--list-usb` non-Termux rejection, no-arg exit) and the Linux arm64 artifact under QEMU user-mode.

### 41.3 Phase 2 artifact evidence (run 51918188370, commit `875f5be`)

Phase 2 includes the pure-Rust usbfs context, same-binary `termux-usb` permission FD
bridge, watcher/backoff/reconcile manager, fault-injection tests, ADR updates and the
R-014 soak decision. CI run `51918188370` on commit `875f5be` (code identical to
`d429d83`; the delta is documentation evidence) is green on all 7 jobs: audit-verify,
formatting, clippy `-D warnings` plus 94 workspace unit/fault-injection tests,
cargo-deny, and the linux-x64, linux-arm64 and android-arm64 build/smoke lanes.

| Target | Artifact | `file` result | SHA-256 |
|---|---|---|---|
| `aarch64-linux-android` (API 24) | `wifit3-android-arm64` | ELF 64-bit LSB pie, ARM aarch64, dynamically linked `/system/bin/linker64`, NDK r30, stripped (10,904,664 B) | `dad8c2879df2ae93a0bbfbbb974a7d8da65752292c060efd36f0d84c7449b585` |

Termux verification of the downloaded `wifit3-android-arm64` (device POCO `fleur`
`2201117PG`, Android 13 `TP1A.220624.014` build `V816.0.8.0.TKEIDXM`, kernel
`4.19.191-g6e5440f6a542`, Termux `0.118.0+dedc2b2`, `termux-api 0.60.1`; no USB
adapter attached):

- `--version` → `wifit3 0.9.0+termux.1` (exit 0)
- `--help` → full CLI contract including Phase 2 note (exit 0)
- `--smoke` → all 11 `[ok]` sections and `smoke: PASS` (exit 0); includes
  `platform: host detection active (termux)`,
  `usb backend probe: name=usbfs available=true (pure-Rust usbfs transport (ADR-0001 Option A); hardware validation pending)`
  and `[ok] termux usb bridge: same-binary callback descriptor handoff verified`;
  no `wifit3-*.sock` left in `$PREFIX/tmp`
- `--list-usb` → invokes real `termux-usb -l` (`[]` on this device) → exit 1 with
  no-device hint
- no arguments → `wifit3: TUI not implemented in Phase 1 skeleton` (exit 2)
- `env -u TERMUX_USB_FD wifit3-android-arm64 --termux-usb-callback <nonexistent>` →
  stderr `TERMUX_USB_FD is not set; cannot forward the descriptor` (exit 0)
- sha256sum matches the uploaded `.sha256` sidecar; Linux x64 and Linux arm64
  artifacts were built and smoke-run by CI.

Not yet covered (G2 hardware gate open): no USB adapter is attached, so Android's
USB permission dialog, a real `termux-usb -r` granted FD, `UsbfsContext` ioctls
against a real device, unplug/replug and multi-device hardware behavior were not
exercised. Mock/fault-injection tests and the same-binary pipe handoff are not
hardware evidence; R-001 and R-008 remain open.

### 41.4 Decisions recorded in Phase 0–2

- ADR-0004 (crypto): Accepted — pure-Rust `sha2`; no OpenSSL/C crypto library.
- ADR-0005 (static linking and packaging): Accepted for Phase 1–2 targets — static musl Linux binaries, NDK-linked Android binary, no external runtime; CI packaging gates reject shelling out to interpreters/shells and `dlopen`/`libloading`.
- ADR-0001 (Android USB backend): **Accepted (Phase 2)** — Option A pure-Rust usbfs with no `libusb`/`nusb`/JNI linked; same-binary hidden callback flag is `--termux-usb-callback <socket>` (plan §4.2's example name was illustrative). Hardware validation pending; reopen if real-device testing finds an ioctl/ROM incompatibility.
- ADR-0002 (async runtime): **Deferred** — Phase 2 uses `std` threads and blocking I/O only; no async runtime in `Cargo.lock`; Tokio remains a candidate for Phase 4/6 if measured concurrency needs justify it.
- ADR-0003 (TUI framework): Proposed — the TUI is a headless screen registry until Phase 11.
- R-014 (soak contradiction, §31.4): **Resolved (`resolved-phase-2`)** — `docs/GRADING.md` names the 20-minute soak as the quick grading gate and the 30-minute soak as full stability certification; `audit/risk-register.csv` updated via generator.
- Parity/robustness choices from baseline `termux_usb.py` are documented in `docs/USB-ANDROID.md` §2 (sorted context order, explicit watcher start, infallible context accessors, strict handshake validation, 0600 socket permissions, reap-before-unlink order).
- CI bootstrap details: `Cargo.lock` is committed and builds run with `--locked`; Linux musl artifacts are accepted as `statically linked` or `static-pie linked`; `aarch64-unknown-linux-musl` smoke uses Ubuntu's `qemu-user` (`qemu-aarch64`).

### 41.5 Decisions recorded in Phase 3

- **Scope mapping:** the 41 `ported` rows are `text.py`, 27 `dot11/*` (including `wep/`, `wsc/`), 7 `models/*` and 6 `id/*` (including `id/vendors.py`, emitted into `wifit3-fingerprint/src/generated_data.rs` from the pinned OUI table). `errors.py` stays skeleton-partial in `wifit3-types`: its taxonomy imports `usb.core` and its USB error mapping belongs to later app/platform phases.
- **Crate boundaries:** `wifit3-protocol` depends only on `wifit3-crypto` + `wifit3-types`, `wifit3-fingerprint` only on `wifit3-types`, and `wifit3-crypto` only on `sha2` + `wifit3-types`. `AccessPoint::seed_oui_vendor` / `with_oui_vendor` take a caller-supplied lookup so `wifit3-types` does not depend on `wifit3-fingerprint`.
- **No `regex` crate:** client category rules, SSID suffix stripping and OUI-vendor product patterns are hand-written matchers in `wifit3-fingerprint` (`client.rs`, `ssid.rs`, `product.rs`). The generated brand registry was corrected to use each product's real brand and carry `oui_vendor: Option<&'static str>` (16 distinct brands, 388 labels, 0 unknown against baseline).
- **WSC/EAP API choices:** `build_m1`/`build_m2` take an explicit `dev_pw_id` (the Python default was pushbutton/0); `build_m4`/`build_m5_enrollee`/`build_m6`/`build_m7_enrollee` return `Result` because IV generation uses OS randomness. Tests use these signatures. `test_registrar_and_enrollee_take_rf_bands_from_their_channel` depends on Phase 9 campaign objects; `rf_band_for_channel` plus M1/M2 tests cover the channel→rf_band rule.
- **Parser contracts preserved:** control frames and WDS frames are rejected like baseline (`control_frame_is_ignored`, `wds_frame_is_ignored`); SAE Confirm is rejected by the baseline's Commit-only parser (`parse_rejects_a_confirm`); `parse_rx_frame` strips trailing FCS and honors the length-field flag.
- **Feature-parity statuses generated, not hand-edited:** `scripts/portgen/audit.py::PHASE3_FEATURES` records evidence per feature (Fingerprinting 7, Security classification 8, Packet processing 11 = 26 `ported-phase-3`; ledger now 100 not-started, 26 ported-phase-3, 17 headless-registry-stub-phase-1, 6 partial-phase-1). `radiotap/Prism/AVS wrappers` stay `not-started`: only the linktype/FCS/Prism/AVS constants are frozen in `wifit3-protocol/src/lib.rs`; the header-stripping wrappers live in baseline `persist/pcap.py` and `scripts/capture.py` (Phase 7/9).
- **CI robustness fix (test-only):** `wifit3-usb` raw-fd tests now share a crate-local mutex so a concurrently opened descriptor cannot reuse a just-closed number before the `F_GETFD == -1` assertion. Production USB code is unchanged; this removes the flake seen in failed run 51967680642.
- **Coverage note:** the emoji rule test asserts fixed double-width scalars without `\u{fe0f}` plus a space (no `rich`/`unicode-width` crate), which is weaker than the Python `cell_len == 2` check; listed below as a known limit.

### 41.6 Open items and known limits

- **G2 hardware sign-off open**: real Termux with an authorized USB adapter (permission dialog, `UsbfsContext` ioctls on hardware, unplug/replug, multi-device) is required before declaring G2 green and starting driver family bring-up.
- **Phase 3 known limits:** radiotap/Prism/AVS header-stripping wrappers are not ported (Phase 7/9, constants only); `errors.py` taxonomy and USB error mapping remain pending; the emoji width rule test is weaker than Python's width check; PCAP/PCAPNG/HC22000 file parsing is Phase 7/8 (no capture-file parser in Phase 3).
- ~~Windows and macOS release targets are not in the build matrix~~ **Resolved
  and MERGED (PR #9, `25b4426`)**: windows-x64 leg + macos universal2 job
  (`lipo`) added with native `--version`/`--smoke`; the platform/vault seams
  are cfg-gated (`fd_bridge_gap.rs` typed no-op seam, `cfg(any(linux, android))`
  for usbfs/SCM_RIGHTS, unix-gated hashcat signalling with typed Windows
  stubs), and `.gitattributes` keeps embedded assets byte-exact against
  Windows CRLF checkout. All 9 CI jobs green (run 53269103351). Phase 13
  packaging gates (licence attach, SBOM, tag gate) merged in PR #10
  (`5769bf9`); the §26.4 Windows hashcat-PID parity gap remains open.
- Android hardware evidence is limited to CLI/TUI-registry/FD-bridge smoke on Termux with no USB adapter attached; no driver bring-up, capture, or hardware support claim is made.
- ~~Cargo reports `unused_dependencies` manifest warnings~~ **Resolved and
  MERGED (PR #8, `b895dbc`)**: 8 unused direct deps + 2 orphaned
  workspace entries removed (cascade-verified to a zero-warning fixpoint;
  no feature-unification side effects — none of the flagged crates define
  features); full gate on branch: fmt, clippy `-D warnings` exit 0 with zero
  warnings, `cargo test --workspace` 1593/0. Manifest + lockfile only.
- Termux evidence was captured in a temporary directory outside git (artifact `.sha256` sidecar matched) and removed after recording here.

### 41.7 Phase 7 first-batch progress (branch `phase7-persistence`, CI-green)

Ported the pure/persistence half of `persist/` plus the two `crack/` format helpers the
storage layer depends on, each with unit tests mirroring the pinned-baseline Python tests:

- `wifit3-crypto::hc22000_format` (from `crack/hc22000_format.py`): `Hc22000Line`,
  `parse_hc22000`, `read_hc22000`, `hashline_id`, `pmkid_hashline`, `eapol_hashlines`.
  Field-count/kind agreement, hex-length and FT-identifier validation match the baseline;
  PMKID/EAPOL line building routes through `wifit3-types::models::handshake_crack` so a
  writable hashline and a crackable verdict can never disagree.
- `wifit3-crypto::passwords` (subset of `crack/passwords.py`): `expand_wordlists` and
  `SSID_VARIANTS_VERSION`. SSID-variant generation and the default-passphrase list stay in
  `wifit3-crypto::default_passwords` (embedded asset) until the Phase 8 cracker lands.
- `wifit3-storage::save` (from `persist/save.py`): `SaveResult`, `fresh_path`,
  `existing_captures`, `HcFiles` (anonce/PMKID dedupe, append, consolidate),
  `save_handshake`, `save_pmkid`, `consolidate_hc_files`, `write_wep_key`, `write_wps_pin`,
  `write_wps_pbc`, `write_wpa_psk`. The baseline's global `Config.captures_dir` becomes an
  explicit `captures_dir: &Path` parameter.
- `wifit3-storage::sae_capture` (from `persist/sae_capture.py`): `SaeCapture` with
  big-endian byte vectors for the 256-bit scalar/element/PWE fields, `sae_capture_id`,
  `hc49800_line`, `hc51200_line`, `hc49800_path`, `write_hc49800`, `write_sae_capture`,
  `read_sae_capture`, `save_sae_capture` (scalar dedupe). JSON key set matches
  `audit/storage-schema.csv` row `*_sae.json`; `status` stores the `SaeCommitStatus` int.
- `wifit3-storage::probed_ssids` (from `persist/probed_ssids.py`): `ProbedSsidFile::sync`
  with sorted catch-up, line-break skipping, pref/dir reload and report-once-until-path-change.
- `wifit3-storage::exhaustion` (from `persist/exhaustion.py`): `wordlist_identity`,
  `capture_hashline_ids`, `record_exhausted`, `read_exhaustion`, `read_exhausted_wordlists`,
  `state_search_failed`, `configured_wordlist_names`; `.meta` `exhausted`/`wordlists` keys and
  merge/latest semantics preserved.
- `wifit3-storage::config` (from `persist/config.py`): typed `Config` with explicit
  `load_path`/`load_str`/`render_toml`/`save_path`/`load_default`/`save_default` instead of the
  baseline class-level globals; legacy flat-key migration (`hashcat_path`, `wordlist_path(s)`,
  `hashtopolis_*`) with table-wins precedence, atomic writes, and the §29.1 unknown-key
  retention — unknown top-level keys and unknown `[cpu_crack]`/`[hashcat]`/`[hashtopolis]`
  entries survive load→render→load, emitted with bare TOML keys where the key allows it.
- `wifit3-storage::meta` (from `persist/meta.py`): `MetaStore` with sorted-key pretty-JSON
  atomic writes (`indent=2, sort_keys` compatible), BSSID scan cache, `MetaFields`
  merge/keep-unknown/remove semantics, and the `_aa-bb-cc-dd-ee-ff.meta` suffix parser —
  an empty SSID prefix still parses, exactly as the baseline guard allows.
- `wifit3-storage::common` (from `persist/common.py`): legacy/aggregated filename parsers and
  the baseline regex oracles hand-written without a regex crate — `WPS_PSK_RE` `\s*`
  backtracking (fuzz-verified against the baseline regex: 20,024 cases, 0 mismatches),
  `WEP_KEY_HEX_RE`, the `WPS_PIN_RE` `<empty>` marker and the `SSID:` line reader;
  `safe_ssid`/`bssid_to_dashed`/`bssid_to_colon` re-exported from `wifit3-types::text`.

Deliberate typed differences (recorded, behavior-compatible): big integers are
`Vec<u8>` big-endian rather than Python `int`; `read_exhaustion`/`read_exhausted_wordlists`
take an explicit `&Config` instead of reading the baseline global; the default-passwords
asset has no on-disk path in the Rust build, so its identity is only resolvable when a
configured wordlist file exists (matches baseline "file missing → skip").

Batches 2–6 (same branch, each verified by CI on all 7 jobs):

- **Batch 2 — `persist/pcap.py` format layer** (`wifit3-storage::pcap`): classic pcap
  (both endiannesses, µs/ns magic), pcapng SHB/IDB/EPB blocks with per-interface
  `tsresol`/`fcslen`/`tsoffset`/linktype state, radiotap/Prism/AVS header stripping and
  FCS/bad-FCS handling, truncated-record tolerance, `write_pcap` with per-frame timestamps
  and wall-clock fallback. 24 local tests mirror `tests/persist/test_pcap.py` plus §25.3
  edge cases. The analysis half (`FourWayHandshake`, `HandshakePcaps`, `read_handshakes`,
  `read_access_points`) is explicitly deferred and the source row stays `skeleton-partial`.
  Verified by CI run 52052167963 (after `manual_div_ceil` ×2 and `useless_conversion` lint fixes).
- **Batch 3 — `persist/capture_history.py`** (`wifit3-storage::capture_history`):
  `load_capture_index`, `summarize`, `read_wep_key`, `read_wps_psk`, `body_ssid` for both
  legacy split names and per-AP aggregates, newest-first ordering and filename-SSID
  fallbacks. 21 tests; CI run 52052167963 green.
- **Batch 4 — `crack/wpa_psk.py`** (`wifit3-protocol::wpa_psk`): `mic_for`, `pmkid`,
  `sha256_pmkid`, `is_raw_pmk`, `pmk_matches`, `hashcat_plain`, `psk_matches`, `psk_verdict`
  across KDV 1/2/3 and FT-PSK, nonce-correction flags and router byte-order handling. CI
  run 52055921705 green. Kept in `wifit3-protocol` because both storage and crypto callers
  need the WPA helpers and `wifit3-types` already owns `Hc22000Line`.
- **Batch 5 — `crack/{prng,sae,state_search}.py` and `crack/sae_recovery.py`**:
  `wifit3-crypto::prng` (glibc TYPE_3 additive, Ralink/MediaTek 32-bit LFSR, eCos
  simple/simplest/Knuth models and recovery, 10 tests incl. `prng_vectors.json`),
  `wifit3-crypto::sae` (fixed-width `U256` P-256 arithmetic, SSWU/HKDF/derive_pt,
  hunting-and-pecking and H2E PWE helpers; big integers cross the public API as big-endian
  byte vectors), `wifit3-crypto::state_search` (rand/mask, GF(2) elimination, carry-branch
  state search; 5 tests), and `wifit3-storage::sae_recovery` (`SaeTarget`,
  `store_recovered_state`, `sae_target`, `passphrase_matches`; 8 tests, deferred
  `recover_sae_capture` left `skeleton-partial`). CI run 52057194108 green after commit
  `1c749ba` (clippy lint fixes).
- **Batch 6 — `persist/ap_state.py` and `persist/hc22000.py`**
  (`wifit3-storage::{ap_state,hc22000}`): per-key CURRENT/STALE/NOT VERIFIED status from
  dated hashlines, live verifications and AP-recovered keys, explicit `captures_dir`
  arguments instead of baseline globals, `Hc22000Import` with per-AP aggregate merge,
  duplicate detection and `.meta` date recording (36 + 8 tests). CI run 52063212513 on
  commit `ec97b23` green on all 7 jobs.
- Audit registers updated through batch 6 via `scripts/generate_audit.py` (local
  `--check` passes): `source-to-rust.csv` now marks 17 sources `ported` and 3
  `skeleton-partial` (`crack/passwords.py`, `crack/sae_recovery.py`, `persist/pcap.py`);
  `feature-parity.csv` records the batch 2–6 evidence rows (raw PCAP output partial,
  capture history, import partial, MIC/PMKID conversion, PRNG recovery, SAE partial,
  capture index, PSK status, nickname).
- **Batch 7 — `persist/pcap.py` analysis layer and the `wlan/sink.py` offline slice**
  (`wifit3-storage::{pcap_analysis,sink}`): `FourWayHandshake` (`from_pair`, `first_seen`,
  `messages_label`, `matches_psk`, `write`), `HandshakePcaps` (one pcap per ANonce
  instance, rewrite when the handshake gains frames, skip when it has none),
  `read_handshakes` (cumulative frame dedupe, timestamp ordering across files,
  beacon/probe-response/caller-SSID resolution, beacon/AKM backfill) and
  `read_access_points` (sink replay with frame timestamps, probe-response-as-beacon,
  hidden-AP decloak from the last reveal frame, PMKID extraction). `OfflineSink` ports
  the pure model-folding half of the baseline sink: AP/client registry, per-card signal
  smoothing with the -100 dummy guard, encryption-rank evidence retention, decloak
  (probe response and accepted association), sibling clustering, handshake/PMKID
  tracking incl. `confirm_pmkid_akm`, WPS M1 + beacon identity, EAP-method observation
  with the no-username-privacy guarantee, SAE commit store (scalar keys, cap, observed
  statuses, own-MAC exclusion), WEP unique-IV tally, own/forged-MAC registry and
  probed-SSID recording, plus a `feed_raw_frame` convenience. Typed differences
  (recorded): explicit `captures_dir`/`now_epoch` parameters replace the baseline
  `Config.captures_dir`/`fresh_path` globals; `last_beacon_time` uses a
  process-relative monotonic clock (only differences are compared); `register_forged_mac`
  returns the registered string (baseline returns `None`). Live-only pieces stay out of
  scope and land with the live `PacketSink` in `wifit3-wireless` (§22.3): packet
  dashboard/`packet_stats`, async waiters/dispatch, `record_tx`/`record_injected_*`,
  `remove_access_point`, the delayed own-MAC release and the WEP ARP/ChopChop rings.
  Also fixed a real parity bug the new tests exposed: `wifit3-protocol::wsc::eap`
  `eapol_eap` wrote the 802.1X Packet Body Length as `len(eap) + 4`; the baseline writes
  `len(eap)`, and the oversized field made `WlanFrameParser` run past the frame end and
  classify every `eap_identity_response`/`eap_wsc_response` frame as `"data"`. Regression
  tests: length-field agreement in `eapol_framing_lengths` and an end-to-end
  `identity_response_frame_parses_as_eap`. 87 new local tests mirror
  `tests/wlan/test_sink.py`, `tests/wlan/test_sink_sae.py`, the picture edges of
  `tests/wlan/test_sink_picture.py` and the analysis half of
  `tests/persist/test_pcap.py` (incl. the UTF-8/Latin-1/GBK SSID cases); `wifit3-storage`
  232/232 and the full `wifit3-protocol` suite pass, `cargo fmt --all --check` and
  workspace clippy are clean. Audit registers regenerated: `persist/pcap.py` now
  `ported` (analysis row points at `pcap_analysis.rs`), `wlan/sink.py` added as
  `skeleton-partial` with the live-half deferral noted. CI run 52081089590 on
  commit `9fcc24b` green on all 7 jobs (after the `unused_assignments` fix for the
  `recompute_siblings` match).

- **Batch 8 — `persist/capture_import.py`** (`wifit3-storage::capture_import` +
  `wifit3-storage::zip`): `CaptureImport` composes `Hc22000Import` (the baseline
  inherits it). `add_paths` walks directories recursively, skips anything under
  the captures directory and reports per-file problems; `.hc22000`, pcap, key
  `.txt`, `.potfile` and `.meta` files dispatch like the baseline; `.meta` files
  merge by key (dicts merged recursively, lists unioned, any other existing value
  kept) and a nickname reaches the config only when the BSSID has none. The
  potfile grammar (`HASHCAT_POTFILE_LINE_RE`, `WPA_SEC_POTFILE_LINE_RE`) is
  hand-written without a regex crate, including the `$HEX[...]` plaintext
  decoding and the colon-count skip accounting. pcap import dates each 4-way
  hashline by its M2 frame and each PMKID by the earliest message carrying the
  PMKID, and `write_pcaps` emits one pcap per ANonce instance the captures
  directory does not already hold, named by the first frame's time.
  `wifit3-storage::zip` is the hand-written ZIP reader §25.4 requires: EOCD /
  central-directory / local-header parsing, stored and raw-DEFLATE entries
  (canonical-Huffman inflate written from RFC 1951), CRC-32 verification through
  `wifit3-crypto`, and DOS date/time to epoch conversion. Import hardening beyond
  the baseline: entry-count cap (10,000), per-entry decompressed cap (64 MiB),
  ZIP64 rejection, and skipping of `..`/absolute member names and symlink
  entries. Typed differences (recorded): explicit `captures_dir`/`save_pcap`/
  `Config` parameters replace the baseline globals; DOS timestamps are read as
  UTC (Termux has no timezone database, so local time is UTC there); a zip read
  error becomes a per-file problem instead of propagating; `save_psks`/
  `_save_psk` defer to the Vault batch, so the source row stays `skeleton-partial`
  and the potfile tests assert the collected lists instead of Vault state. 29 new
  local tests (11 zip, 18 capture import) mirror `tests/persist/test_capture_import.py`
  (minus the three Vault-dependent assertions) plus the zip hardening cases;
  `wifit3-storage` 261/261, fmt and storage clippy clean. CI run 52086275788 on
  commit `eca9bb0` green on all 7 jobs.

- **Batch 9 — `persist/vault.py` + `capture_import::save_psks`**
  (`wifit3-storage::vault`, `wifit3-storage::zip` writer, `capture_import`):
  the Vault caches the capture index (`load_capture_index`) and each AP's
  `ApState` and `pcap_handshakes`, with baseline revision/change-listener
  semantics (`revision`, `notify_changed`, `subscribe`, `refresh`). Ported: the
  read side (`persisted`, `cached_ap_state`, `ap_state`, `pcap_handshakes`,
  `ssid`, `displayed_ssid`, `_ssid_capture` PSK-files-last ordering,
  `all_captures`, `capture_payload`, `summary`, `detailed_summary` with the
  kind-label order, the `has_*` predicates, `wps_capture`), the credential
  lookups (`known_psk`/`_saved_psk`/`has_psk`, `verify_wpa_psk`), synchronous
  `propagate_verified_psk` over `_related_aps` (SSID family via `strip_suffix`
  from `wifit3-fingerprint` — storage gains that dependency, acyclic — or
  sibling BSSIDs via `OfflineSink`), the auto-crack threshold functions, the
  key writes (`save_wep_key`, `save_wps_pin`, `save_wps_pbc`, `save_wpa_psk`,
  `_saved_key` dedupe, `_record_key_recovered_again`, `record_live_verification`),
  the hashline saves (`save_handshake`/`save_pmkid` through `_save_hashlines`
  with `.meta` date recording, PSK verdicts and related-AP key adoption, plus
  the `save_pcap` handshake-pcap indexing), `save_sae_commit` (hidden-SSID
  guard, related-AP PWE adoption), `delete_ap`/`delete_key`/`_delete_files`,
  `recover_sae_pwe`, `write_missing_hc49800_files`, the legacy `.hc22000`
  consolidation counts, `move_nicknames_to_config`, `zip_captures` (through the
  new hand-written ZIP *writer* in `wifit3-storage::zip`: stored entries with
  CRC-32 and DOS timestamps — the baseline deflates; a hand-written compressor
  is out of scope and stored entries are valid ZIPs) and `open_directory`
  (`file_manager_command`: xdg-open/open/explorer, spawn-only).
  `capture_import::save_psks`/`_save_psk` completed over the Vault (key-file
  PSKs gated on a handshake/PMKID, wpa-sec PSKs, hashcat potfile PMK matching
  with the unmatched-line accounting). Typed differences (recorded): the Vault
  owns a `Config` snapshot that `refresh` re-points at (the baseline reads
  mutated class globals); propagation is synchronous (the baseline uses a
  one-worker executor); `ssid_family` lowercases instead of NFKC-normalize +
  casefold (no Unicode-normalization crate in the dependency policy; identical
  for ASCII SSIDs); the ported index load is infallible so `errors` stays empty
  until a fallible path lands; Python object-identity assertions became
  value-stability assertions; Windows opens the captures directory with
  Explorer instead of `os.startfile`. Deferred to `wifit3-vault` (plan §8.2):
  the `JobManager` auto-crack submissions (`_auto_crack`/`_auto_crack_sae` call
  sites carry the marker) and `add_probed_ssids`, so the `vault.py` row stays
  `skeleton-partial`. 50 new local tests mirror the read/write and WPS-vault
  portions of `tests/persist/test_vault.py`, `tests/persist/test_vault_wps.py`
  and the deferred `tests/persist/test_capture_import.py` PSK tests; two caught
  real parity gaps (the family key's leading-whitespace strip; the potfile ESSID
  field is hex text the baseline decodes). Storage 342/342, fmt and clippy
  clean. CI run 52096886952 on commit `6e4a88e` green on all 7 jobs.

Still pending in Phase 7: nothing — the `JobManager` auto-crack coupling lands
with Phase 8's `wifit3-vault`.

Batch 1 verification evidence:

- CI run 52036288304 (commit `d9f437d`, PR #2) green on all 7 jobs: audit-verify (generators
  `--check`), formatting, clippy `-D warnings --all-targets --all-features` + workspace unit
  tests, cargo-deny, and the linux-x64 / linux-arm64 / android-arm64 builds with smoke tests.
- `Cargo.lock` was deliberately absent so CI bootstrapped it (`cargo generate-lockfile` +
  `cargo-lock` artifact); restored from run 52036288304's artifact (84 packages,
  `serde_json` 1.0.157, `toml` 0.8.23) in commit `8142f66`, and CI run 52039780129 on that
  commit is green with `--locked` builds.
- Formatting is applied locally with the Termux `rust` package's rustfmt 1.11
  (`cargo fmt --all`) before each push; the CI `Formatting` job remains the gate.
- Registers regenerated via `scripts/generate_audit.py` (local `--check` passes):
  `source-to-rust.csv` marks the 8 fully-ported batch-1 sources `ported` and
  `crack/passwords.py` `skeleton-partial` (its remainder is deferred to the Phase 8 cracker);
  `audit/feature-parity.csv` + `migration/feature-parity.csv` record 5 `ported-phase-7`
  features (aggregate HC22000, split/legacy file compatibility, dedupe, metadata,
  wordlist history/exhaustion).
- Baseline-parity fixes proven against the pinned oracle: `read_wps_psk` replicates the
  `^PSK:\s*(.+)$` MULTILINE backtracking (20,024-case fuzz, 0 mismatches); the legacy
  `wordlist_path` test input uses single backslashes exactly as the baseline test's raw
  string; `meta_bssid_from_name` accepts the empty-SSID-prefix form the baseline guard allows.

### 41.8 Phase 8 progress (branch `phase8-vault`)

Batch 1 — the offline `crack/` surface completes and the Phase 3 handshake-crackability
port gains its oracle test suite:

- `wifit3-crypto::wep` (from `crack/wep.py`): `rc4_keystream`,
  `keystream_from_arp_cipher`/`ARP_REQUEST_PLAINTEXT` and the native PTW cracker
  (`PtwCracker`: additive per-IV root-sum votes via the first three public KSA steps,
  bounded best-first "fudge" search with stable vote ranking, tolerant verification that
  evicts odd-packet-outs). `tests/crack/test_wep_crack.py` ported 1:1 — the pickle
  round-trip becomes a `Clone` round-trip, the synthetic-IV generator a seeded LCG;
  40-/104-bit recovery, odd-packet tolerance and the no-false-key guard all pass. The
  RC4 known-answer test immediately caught a real porting bug (the PRGA output must be
  `S[(S[i]+S[j]) & 0xFF]`, not the raw sum), which is the point of the KAT.
- `wifit3-crypto::default_psks` (from `crack/default_psks.py`): `bssid_as_psk` and the
  validity-filtered, deduped `default_psks`; `tests/crack/test_default_psks.py` ported.
- `wifit3-crypto::passwords` completed (remainder of `crack/passwords.py`):
  `ssid_variants` (cases, suffixes, leetspeak, separators, common/year suffixes,
  0–9999 with the 8-byte padding rule), the byte-path `ssid_variants_bytes` for
  non-UTF-8 SSIDs, `all_ssid_variants` (defaults first, `$HEX[...]` encoding for
  unencodable candidates), the capped `ssid_passwords`, and text-mode wordlist reading
  with Python `errors="ignore"` byte-drop semantics (not U+FFFD replacement) and
  `\r\n`/`\r`/`\n` boundaries. `tests/crack/test_passwords.py` ported (7 tests incl.
  the `Café`/`Caf\xe9`/Cyrillic `$HEX[...]` vectors).
- `tests/crack/test_wpa_handshake.py` (63 tests) ported against the Phase 3
  `wifit3-types::models::handshake_crack`: 59 pure-crackability tests in-crate, and the
  3 hashline-binding halves (`eapol_hashlines`/`pmkid_hashline` withholding for reserved,
  vendor and mixed-Enterprise AKMs) in `wifit3-crypto::hc22000_format` (types cannot
  depend on crypto). All 62 pass on first run — the Phase 3 port is now oracle-verified,
  including the arrival-order binding rules (lone-M2 nearest-M1, reconnect spam,
  NC-tolerance gaps, M4 keystone withholding).
- Audit registers regenerated: `crack/handshake.py` → `ported` (destination corrected to
  `wifit3-types/src/models/handshake_crack.rs`), `crack/wep.py` + `crack/default_psks.py`
  → `ported` (new `PHASE8_PORTED` map), `crack/passwords.py` `skeleton-partial` →
  `ported`. Local: `wifit3-types` 89, `wifit3-crypto` 67, `wifit3-storage` 342 tests;
  fmt + clippy clean. CI run 52102235416 on commit `42a486c` (PR #3) green on all 7 jobs.

Batch 2 — the `wifit3-vault` core: `VaultTool` contract, the shared cracking queue and
both built-in CPU crackers, plus the `JobManager`:

- `wifit3-storage::VaultAccess` (new trait beside `Vault`): the manager-relevant slice
  of the Vault surface (`all_captures`, `ap_state`, `save_wpa_psk`,
  `propagate_verified_psk`, `notify_changed`), implemented for `Vault` by forwarding, so
  tests and alternate owners can stand in without a full on-disk index. Exported from
  `wifit3-storage`.
- `wifit3-vault` rewritten as the behavioral layer: `lib.rs` re-exports the canonical
  `wifit3-types::models::jobs` / `wifit3-types::models::access_point` vocabulary and
  keeps the crate-local `JOB_RECORD_SCHEMA_VERSION`, `JOB_PERSISTED_FIELDS` (16 fields,
  baseline `asdict` order) and `DEFAULT_DISPLAY_NAME`; the duplicate enums/types from the
  Phase 5 skeleton are gone (the baseline has no `JobRecordV1`).
- `tools/base.rs` (from `vault/tools/base.py`): the `VaultTool` trait
  (`name`/`label`/`description`/`capabilities`/`capture_types`/`can_crack`/`launch`/
  `poll_status`/`auto_crack_config`/`apply`), `jobs_dir`/`job_file` and
  `require_hashlines`.
- `tools/run_state.rs`: `RunShared`/`RunHandle` — one mutex + condvar per wordlist run
  replacing the baseline's `threading.Event`s and cross-thread attributes (stop/pause
  flags, tried/total counters, keys, exhausted/error/lines-empty), with the snapshot
  semantics `poll_status` reads.
- `tools/cracker.rs` (from `vault/tools/cracker.py`): `CrackQueue` (the baseline's
  `WordlistQueue` + `SsidPasswordsQueue` merged: `tool_state` persistence, SSID-passwords
  slot, labels, identities) and the `Cracker` trait (the `CrackerTool` state machine:
  `apply` PAUSE/RESUME/SKIP/STOP, `wordlist_ended`, exhaustion recording with
  `SSID_VARIANTS_NAME`/identity rules, progress/running/cracked/exhausted result
  strings). The embedded default-passphrase list travels as a virtual sentinel queue
  entry (`builtin/default_passwords.txt`, identity `default-passwords:v1`) instead of a
  resolved file path — a typed difference recorded here because the Rust build embeds
  the asset (plan §11.1).
- `tools/cpu_crack.rs` (from `vault/tools/cpu_crack.py`): `CpuCrackTool` — wordlist
  expansion with the not-found error, default-passwords sentinel insert + dedupe,
  per-entry identity capture, SSID-variant slot ordering (probed SSIDs before the first
  wordlist), `LinesByEssid` first-seen grouping with per-(password, ESSID) PMK
  derivation, the worker thread with pause/stop gating, adoption (`poll_status` with no
  live run restarts paused), wordlist-change detection, and `_running_actions`
  STOP-only-while-stopped/skipping. Test hooks: injectable `derive_pmk` and
  default-password source.
- `tools/sae_crack.rs` (from `vault/tools/sae_crack.py`): `SaeCpuCrackTool` — SAE-only
  `capture_types`, `can_crack` always false, per-run capture re-read with
  `sae_target`/`passphrase_matches` from `wifit3-storage::sae_recovery`, Commit-id-keyed
  exhaustion (`sae_capture_id`), SSID-variant fallback from `capture.ssid_bytes`, and
  immediate cracked-on-keys polling.
- `manager.rs` (from `vault/manager.py`): `JobManager` over `Box<dyn VaultAccess>` —
  insertion-ordered job map (baseline `dict` semantics for `jobs.json` order), tools
  registry, `load`/`save` with the legacy `automatic` alias, missing-`hashlines_path`
  fallback and corrupt-file reset; `reconcile_on_startup` (adoptable/live/dead/
  no-state/unadoptable branches, `Reconcile failed: …` isolation); `submit_job` with
  display-name, `_2`-suffix id collisions and hashlines written under `jobs/`;
  `poll_jobs` with the lazy once-per-poll capture lookup, singleton slot accounting,
  launch/poll error branches, cracked-key persistence (per-cracked-line SSIDs,
  propagation logging, status-key preference), `key_status` CURRENT stop/promote rules,
  moved-on notification; stop/skip/pause/resume/clear (`{job_id}.`-prefixed file
  removal only), `kill_all_running` (KILLABLE non-ADOPTABLE only) and reversed
  `get_active_jobs`. Batch 2 registers only the two CPU crackers; Hashcat/Hashtopolis
  land with batch 3.
- Tests ported from the baseline: `test_cpu_crack.py` 18/18 (KDV 1/2/3 anonce
  correction, SHA256 PMKID `***03`, hashcat example key, not-found/move-on, probed-SSID
  ordering via a `derive_pmk` spy, one-PMK-per-(password, ESSID), stop/pause gating with
  a condvar gate replacing `mocker`, launch rejection, auto-crack config, default
  passwords box, no-source refusal, skip-without-recording, exhausted-probed-nothing);
  `test_sae_crack.py` 10/10 (H2E 126 + H&P 0 stored PWE, exhausted not-found, old
  capture error, unreadable launch refusal, running actions, own-SSID variants,
  no-source refusal, Commit-keyed exhaustion, registration, never-offered-for-hashlines);
  `test_manager.py` 39/40 (all except `test_reconcile_recovers_the_key_of_a_hashcat_job_
  from_an_older_jobs_json`, deferred to batch 3 with the Hashcat adapter; the async
  propagation-failure test becomes a synchronous `Err` assertion); `test_cracker.py`
  queue-label case in `tools/cracker.rs`. 69 vault tests total, all passing.
- Typed differences recorded: sentinel default-passwords entry/identity; `submit_job`
  returns `Err` for an unknown tool instead of raising `KeyError`; `jobs.json` load
  iterates `serde_json`'s object order (BTreeMap-sorted keys) rather than Python file
  order — insertion order is preserved for everything the manager itself writes and
  reads back through `OrderedJobs`; reconcile/poll are synchronous (no futures).
- Local: `wifit3-vault` 69 tests, `wifit3-storage` 342 tests; `cargo check --workspace`
  clean; fmt + clippy (`-D warnings`) clean on `wifit3-vault`. Audit registers
  regenerated (`vault/tools/{base,cracker,cpu_crack,sae_crack}.py` + `vault/manager.py`
  → `ported`; `--check` passes). CI run 52121237995 on commit `6517c80` (PR #3) green
  on all 7 jobs (formatting, clippy+unit tests, linux-x64/arm64 + android-arm64
  builds, dependency/licence audit, audit registers + policy gates).

Batch 3a — the Hashcat adapter (external process) lands; the deferred hashcat
reconcile test is recovered:

- `wifit3-vault::tools::hashcat` (from `vault/tools/hashcat.py`): `HashcatTool`
  drives one external `hashcat` per queue entry. The executable comes from
  `job.config["hashcat_exe"]` and the command is an explicit argument vector
  (`-m 22000 --potfile-path … --status --status-json --status-timer 1 [user args]
  <hashlines> <wordlist>`) — never a shell, satisfying the packaging gate. The
  `--status-json` log tail is parsed for status/percent (status 5 → "Exhausted",
  6 → "Cracked!"), recovered keys are read straight from the potfile
  (`hashcat_plain`), a stale session pidfile from a killed run is removed, and
  stop/pause/resume are delivered as `q`/`p`/`r` keypresses with a 10 s quit
  grace that escalates to a kill. Process liveness uses the tracked handle when
  present and `kill(pid, 0)` + `/proc/<pid>/exe` image identity otherwise (PID-reuse
  guard), with zombie reaping (`terminate`+`wait`, deferred when a hashcat hangs on
  exit). `HashcatQueue` extends the wordlist queue with the log offset, keypress
  pipe, quit timestamp, SSID-passwords temp list and potfile path.
- `wifit3-vault::tools::hashcat_keypress` (from `vault/tools/hashcat_keypress.py`):
  the POSIX keypress channel — hashcat's stdin is a named pipe beside its log
  (`libc::mkfifo`, opened `O_RDWR`), and `send` writes a keypress, detecting an
  exited hashcat via `ENXIO`. The `Proc` trait (poll/terminate/wait/kill) wraps
  `std::process::Child` and is injectable for tests.
- `Cracker` is now generic over `CrackerQueue` (`Cracker<Q: CrackerQueue>`),
  mirroring the baseline's `CrackerTool[QueueT]`; `HashcatQueue` reuses the
  apply/wordlist_ended/exhaustion state machine. A typed difference: the baseline
  relies on Python's virtual `current_name`, so `HashcatQueue` overrides
  `current_name`/`label` directly (Rust has no virtual dispatch through the base
  queue).
- `JobManager::new` registers `HashcatTool` alongside the two CPU crackers; the
  deferred `test_reconcile_recovers_the_key_of_a_hashcat_job_from_an_older_jobs_json`
  is ported and passes (an adopted RUNNING hashcat job recovers its key from the
  capture's potfile and persists it under the cracked line's SSID).
- Tests: `test_hashcat.py` ported (46 tests — status/potfile, wordlist queue
  advance/skip/stop, default+SSID-password ordering, pidfile cleanup, keypress
  quit/pause/resume with kill escalation, log-tail reading, progress parsing,
  process identity, `split_args`) and `test_hashcat_keypress.py` POSIX cases (4).
  Deterministic liveness: tests that need a *dead* pid use a reaped child rather
  than a fixed number, because this Termux host has a foreign-owned pid 4242 that
  `kill(pid, 0)` answers EPERM (alive) for. Vault suite now 132 tests, all green.
- Typed differences recorded: the Windows `CONIN$` console-input path
  (`hashcat_console.py`) is a separate parity target (plan §26.4) and is not part
  of the linux/arm64/android build — those platforms use the POSIX named pipe, and
  a hashcat that takes no keypresses simply loses the pause button (Stop escalates
  to a kill), exactly as the baseline does when its console helper is unavailable.
  `hashcat_console.py` is recorded `skeleton-partial` for that reason.
- Local: vault 132 tests; `cargo check --workspace` clean; fmt + clippy
  (`-D warnings`) clean. Audit registers regenerated (`vault/tools/hashcat.py` +
  `vault/tools/hashcat_keypress.py` → `ported`, `hashcat_console.py` →
  `skeleton-partial`; `--check` passes). CI run 52130659546 on commit `8d2eea1`
  (PR #3) green on all 7 jobs.

Batch 3b — the Hashtopolis adapter (server-side cracking) lands:

- `wifit3-vault::tools::hashtopolis_api` (from `vault/tools/hashtopolis_api.py`):
  the Hashtopolis client. A JWT access key drives JSON:API v2 (`/api/v2`); any
  other key the User API (`POST /api/user.php`). Both API families are ported with
  their pagination (`page[after]` cursor loop), the server-error / unreachable /
  invalid-url taxonomy (`HashtopolisError::{Error, Unreachable}`), base64 hashlist
  paste, and the v2 "newest hashcat version" preference for a binary that declares
  WPA (22000) hashtypes. The HTTP layer is an injectable `Transport` trait, so the
  whole protocol is tested without a network; `HttpTransport` is a hand-rolled
  HTTP/1.1 client over `TcpStream` (no external HTTP dependency, honouring the
  one-binary contract and the "no wasteful downloads" constraint).
- `wifit3-vault::tools::hashtopolis` (from `vault/tools/hashtopolis.py`):
  `HashtopolisTool` — a background worker uploads the WPA\*01/02 hashlines, creates
  the task and polls `task_progress`/`cracked_keys`; `poll_status` reads the cached
  result and re-attaches an ADOPTABLE job from `job.api_id` after a relaunch; stop
  archives the server task; an unreachable server keeps the job RUNNING (the worker
  retries) while a server error ends it as ERROR. `uploadable_hashlines` and the
  FT-PSK exclusion match the baseline.
- `JobManager::new` registers `HashtopolisTool` alongside Hashcat and the two CPU
  crackers, completing the baseline's tool set for the offline job layer.
- Tests: `test_hashtopolis.py` ported — 29 API-client cases against a mock
  `Transport` (v1 + v2, pagination, error taxonomy, malformed replies, base64
  paste, archive PATCH) and 14 tool cases against a scripted fake API (cracked /
  exhausted / no-agent / server-error / unreachable-keeps-running / stop-archives /
  relaunch-adoption / other-server-refusal / server-recorded-without-key /
  uploadable-kinds / FT-only-not-crackable / auto-crack config / JWT v2 endpoint).
  Vault suite now 175 tests, all green.
- Typed differences recorded: HTTPS is not carried by this build (no TLS stack);
  `HttpTransport` turns it into a clean `Unreachable`/`Connect` error rather than
  linking rustls, consistent with the graceful-degradation rule (plan §8.2/§26.4).
  URL validation lives in `HttpTransport::parse_url` (empty/odd schemes and
  unbracketed IPv6 literals are `InvalidUrl`), mirroring urllib's `ValueError` /
  `InvalidURL`. The manager-level "reconcile adopts a running Hashtopolis job"
  case is covered at the tool level (`relaunched_app_polls_the_existing_task`);
  wiring it through `JobManager` needs a fake API injected into a registered tool
  and is folded into the batch-4 auto-crack work.
- Local: vault 175 tests; `cargo check --workspace` clean; fmt + clippy
  (`-D warnings`) clean. Audit registers regenerated (`vault/tools/hashtopolis.py`
  + `vault/tools/hashtopolis_api.py` → `ported`; `--check` passes).
- Decision — repository visibility: `rifanasad/wifit3-rs` was switched from private
  to **public** (operator decision). GitHub Actions is metered against the account
  billing/spending limit for private repos, which had rejected every job of this
  batch's first run (52137518097, "account payments have failed or your spending
  limit needs to be increased"); on a public repo Actions is free and unlimited, so
  the rerun of the same commit went green on all 7 jobs. No source change was
  involved — the batch-3b tree is byte-identical to the run that first failed.
- CI run 52137518097 (rerun) on commit `cda651d` (PR #3) green on all 7 jobs
  (formatting, clippy+unit tests, linux-x64/arm64 + android-arm64 builds,
  dependency/licence audit, audit registers + policy gates).

Batch 4 — auto-crack wiring completes the offline job layer: the baseline's
`Vault._auto_crack`/`_auto_crack_sae` triggers now reach the `JobManager`.

- Decision — breaking the Vault↔JobManager cycle: the baseline's `Vault` owns
  `JobManager(self)` and submits auto-crack jobs synchronously from inside the
  save paths, but the port fixed the ownership direction in batch 2 (the manager
  owns `Box<dyn VaultAccess>`), so the reverse edge would be an ownership cycle.
  Chosen resolution (operator mandate to deepen the plan where it is thin): an
  **mpsc channel carrying data only**. `wifit3-storage` defines
  `AutoCrackRequest` (tool name, capture, uncracked raw hashlines, probed SSIDs,
  SAE flag) and the `Vault` gains `set_auto_crack_sink(Sender)`; the save paths
  apply the baseline's storage-side conditions (a named `Config.auto_crack` tool,
  non-CURRENT status, `crosses_auto_crack_threshold` or a newly-stale status, a
  hashline capture; for SAE: the first Commit, non-public-key method) and offer a
  request. `JobManager` gains `set_auto_crack_receiver` and drains it at the top
  of `poll_jobs`, applying the tool-side gates (`auto_crack_config`, `can_crack`,
  probed-SSID injection via the shared `with_probed_ssids`) before `submit_job`.
  Typed difference: a submission lands within one poll tick of its triggering
  save instead of synchronously inside it; since the UI polls jobs on a timer and
  the drained job launches in the same tick, the observable behaviour (job
  appears and starts on the next poll) is preserved. The alternative
  (a synchronous callback into the manager) was rejected: it needs a lifetime
  parameter on `Vault` or reintroduces the cycle.
- `Vault::add_probed_ssids`/`probed_ssids` completed (the baseline's
  session-probed-SSID injection, sorted, applied only when the tool's config asks
  for `probed_ssid_passwords`); `with_probed_ssids` is shared with the manager so
  both paths inject identically.
- The four deferred storage assertions are recovered: a matching known PSK, a
  related-AP key cracking a Commit (CURRENT), and a cracked PBC capture submit
  nothing; a capture refuting a CURRENT PBC key submits exactly one request
  carrying the AP's uncracked hashlines. New mechanism tests cover the
  hashlines and SAE happy paths, the public-key-method SAE gate, and
  `add_probed_ssids`; five manager tests cover the drain (submit + same-tick
  launch, unconfigured/cannot-crack/unknown-tool drops, SAE skipping the
  `can_crack` gate).
- Local: vault 180 tests, storage 346 tests; `cargo check --workspace` clean;
  fmt + clippy (`-D warnings`) clean. Audit registers regenerated
  (`persist/vault.py` `skeleton-partial` → `ported` with the channel note;
  `--check` passes). CI run 52147758445 on commit `498c1cc` (PR #3) green on
  all 7 jobs.

Phase 8 merged to `main` via PR #3 as merge commit `f8716aa`; the `main` CI run
52148924231 is green on all 7 jobs.

### 41.9 Phase 9 progress (branch `phase9-campaigns`)

Batch 1 — the campaign workflow boundary: the radio-owning attack base class
lands in `wifit3-audit`, engine-pure and UI-independent (plan §16 Phase 9, §9).

- `wifit3-audit::campaign` (from `campaigns/campaign.py`): the `Campaign` trait
  (identity + button metadata, the type-level `visible`/`ineligible_reason`
  gates, `loop_body`/`teardown`/`check_auto_stop`) and the `CampaignSlot` radio
  mutex with its driver: worker thread, cooperative stop, exit-driven teardown
  on natural completion / user stop / crash alike, and lazy reaping so the next
  `run()` claims a freed radio. The baseline's class-level `active` slot becomes
  an explicit owned object; its `array.select_iface(ap.channel)` gate becomes an
  injectable `IfaceSelector` (the Phase 6 wireless engine supplies the real one;
  a plain `run()` is ungated, mirroring `array=None`).
- Typed differences recorded: asyncio tasks become std threads with
  `Arc<AtomicBool>` stop/done signals (ADR-0002); `check_auto_stop` is consulted
  inside the campaign's own loop at the baseline's await-equivalent points
  instead of from a UI tick (the UI cannot call instance methods on a
  thread-owned campaign) — the observable stop end is identical; Python
  exceptions become `Result`s and panics, both contained by the driver and
  logged like the baseline's `logger.exception`; status/headline rendering
  (`status_headlines`/`status_under_card`/`status_under_dash`) stays with the
  TUI layer — the baseline itself marks those properties an unfinished pass
  whose rendering "deliberately stays in `ui.focus_model`".
- Tests: `tests/campaigns/test_campaign_base.py` mirrored 1:1 (8 tests: mutex
  refusal, drain refusal, natural-completion teardown, contained `_loop` and
  teardown crashes with the baseline's log substrings via a capturing tracing
  subscriber, request-stop slot retention, idempotent stop) plus four additions
  (channel-gate abort, panic containment, gating defaults, log-sink delivery).
  `wifit3-audit`: 15 tests green, run repeatedly for timing flakiness.
- Feature ledger: the four coverable "Audit workflow" rows are now
  `ported/partial-phase-9` (`exclusive radio resource`, `active campaign
  ownership`, `eligibility reason`, `start/progress/stop/final result`);
  `explicit campaigns` (the button registry) and `event correlation` stay
  `not-started` for later Phase 9 batches, as does per-campaign behaviour
  (deauth/decloak/eviltwin/pin/pmkid/pbc/wps/wep/verify/saenguine), which lands
  batch by batch on the same boundary.
- Local: fmt + clippy (`-D warnings`) clean; audit registers regenerated
  (`--check` passes, 67 files). CI run 52163771738 on commit `3933f5c` (PR #4)
  green on all 7 jobs. PR #4 stays open until the Phase 9 batches complete,
  following the Phase 8 pattern (one PR per phase, merged at completion).

Batch 2 — the radio boundary and the first campaign family (deauth):

- `wifit3-wireless::radio` (the campaign-facing slice of `wlan/array.py` +
  `wlan/interface.py`): the `RadioArray` / `RadioLease` / `RadioInterface`
  traits + `LeaseSpec`. This is plan §16 Phase 9's "workflow boundary": the
  campaign state machines are engine-pure and drive the traits, while the real
  multi-card implementation (leases, channel plans, packet pipeline, registries)
  lands with Phase 6 behind hardware sign-off. Typed differences: the baseline's
  `async with lease` becomes lease-`Drop`-release; `wait_until`/TX are blocking
  calls on the campaign's worker thread; every `RadioArray` method is `&self`
  (the real implementation keeps the baseline's event-loop aliasing with
  interior mutability).
- `wifit3-audit::deauth` (from `campaigns/deauth.py`): `DeauthCampaign`
  (round-robin client bursts → broadcast deauth → CSA burst per round, stopping
  only on a NEW crackable handshake; PMF-required/invalid targets go CSA-only;
  the `visible`/`ineligible_reason` gates read `PSK_CAPTURE_AKMS` — now public —
  and the beacon presence rule), the `deauth_client`/`deauth_broadcast` TX
  helpers with the per-direction ACK tally, and the `DeauthClientOnce`/
  `DeauthBroadcastOnce` menu actions. `csa_target_channel` (which the baseline
  keeps in `eviltwin/campaign.py`) landed in `audit::csa`; the eviltwin row
  stays pending.
- `wifit3-audit::treelog` (from `campaigns/treelog.py`): the tree-connector
  markup family with the baseline's exact strings + `rich.markup.escape`.
- Tests: `test_deauth.py` mirrored 14/14 through a recording fake radio
  (`FakeArray`/`FakeIface` behind `Arc<Mutex<>>`, hooks firing exactly where
  the baseline's driver-mock `side_effect`s fire): round-robin order, the
  pre-existing-handshake rule, no-clients broadcast, replaced-capture
  identity, mixed-offer PMKID exclusion, the visibility/ineligibility gates,
  CSA-burst ordering + IE presence, both PMF CSA-only paths, unicast-ACK NAV,
  per-direction tally, group-frame NAV-zero broadcast — plus the two menu
  actions' log lines. `wifit3-audit`: 34 tests green.
- Audit registers: `PHASE9_PORTED` added (`campaigns/campaign.py` — missed in
  batch 1, fixed here — `campaigns/treelog.py`, `campaigns/deauth.py` →
  `ported`; `--check` passes, 67 files).
- Local: fmt + clippy (`-D warnings`) clean across audit/wireless/types;
  `cargo check --workspace` clean. CI run 52168112736 on commit `69a4a48`
  (PR #4) green on all 7 jobs.

Batch 3 — the decloak family and the association boundary:

- `wifit3-wireless::station` (new; the campaign-facing slice of
  `wlan/station.py`): `AssocState` + the `Association` trait (open-system
  auth + association against one AP). Same Phase 9 split as `radio`: the
  campaign state machines are engine-pure and drive the trait, while the
  real exchange (frame builders, RX matching, timeouts) lands with Phase 6.
  The baseline's own decloak tests inject a fake `Association`, so the
  campaign logic ports verbatim against the boundary. Supporting primitives:
  `protocol::deauth::build_client_leaving`, `protocol::mac::random_hex_token`
  (`os.urandom(n).hex()`), `protocol::ie::SSID_MAX_OCTETS` now public, and
  `RadioArray::{guessid, decloak}` (the sink-backed reveal record).
- `wifit3-audit::decloak` (from `campaigns/decloak.py`): `SIBLING_SUFFIXES`
  + `candidates_from_sibling` (sibling SSID minus its band/type suffix, plus
  every in-house suffix, deduped, ≤32 octets), `DecloakInput`,
  `DecloakCampaign` (directed → broadcast probe sweeps, then the association
  claim sweep — invented-SSID check, re-auth only after a deauth, client-
  leaving announcement in the `finally`), and `KnownDecloakCampaign`
  (remembered SSID, every method on). Typed differences: the reveal poll
  watches `array.access_point(...)` instead of a live `ap.ssid` alias; the
  association is the injectable `AssociationBuilder`; and the remembered-SSID
  gate moves from the baseline's process-global `Config` read inside
  `visible()` to construction — `KnownDecloakCampaign::new` returns `None`
  when nothing is remembered, so the trait `visible` stays the hidden-AP
  check the button grid renders.
- Tests: `test_decloak.py` mirrored 11/11 (candidate generation ×4, probe
  frame round-trips through the real parser ×2, association-sweep state
  machine ×3 via a scripted fake, known-decloak gating ×2). `wifit3-audit`:
  45 tests green (3× repeat, no timing flakes — the sweep tests inject the
  association and never run the wall-clock probe loops). CI run 52171451989
  on commit `e31fa3a` (PR #4) green on all 7 jobs.
- Ledger: `campaigns/decloak.py` → `ported` (`PHASE9_PORTED`); the
  `explicit campaigns` feature row moves not-started → partial-phase-9
  (Deauth/Decloak/KnownDecloak are explicit typed campaigns with button_id
  gates; the Focus button registry lands with the remaining families).
  `--check` passes, 67 files.
- Local: fmt + clippy (`-D warnings`) clean; `cargo test --workspace` green.

Batch 4 — the WEP suite foundation (store + fake-auth gate):

- `wifit3-storage::wep_store` (from `wlan/wep_store.py`): the passive WEP
  capture store — `RateTracker` (sliding-window events/second with decay),
  unique-IV dedup per BSSID, the ARP-replay ring (`ARP_REQUEST_LENGTHS`
  size heuristic, both DS directions, `ARP_RING_MAXLEN` cap), the broader
  ChopChop chop-seed ring (`CHOP_MIN_LEN` runt gate), and the PTW
  crack-sample buckets with the separate sample-rate ETA (samples gate
  cracking, not unique IVs — the baseline's regression test is mirrored).
  Typed differences: the injectable `now: Optional[float]` becomes
  `Option<f64>` epoch seconds; `record` returns the `WepStats` by value
  (the baseline hands back the same mutable object); BSSID keys are
  lower-cased. The PTW cracker itself (`PtwCracker`, `rc4_keystream`,
  `keystream_from_arp_cipher`) already landed with the Phase 1 offline
  crypto (`wifit3-crypto::wep`).
- `wifit3-wireless::radio` RX boundary (new surface the WEP suite needs):
  `RxCallback` (`Arc<dyn Fn(Packet) + Send + Sync>` — the Phase 6 RX thread
  calls it), `register_rx_callback`/`unregister_rx_callback` (opaque id;
  the baseline unregisters by function identity) and `set_channel`. The
  baseline's WEP mocks drive exactly this surface.
- `wifit3-audit::wep::fake_auth` (from `campaigns/wep/fake_auth.py`): the
  `aireplay-ng -1` gate — lazy `start` (RX watcher only, no auth),
  `ensure_associated` with 3 silent auth rounds + 5s post-failure backoff +
  log-once-per-episode + recovery log, and the RX reaction to
  auth/assoc-resp/deauth replies addressed to our STA MAC (deauth/disassoc
  drops the association belief → reactive re-auth). Typed differences: the
  leased interface is passed per call (the campaign thread owns the lease),
  the exchange is blocking, and the shared state lives behind
  `Arc<Mutex<Inner>>` because the Phase 6 RX thread delivers into it; the
  baseline's `asyncio.Lock` serialization degenerates to the single campaign
  thread. The string phase (`idle|ready|...`) becomes the typed
  `FakeAuthPhase`.
- Tests: `test_wep_store.py` mirrored 19/19; `test_wep_fake_auth.py`
  mirrored 11/11 (the 3 frame-builder tests are already covered by the
  protocol `auth_assoc` port). The recovery test exercises the real RX path
  from a second thread (the baseline patches `_auth_round`). `wifit3-audit`:
  56 tests green (3× repeat); `cargo test --workspace` green (43 suites).
- Ledger: `wlan/wep_store.py` and `campaigns/wep/fake_auth.py` → `ported`
  (`PHASE9_PORTED`); `--check` passes, 67 files.
- Local: fmt + clippy (`-D warnings`) clean workspace-wide. CI run
  52175457434 on commit `a482fe0` (PR #4) green on all 7 jobs.

Batch 5 — the WEP IV engines (ARP replay + ChopChop):

- `wifit3-audit::wep::arp_replay` (from `campaigns/wep/arp_replay.py`,
  393 lines): the IV workhorse. Patient candidate trials (a multi-second
  window before a candidate is blacklisted), the AP-echo correlation verdict
  (FromDS + broadcast DA + SA==our STA — never the global IV count, the
  regression the baseline documents), the ToDS re-addressing of captured
  seeds, winner-stall handling (re-auth at 2s, demote at 6s), and the
  climb-with-peak-memory rate controller (2s windows > the AP's relay lag,
  EWMA-smoothed echo rate, settle-at-peak + periodic re-probe). Typed
  differences: the asyncio task becomes the blocking `run()`/`run_once()` on
  the campaign thread (`run_once` is one cooperative cycle — the tests drive
  it directly, mirroring the baseline's `await asyncio.sleep(0)`
  yield-polling); the echo counter + active/paused flags live behind an
  `Arc<Mutex<..>>` for the Phase 6 RX thread; the tuning knobs the tests
  shrink (`_WINDOW_S`, `_CTRL_START`, `_TRIAL_WINDOW`) are plain fields; the
  stop log omits the unique-IV count (the engine doesn't hold the store).
- `wifit3-audit::wep::chopchop` (from `campaigns/wep/chopchop.py`, 506
  lines): the identity-by-construction byte-walk — the guess is stamped into
  the candidate's destination MAC (`FF:rr:rr:rr:rr:GUESS`, sentinel bit in
  byte 1) and read straight back out of the AP's relayed Addr1[5]; the
  sentinel (guess 256, deliberately bad ICV) reports a non-vulnerable AP
  instead of failing silently. Drop-short wall handling, the offline head
  reconstruction (ARP: known-16 + AP-brute boundary byte; IP: version/IHL +
  TOS brute with computed total-length, all CRC-confirmed against the
  captured frame's own ICV), and the forged broadcast ARP handoff. The
  live-AP probe is the injectable `ChopProbe` (the baseline's `probe` kwarg —
  its tests inject a simulated AP the same way, so the byte-walk, the
  tag-and-read-back mechanism, the wall/brute paths and the IP reconstruction
  all run offline). Typed differences: the relay-read state (tag, accepted
  guess, sentinel flag) lives behind an `Arc<Mutex<..>>` for the Phase 6 RX
  thread; a `chop_last_byte_and_fixup` error (unreachable above the chop
  floor) degrades to an unfixed-truncated candidate instead of raising; the
  on_forged_arp callback's panics are contained by the campaign driver like
  any campaign panic.
- `wep/mod.rs`: the `WepStore` trait (arp_candidates/unique_count/
  chop_candidates — the baseline's `WlanArray.wep_store` surface), implemented
  for `wifit3_storage::wep_store::WepCaptureStore`.
- Tests: `test_wep_arp_replay.py` mirrored 12/12 (log shapes, ToDS
  re-addressing, lock-on, patience, IV-churn-without-echo, pause gate,
  unassociated TX block, pause/resume, and the 5 controller cases);
  `test_wep_chopchop.py` mirrored 13/13 (byte-walk recovery, silent-AP and
  sentinel bails, tag-and-read-back end-to-end through a simulated relaying
  AP, the wall + AP-brute boundary byte, IP-seed header reconstruction, the
  store-driven loop, the succeed handoff, the in-flight stop regression, and
  the 4 RX-matcher cases). The baseline's `@slow` loop test carries stale
  log-shape assertions ("forging packet"/"ChopChop packet forged") the
  current source no longer emits — the mirror asserts the source's actual
  strings and notes the discrepancy in-test. `wifit3-audit`: 85 tests green
  (3× repeat); `cargo test --workspace` green; fmt + clippy (`-D warnings`)
  clean workspace-wide.
- Ledger: `campaigns/wep/arp_replay.py` and `campaigns/wep/chopchop.py` →
  `ported` (`PHASE9_PORTED`); `--check` passes, 67 files. The `WepCampaign`
  orchestrator (`campaigns/wep/campaign.py`) stays pending for batch 6.
- Local: fmt + clippy (`-D warnings`) clean workspace-wide; `cargo test
  --workspace` green (43 suites). CI run 52190019718 on commit `0991d23`
  (PR #4) green on all 7 jobs.

Batch 6 — the WEP "Generate IVs" campaign orchestrator:

- `wifit3-audit::wep::campaign` (from `campaigns/wep/campaign.py`, 244
  lines): the single thing the Generate IVs button drives. Campaign-lifetime
  lease (STA MAC + channel shared by fake-auth/replay/chopchop), the
  fake-auth + ARP-replay lifecycle, the ~3s PTW crack cadence feeding
  `PtwCracker` from the capture store, the win path (green key badge +
  `ap.wep_key` + stop transmitting), and the ChopChop sub-mode as a
  foreground slice (replay paused; a forged ARP is filed as a replay seed).
  The UI reaches the running campaign through `WepControls` (command sender +
  ChopChop stop flag + shared `WepState` snapshot) because the slot driver
  thread-owns the campaign; the baseline reads live attributes.
- Typed differences: the baseline's three concurrent asyncio tasks
  (replay loop, crack loop, ChopChop task) interleave on the campaign's
  worker thread — one replay burst window per ~3s crack cadence, ChopChop as
  a foreground slice; stop responsiveness ≤ one window (campaign stop) / ≤
  one guess (ChopChop stop, shared flag read between guesses). The PTW
  search runs inline on the worker thread instead of a `ProcessPoolExecutor`
  (ADR-0002; the thread is already off the UI). The ChopChop slice is
  synchronous, so teardown needs no chop halt. `status_under_card` /
  `status_headlines` stay with the TUI layer (Phase 11).
- Boundary adjustments the orchestrator needed: `RadioArray::lease` now
  returns `Box<dyn RadioLease + Send>` (the campaign holds the lease as a
  `Send` field); `WepChopChop::run` takes `stop: &dyn Fn() -> bool` so the
  campaign ORs its own stop flag in; the three engines share one cloneable
  `EngineLog` (`Arc<dyn Fn(String) + Send + Sync>`) — the baseline passes
  `log_callback=self.log` to all three, which a `Box<dyn FnMut>` sink cannot
  be; `WepArpReplay::run_once` is now public (the campaign drives it).
- Tests: `test_wep_campaign.py` mirrored 4/4 (starts/stops both subattacks;
  subattacks run on the leased device as the lease's STA + lease release on
  stop; random-STA registration on non-active-monitor cards; key recovery
  from 40k synthetic samples under key `abcde` — deterministic here, no
  radio) + 2 additions (the WEP-only/hidden-SSID gates and the key-badge
  markup). `wifit3-audit`: 91 tests green; workspace doctests green — the
  run caught an indented numbered list in the module docs that rustdoc
  treated as a code block (a doctest parse failure `--lib` never sees);
  fixed with a fenced `text` block.
- Ledger: `campaigns/wep/campaign.py` → `ported` (`PHASE9_PORTED`);
  `--check` passes, 67 files. Note: the pinned-baseline tmp snapshot was
  cleaned up; the register now regenerates from a persistent git worktree of
  `wifit3-termux` at the pinned `64be4a3e` (`~/wifit3-baseline`). The WEP
  suite is complete; the remaining families (eviltwin, pmkid, wps/pbc, pin,
  sae-commit, probe, saenguine, verify) and the campaign registry follow.
- CI run 52195236013 on commit `44997e7` (PR #4) green on all 7 jobs.

Batch 7 — the PMKID harvest attack:

- `wifit3-audit::pmkid` (from `campaigns/pmkid.py`, 236 lines): the
  hcxdumptool-style harvester. Per attempt: Auth Req + Assoc Req (forced
  single-PSK RSN IE via `protocol::ie::force_psk_akm`, the generic fallback
  being `rsn_ie(CIPHER_CCMP)` — the baseline's `GENERIC_RSN_IE`) from a forged
  STA MAC, then an M1 poll of the registry; on M1 a 3× leaving-deauth burst
  and a stop (M1 is terminal: a PMKID-less M1 sets `NoKde` and never retries);
  on silence the MAC rotates (`RadioLease::set_random_mac`) and the attempt
  retries; exhaustion sets `NoResponse`. The PSK label the baseline writes on
  the live handshake (`hs.pmkid_akm = AKM_PSK`) becomes the narrow
  `RadioArray::set_handshake_pmkid_akm` registry label. Gates: visible =
  harvestable PSK AKM with a valid RSN, or unconfirmed encryption; ineligible
  = hidden SSID / no confirmed PSK AKM. PMF Required/Invalid short-circuit
  before any TX.
- Boundary changes: `AssociationBuilder` moved to `wifit3_wireless::station`
  (shared by decloak + pmkid; decloak re-exports it); `Association::associate_as`
  now takes the raw SSID element **bytes** (the baseline's Association carries
  bytes, so a non-UTF-8 SSID survives to the air — the mirrored utf-8/latin-1
  test needs it); `RadioLease::set_random_mac` + `RadioArray::set_handshake_pmkid_akm`
  added (fakes updated across deauth/decloak/wep-campaign/pmkid).
- Protocol: the remaining baseline `force_psk_akm` cases (SAE-first list,
  MFP-tail/group-mgmt drop, MFPC/BIP tail bits, 0xDD malformed) joined the
  `ie.rs` tests — the existing port test covered only the clean/pmf/too-short
  shapes.
- Tests: `test_pmkid_harvest.py` mirrored 10/10 (success + 3× deauth + single
  attempt; empty-M1 no-retry; silent-AP retry-then-give-up; PMF Required /
  Invalid / no-PSK-AKM short-circuits with zero TX; active-monitor armed vs
  skipped; the deauth frame shape; the raw-SSID-element assoc req for utf-8
  and latin-1) + 2 additions (the visibility/ineligibility gates and the
  PMKID-is-labeled-PSK registry check). The 4 `force_psk_akm` unit tests went
  to the protocol side. `wifit3-audit`: 103 tests green (4× repeat).
- Ledger: `campaigns/pmkid.py` → `ported` (`PHASE9_PORTED`); `--check`
  passes, 67 files. Remaining Phase 9 families: eviltwin, wps/pbc, pin,
  sae-commit, probe, saenguine, verify + the campaign registry.
- Local: fmt + clippy (`-D warnings`) clean workspace-wide; `cargo test
  --workspace` green (43 suites). CI run 52202900767 on commit `3418ba6`
  (PR #4) green on all 7 jobs.

Batch 8 — the SAEnguine SAE-Commit elicitation campaign:

- `wifit3-audit::saenguine` (from `campaigns/saenguine.py`, 176 lines):
  elicit one group-19 SAE Commit from a MediaTek AP — the input the offline
  weak-PRNG PWE recovery needs. The hunt loop sends a fresh random Commit
  (hunting-and-pecking, or hash-to-element from the registry's `sae_pwe`
  posture) and keeps the AP's first Commit-sequence reply through an RX-watcher
  slot; the anti-clogging-token (status 76) resend, refusal statuses, silent-AP
  retries, and the 3× leaving-deauth teardown all mirror the baseline.
  `recover_pwe` composes the registry commit + `state_search::recover_state` +
  `store_recovered_state` into the `SaeCapture`.
- Boundary/primitive additions: `crypto::sae::random_commit_point` (the public
  commit generator — uniform scalar in `[2, P256_ORDER-1]` by rejection
  sampling, QR y² x-coordinate; the baseline's `_generate_commit` point
  generation); `storage::sink::sae_scalar_key` made public (the registry key
  format the campaign must match).
- Typed differences: the PWE method reads the registry's `ap.sae_pwe` (the
  sink keeps it current off every beacon) instead of re-parsing
  `ap.last_beacon_frame` each loop; the reply wait polls the shared slot and
  also honours the campaign stop (the baseline blocks on the future until it
  times out); `recover_pwe` reads the commit through `RadioArray::access_point`
  instead of aliasing the live AP object.
- Tests: `test_saenguine.py` mirrored 12/12 (the four visibility cases, the
  hidden-SSID salt reason, the two refuse-without-TX gates, H&P kept + session
  torn down, silence resends, H2E-only vs default method, the anti-clogging
  token carried before the scalar with the +4 length, group-19 and generic
  refusals, the silent-until-stop exhaustion) + 2 `recover_pwe` additions (a
  weak-PRNG scalar recovers to a PWE; a non-P256 commit reports no crackable
  hash). The simulated AP answers each Commit from a scripted reply list and
  stands in for the capture sink's registry recording. `wifit3-audit`: 117
  tests green (4× repeat).
- Ledger: `campaigns/saenguine.py` → `ported` (`PHASE9_PORTED`); `--check`
  passes, 67 files. Remaining Phase 9 families: eviltwin, wps/pbc, pin,
  probe, verify + the campaign registry.
- Local: fmt + clippy (`-D warnings`) clean workspace-wide; `cargo test
  --workspace` green (43 suites). CI run 52207151057 on commit `cc979a1`
  (PR #4) green on all 7 jobs.

Batch 9 — the verify family (PSK + WEP live credential check):

- `wifit3-audit::verify` (from `campaigns/verify/{campaign,psk,wep}.py`):
  the shared `VerifyCore` lifecycle — wait for a fresh beacon via
  `RadioArray::wait_until` over `AccessPoint::last_seen` (2s age, 1.5s wait),
  lease the target's channel/BSSID with RX acks + active monitor, run one
  exchange under `catch_unwind` so a panic becomes `VerifyOutcome::Error`
  carrying the panic message (the baseline's `except Exception`), then always
  send the client-leaving deauth and settle (`_LEAVING_ECHO_S`). PSK:
  forced-PSK RSN trailer IEs (`force_psk_akm`) delivered through
  `Association::set_assoc_trailer_ies`, `associate(2)`, the M1/M2/M3
  replay with M2 MIC from `derive_pmk` over `ssid_bytes` + `derive_ptk`, the
  key descriptor version copied from M1, big-endian replay recount, 3
  attempts / 3 M2 resends, and the reason-15 timeout-after-resend rejection.
  WEP: whitespace-tolerant hex key parse (fallback raw bytes), LLC/SNAP
  decrypt check on passive `WepData`, then association plus 3 encrypted
  broadcast ARP requests (fresh IV, `rc4_keystream` + `wep_encrypt`) and the
  2.5s relay listen. Gates: hidden SSID ineligible, `channel()` = AP channel,
  stoppable false, `verified/rejected/error` outcome with optional error.
  `VerifyPinCampaign` (`verify/pin.py`) stays deferred to the WPS family
  (`WpsRegistrar`).
- Boundary changes: `RadioArray::next_frame(predicate, timeout)` (blocking
  RX wait; the Phase 6 array feeds it from a sink frame queue and must buffer
  relayed WEP replies), `RadioInterface::send_until_ack(&mut self, frame,
  max_retries) -> io::Result<bool>` (baseline `max_resends` / returns whether
  the frame was ACKed; fakes updated across the audit crate), and
  `Association::set_assoc_trailer_ies(&mut self, ies)` default no-op
  (baseline `assoc_trailer_ies` kwarg).
- Typed differences: the baseline's `asyncio.gather` of the WEP ARP sends and
  relay listen becomes sequential sends then `next_frame` wait (scripted
  fakes behave identically; Phase 6 buffers the reply); the test-patched sleep
  knobs (`_LEAVING_ECHO_S`, the ARP send gap) become `with_leaving_echo` /
  `with_arp_gap` builders; stop is not threaded into the association
  exchange (matches the baseline's unstoppable verify); the beacon check
  reads `access_point(bssid)` with the construction snapshot fallback.
- Tests: `test_verify.py` mirrored 18/18 non-PIN cases (lease spec; M3
  verified + exact step log strings; key-descriptor version 0x0109 parsed
  from the sent M2; M3 after a resent M1; M1-resent-3× rejected with 3 ACK
  calls; deauth after resent M1 reason 15 rejected vs reason 2 error;
  deauth before any resent M1 error; the 3 error paths M1-timeout /
  unacked-M2 / no-reply; association failure; not-heard with no lease;
  crashed exchange still leaving-deauth with bytes 0xC0 + BSSID + our MAC;
  WEP passive verified; wrong key rejected; hidden-SSID ineligible for both
  classes; M2 MIC keyed by `ssid_bytes` for UTF-8 and Latin-1 SSIDs). The 5
  `VerifyPinCampaign` cases stay with the WPS batch. `wifit3-audit`: 135
  tests green.
- Ledger: `campaigns/verify/{campaign,psk,wep}.py` → `ported`
  (`PHASE9_PORTED`); `explicit campaigns` row updated (verify family added).
  `--check` passes, 67 files. Remaining Phase 9 families: verify/pin,
  probe, eviltwin, wps (pbc/wps/pin) + the campaign registry.
- Local: fmt + clippy (`-D warnings`) clean; `cargo test --workspace` green
  (43 suites). CI run 52423555937 on commit `e12c8a1` (PR #4) green on all
  7 jobs.

Batch 10 — active AP identity probes:

- `wifit3-audit::probe` (from `campaigns/probe/{base,ap_probe,wps_m1,broadcom_wps}.py`):
  the `BaseApProbe` trait (`name`, `can_probe`, `probe(&array, &mut ap,
  &mut AssociationBuilder) -> ProbeResult`), `DEFAULT_PROBES` and `probe_ap`
  (can_probe filter, first ok wins, failures joined `"{name}: {detail}"` with
  `"; "`, no suitable probe → `"no suitable probes for network type"`).
  `WpsM1Probe`: channel/BSSID lease, 0.1s settle, registrar association with
  the WPS assoc trailer IE honouring `wps_version == "2.0"`, `associate(2)`,
  then `trigger_m1` over `WpsTransport` (EAPOL-Start with 0.35s resend / max 8
  / 3.5s total, Identity response, NACK on M1 carrying the enrollee nonce and
  a fresh 16-byte registrar nonce, 0.5s EAP-Failure / repeat-M1 wait,
  `apply_wsc_identity` → `IdSource::WscM1` `"WSC M1"`), always stopping
  transport + association and sending the leaving deauth.
  `broadcom_wps`: `WpsImplementation::{BroadcomWpsMonitor, Hostapd,
  Inconclusive}` classification, `ApEvent::describe`, zero-length first
  fragment via the new protocol `eap_wsc_response_with_flags`, EAP parsing
  and raw frame description, `next_event` on deauth/disassoc reason codes
  through `parse_rx_frame`, `enter_wps` (EAPOL-Start / Identity /
  WSC_START loop), `send_fragment` classification (EAP-Failure or reason-0
  deauth → Broadcom monitor, FRAG_ACK → hostapd, else inconclusive) skipping
  retransmitted Identity / WSC_START, and `probe_wps_implementation` with
  enrollee association, `DataPeer` and always leaving-deauth.
- Boundary additions: `wireless::station::WpsTransport` (`send_until_ack`,
  `send_no_wait`, `recv`), `WlanTransport` (RX callback queue capped at 64
  dropping oldest, AP→us filter Addr1 == our MAC and Addr2 == BSSID,
  idempotent start/stop, `recv`/`drain`/`is_active`, `RX_QUEUE_SIZE = 64`)
  and `LiveTransport` over `&WlanTransport` + `&mut dyn RadioInterface`.
  `protocol::wsc::eap_wsc_response_with_flags(eap_id, opcode, flags, attrs)`;
  plain `eap_wsc_response` delegates with zero flags.
- Typed differences: the baseline send-callback + recv-only transport pair
  collapses into the `broadcom_wps::ProbePeer` trait (`send_1x`, `recv`) with
  `DataPeer` as the production implementation over `WlanTransport`; probe
  results are a typed struct rather than an untyped dict.
- Tests: `test_router_probe.py` mirrored 5/5 (incl. silent `trigger_m1`
  timeout ≥ 2 frames, M1 → NACK eap_id 7 with WSC_NACK enrollee nonce,
  EAP-Failure consumption) + 2 full probe wiring cases; `test_broadcom_wps.py`
  mirrored 7/7 (frame layout, `enter_wps` identity + WSC_START, EAP-Failure,
  reason-0 deauth, FRAG_ACK, reason-7 deauth, retransmitted WSC_START skipped
  and sent twice) + full wiring; `WlanTransport` 3 unit tests; protocol
  fragment-framing test in `phase3_wsc`. `wifit3-audit`: 151 tests green;
  `phase3_wsc`: 19; `wifit3-wireless`: 10.
- Ledger: `campaigns/probe/{base,ap_probe,wps_m1,broadcom_wps}.py` → `ported`
  (`PHASE9_PORTED`); audit row `identity probes` added; `--check` passes,
  67 files.
- Local: fmt + clippy (`-D warnings`) clean on
  `wifit3-protocol`/`wifit3-wireless`/`wifit3-audit`. CI run 52425989118 on
  commit `2e03486` (PR #4) green on all 7 jobs.

Batch 11 — WPS utility layer:

- `wifit3-audit::wps` (from
  `campaigns/wps/{__init__,pins,known_pins,lock,wps_algos,pixie}.py`):
  `pins` (`COMMON_PINS` 8 entries, `full_pin`, `join_halves`, `split_pin`);
  `known_pins` (`known_pins_for` wrapper over `wps_algos::pins_for_str`);
  `lock::LockTracker` (strike threshold 3, progress/reject/setup-locked
  notes, beacon-locked OR strike heuristic, observed lock duration via
  `Instant`, backoff clamped to `[min_wait, max_wait]`); `wps_algos` (nine
  BSSID generators, six ordered priority tiers with order-preserving dedupe,
  hand-written regex-equivalent matchers, OUI vendor lookup via
  `wifit3-fingerprint::lookup_oui` and the embedded `wifit3-crypto`
  `wps_pindb`); `pixie` (`PixieMode::{NullSecret, StaticSecret, Ralink,
  Rtl819x, EcosSimple, EcosSimplest, EcosKnuth}`, `PixieBundle`,
  `PixieResult`, `PixieConfig`, `DEFAULT_MODES`, `recover_pin` /
  `recover_pin_with`, lazy `HalfOracle` PSK cache, RTL819x glibc seed search
  with ±600s E-S1 / 10s E-S2 spans incl. post-2038 seeds, bounded eCos
  sweeps).
- Typed differences: regex rules become manual boundary/prefix helpers (no
  regex crate); lock timing uses `Instant` directly; `pixie` static secrets
  and candidate modes are owned Rust data; `wps_pindb.py` stays a generated
  dataset source (`wifit3-crypto` `assets/data/wps-pindb.json`), not ported.
- Tests: `test_wps_pins.py` 3/3, `test_wps_algos.py` 13/13 (+ regex-semantics
  / empty-vendor additions), `test_wps_pixie.py` 20/20, lock cases from
  `test_wps_campaign.py` plus defaults/bounds cases; `wifit3-audit` `wps::`
  40/40 (audit lib total 191).
- Ledger: `campaigns/wps/{__init__,pins,known_pins,lock,wps_algos,pixie}.py`
  → `ported` (`PHASE9_PORTED`); audit row `WPS attack primitives` added;
  `--check` passes, 67 files.
- Local: fmt + clippy (`-D warnings`) clean on `wifit3-audit`. CI run
  52427193553 on commit `38dbb7d` (PR #4) green on all 7 jobs.

Batch 12 — WPS registrar/enrollee state machines + VerifyPinCampaign:

- `wifit3-audit::wps::registrar` (from `campaigns/wps/registrar.py`):
  `PinResult` (success/first_half_wrong/second_half_wrong/timeout/proto_error/
  aborted), `AttemptOutcome` (reached_m1/refused/retries/config_error/detail),
  `config_error_name`, `disassoc_reason`, `describe_frame`,
  `eapol_start_wait(bool)`, `IDENTITY_STALL`; `WpsRegistrar<T: WpsTransport>`
  driving one PIN attempt as an external Registrar: EAPOL-Start/Identity open,
  M1/M3/M5/M7 exchange with M2/M4/M6/M8 builders, `config_error` NACK,
  active deauth / EAP-Failure refusal, M2D refusal, retransmit handling,
  message / EAPOL-Start / overall timeouts, `max_resends`, cooperative
  `should_stop`, injectable logger, `try_pin` → `AttemptOutcome`.
- `wifit3-audit::wps::enrollee` (from `campaigns/wps/enrollee.py`):
  process-global `UUID_E` (`OnceLock`) + `uuid_e()`; `WpsEnrollee<T: WpsTransport>`
  PBC enrollee side: EAPOL-Start/Identity response to WSC_Start, M1/M3/M5/M7
  from the AP's M2/M4/M6/M8 (DH key derivation, E-hash proofs, M8 credential
  decryption, binary-safe SSID/PSK), M2D refusal + NACK, M1 retransmission
  variant, teardown NACK then wait for EAP-Failure, message/overall/max-resend
  timeouts, cooperative stop; `run()` returns `AttemptOutcome`.
- `wifit3-audit::verify::VerifyPinCampaign` (from `campaigns/verify/pin.py`):
  WPS registrar association trailer IE (`wsc_2_0` from `ap.wps_version == "2.0"`),
  injectable `PinAttempt` seam (`with_try_pin`; default `live_pin_attempt`
  drives `WlanTransport` + `LiveTransport` + `WpsRegistrar::try_pin`),
  outcome mapping (M7 → `Verified` with `M7 received`, wrong halves →
  `Rejected`, timeout/proto/abort/locked → `Error` with detail), `<empty>` PIN
  label (`EMPTY_PIN_LABEL`) with `trying PIN <label>` log, hidden-SSID
  ineligible reason, always-sent leaving deauth.
- Typed differences: `WpsRegistrar`/`WpsEnrollee` are generic over an owned
  `T: WpsTransport` (no global monkeypatching of `eapol_start_wait`/sleep —
  `with_eapol_open_wait`, `with_msg_timeout`, `with_eapol_start_timeout`,
  `with_overall_timeout`, `with_max_resends`); tests use a loopback
  `QueueTransport` whose optional responder drives the fake peer
  synchronously on each send (no threads); the upstream-dropped guards
  M5/M7-before-M1 (registrar) and M6/M8-before-M2 (enrollee) are kept as
  explicit `ProtoError` paths with their own tests.
- Tests: `test_wps_registrar.py` 11/11, `test_wps_enrollee.py` 8/8,
  `test_verify.py` PIN cases (success, wrong halves, empty PIN, session
  failure) + hidden-SSID eligibility; `wifit3-audit` 214 tests green.
- Ledger: `campaigns/wps/{registrar,enrollee}.py`, `campaigns/verify/pin.py`
  → `ported` (`PHASE9_PORTED`); audit rows `explicit campaigns` and
  `WPS attack primitives` updated; `--check` passes, 67 files.
- Local: fmt + clippy (`-D warnings`) clean on `wifit3-audit`. CI run
  52723644896 on commit `5f07913` (PR #4) green on all 7 jobs.

Batch 13 — WpsPbcCampaign opportunistic PBC capture:

- `wifit3-audit::pbc::WpsPbcCampaign` (from `campaigns/pbc.py`, live HEAD
  `9f018fe2`): key `pbc`, no button, not stoppable; hidden-SSID ineligible
  reason. `capture()`: stopped → `Aborted` `stopped before start`; lease
  error → `Aborted` `no card can reach channel` (stands in for the
  baseline's elected-card check); `LeaseSpec` channel+BSSID+RX-ACK+active
  monitor with the `SETTLE_S` wait (`with_settle` knob) and active-monitor
  MAC adoption; WPS enrollee assoc trailer IE via
  `set_assoc_trailer_ies`; `RadioInterface::active_monitor_warning()` (new
  default-None trait method) logged with the `Continuing anyway` line;
  `associate(5)` with `assoc failed (<reason>); running EAPOL anyway`;
  non-SUCCESS outcome sends the client-leaving deauth while the lease is
  still open, then `Association::stop` and lease `Drop` release.
- `EnrolleeAttempt` seam (the baseline monkeypatches `WpsEnrollee`); the
  production path drives `WpsEnrollee` over `WlanTransport`/`LiveTransport`
  with the patient 5 GHz timeouts (msg 8s / eapol-start 6s / overall 40s,
  tx_ack resends 4), logging through the campaign sink and polling its stop
  flag. `tx_observer` (UI dashboard hook, no campaign caller outside
  `pbc.py`'s own tests) deliberately not ported; documented.
- `CampaignContext` grew `LogWriter`/`writer()`/`stop_signal()`: the sink
  moved behind `Arc<Mutex<>>` so sub-collaborators the baseline handed
  `log=self.log` / `should_stop=lambda: self.stopped` share the campaign's
  UI log and cooperative stop. `AttemptOutcome` derives `PartialEq`.
- Tests: `test_wps_pbc.py` 2/2 mirrored (lease arm/release + adopted MAC +
  leaving deauth on non-success; success skips it) + 6 additions (assoc
  failure runs the enrollee anyway, monitor warning logged, stopped before
  start takes no lease, stopped during setup still leaves, lease failure
  reports no-card, gates/metadata); `test_wps_pbc_recovery.py` 3/3 mirrored
  (client-leaving deauth + disassoc frames in `deauth.rs`, patient 5s
  `msg_timeout` default in `enrollee.rs`). `wifit3-audit` 223 tests green.
- Ledger: `campaigns/pbc.py` → `ported` (`PHASE9_PORTED`); audit rows
  `explicit campaigns` and `WPS attack primitives` updated; `--check`
  passes, 67 files.
- Local: fmt + clippy (`-D warnings`) clean on the three touched crates. CI
  run 52730709321 on commit `0015d20` (PR #4) green on all 7 jobs.

Batch 14 — WpsCampaign PIN sweep:

- `wifit3-audit::pin::WpsCampaign` (from `campaigns/pin.py`, live HEAD
  `9f018fe2`): full takeover of the Python 886-line campaign — campaign state
  JSON (`.run` state, save-every-16, resume verify/rotation/reset, bssid
  default on load while `load_run_state` stays strict), `WpsInput`, progress /
  ETA helpers, known/OUI-seeded common list, common → first-half →
  second-half sweeps, dead-first-half skipping, single-attempt half testing
  over the injectable `PinAttemptFn`, PixieDust half/full results with a
  detached std worker thread polled over `mpsc` (stop abandons the handle
  without joining), lost-reply retry bounded by `MAX_TIMEOUT_RETRIES` on
  NACKing APs, refusal bail (`REFUSAL_BAIL`) with relentless mode (MAC
  rotation/wrap/no-bail/permanent-lock escape), `LockTracker` lock handling
  with measured backoff and `MAX_LOCKS_NO_PROGRESS` bail, lease/association/
  transport setup and idempotent teardown + state save. Live process-pool
  tests adapted to std-thread worker/abandon + teardown idempotence; UI
  status-markup cases left to the TUI.
- `wifit3-wireless` `radio.rs`: defaulted `RadioLease::enter_active_monitor`
  and `RadioInterface::acks_seen`; `wps/lock.rs` grew
  `has_observed()`/`observed_durations()`; `wps/pixie.rs` grew
  `PixieMode::name()`; `wifit3-audit` gained `serde_json` for `.run` state.
- Tests: `pin::tests` 45 green (mirroring the live PIN tests plus additions);
  `wifit3-audit` 268 green; `wifit3-wireless` 10 green.
- Ledger: `campaigns/pin.py` → `ported` (`PHASE9_PORTED`); audit rows
  updated; `--check` passes, 67 files.
- Local: fmt + clippy (`-D warnings`) clean on the three touched crates. CI
  run 52751629018 on commit `b645c07` (PR #4) green on all 7 jobs.

Batch 15 — twin-beacon protocol, radio RX hooks, injected-frame sink recording:

- `wifit3-protocol::ap`: `assoc_resp_with_beacon` (hostapd `send_assoc_resp`
  order, twin-beacon capability/elements, band-aware rates) and `beacon_clone`
  (20 MHz WPA2-PSK twin rewrite, Addr2/Addr3 BSSID swap, SAE-H2E selector
  strip); `wifit3-wireless::radio`: `register_rx_callback`/`unregister_rx_callback`
  + `RxCallback` type; `wifit3-storage::sink`: `record_injected_eapol` /
  `record_injected_beacon` (fold EvilTwin's own M1/beacon past the array's
  own-frame filter so a client M2 pairs with its donor).
- Tests: `ap_twin` 11 green, storage `injected` 2 green. Commit `5d5b473`.

Batch 16 — EvilTwin campaign family (`campaigns/eviltwin/`, live HEAD):

- `wifit3-audit::eviltwin`: `Punter` (PuntMode Deauth/Csa/Btm, burst 16, 2 ms
  gap), `FakeAP` (beacon thread + per-client M1 resend thread over a
  `Cancel`/`Clock` seam with `ManualClock` for deterministic tests,
  ClientPhase AUTHED/ASSOCED/GotM2, SAE refusal status 13/53),
  `EvilTwinCampaign` + `EvilTwinInput` + `default_punt_modes` +
  `csa_target_channel` re-export, `SharedIface`
  (`Arc<Mutex<Box<dyn RadioInterface>>>`). Typed differences: asyncio tasks →
  std threads (ADR-0002); `os.urandom` → `wifit3-crypto::dh::os_random`;
  campaign holds `Arc<dyn RadioArray + Send + Sync>` because the `record_m1`
  seam runs on RX + M1 threads.
- Tests: `eviltwin::punter` 4 green (mirror `test_punter.py`). Commit
  `0bc5451` + clippy polish `0fb300c` (`RecordM1` alias, `ClientPhase` naming).

Batch 17 — integrate enterprise + portal lanes (delegated worktrees):

- **Enterprise lane** (`phase9-enterprise-port`, merged `3856d21`):
  `wifit3-audit::eap` (packet/eapol0/strategy/inner/gtc_handler/md5_handler/
  mschapv2/mschapv2_handler/tls_bridge/peap/engine/cert) +
  `wifit3-audit::enterprise` (campaign/responder). TLS is an injectable
  `TlsBridge` seam + `FakeTlsBridge`; real TLS is a typed gap
  (`CertError::NoTlsStack` — no TLS crate, CI gate rejects openssl CLI /
  dynamic loading). 108 tests (87 eap + 21 enterprise).
- **Portal lane** (`phase9-portal-port`, merged `09da0f2`):
  `wifit3-audit::portal` (netstack 9 leaf modules ARP/IP/UDP/TCP/DHCP/DNS/
  HTTP/captive, steering, templates, responder, campaign) with
  `verify_psk`/`save_portal_psk`. 63 tests; downstream `wifit3-tui` check ok.
- Merge conflict: only `lib.rs` (both sides add modules after `decloak`);
  resolved alphabetically. Cross-check: no test lost (268 base + 108 + 63 + 4
  = 443).

Batch 18 — audit register for the new families:

- `scripts/portgen/common.py`: `PHASE9_PORTED` entries for eviltwin (4), eap
  (12), enterprise (3), portal (6). `scripts/portgen/audit.py`:
  "explicit campaigns" row now lists EvilTwinCampaign / EnterpriseCampaign /
  PortalCampaign (`ported-phase-9`). Regenerated 67 audit + 95 asset + 1
  registry files; `--check` passes. Commits `790c7b3` + `d40a9b4`
  (`migration/feature-parity.csv`).

Batch 19 — EvilTwin campaign tests + CI policy-gate fix:

- `wifit3-audit/tests/eviltwin_campaign.rs`: 9 integration tests mirroring
  `test_eviltwin_campaign.py` (visible/ineligible matrix, default_punt_modes,
  csa_target_channel, own-BSSID capture, arms/punts/teardown, stop-on-capture,
  injected M1/beacon pairing, M2 replay pairing) + `EvilTwinCampaign`
  accessors (`same_bssid`/`twin_bssid`/`twin_beacon`). Commit `5e013d1`.
- CI packaging gate false-positive: `eap/cert.rs` doc comment mentioned the
  word "dlopen" as prose, tripping the `\b(dlopen|libloading)\b` grep; reworded
  to "dynamically loading libcrypto at runtime". Commit `d872ee9`.
- Local: fmt + clippy (`-D warnings`) clean; `wifit3-audit` 443 unit + 9
  integration = **452 green**. CI run 52832925246 on commit `d872ee9` (PR #4)
  green on all 7 jobs (formatting, audit registers + policy gates, dependency
  audit, clippy + unit tests, linux-x64, linux-arm64, android-arm64).


### 41.10 Phase 13 progress (PR #24, merge `f352595`)

**13.1 canonical firmware set — option C (hybrid per driver family) adopted.**
Decision recorded in `docs/FIRMWARE.md` and `THIRD_PARTY_NOTICES.md` §1; constants
`LIVE_DERIVED_FIRMWARE` + `FIRMWARE_CANONICAL_NOTES` in `scripts/portgen/common.py`,
assertions in `scripts/portgen/assets.py` (excluded LIVE names absent, baseline
sizes, licence union). Regenerated `audit/firmware-manifest.csv` and
`migration/data-assets.csv` (asset generator `--check` 95 files; audit 67;
registry 1); asset bytes unchanged so `generated.rs` is unchanged. Canonical set:

- Ralink RT2x00: baseline 8 KiB `rt2870.bin` (`251b8918…`, 8,192 B) shared by six
  drivers; LIVE 4 KiB splits (`rt3070_fw.bin` = `[0:4096]`, `rt3072_fw.bin` =
  `[4096:8192]`, plus `rt5370_fw.bin`/`rt5372_fw.bin`/`rt5572.bin`) excluded.
- mt76x0u: baseline `mt7610e.bin` / `mt7610u.bin` (identical bytes to LIVE
  `*_linux-firmware.bin` renames); LIVE `mt7610u_pcap_body.bin` (80,648 B =
  `mt7610e.bin[32:]`, content/name mismatch) excluded.
- mt76x2u: baseline combined `mt7662.bin` (81,908 B) and `mt7662_rom_patch.bin`
  (26,350 B); LIVE split components (`mt7662_ilm.bin`, `mt7662_dlm.bin`,
  `mt7662_rom_patch_body.bin`) excluded.
- Licences: union of baseline `LICENCE.rtlwifi_firmware.v2010.txt` (`a6135166…`)
  and `.v2025.txt` (`bd2722d0…`) restored for `rtl8192eu`, `rtl8821cu_dkms`,
  `rtl8922au`; six licence texts total; emitted licence set equals the union
  referenced by the 26 firmware + 5 chip-data rows.
- Total embedded firmware image unchanged: 37 entries (26 firmware + 5 chip-data
  + 6 licences), 7,666,634 B.
- New `wifit3-firmware` test `canonical_firmware_set_is_baseline_hybrid_phase13_1`
  pins exclusions, sizes, licence union and the `mt7610e[32:]` identity.

**13.2 static registry + runtime asset checks** — verified by the Termux smoke
below: 86 embedded assets (9,410,818 B) SHA-256/length checked; 37 firmware/licence
entries (7,666,634 B); registry 27 drivers / 2 shared bases / 416 ID rows (413
unique, 3 duplicate claims) / 5 zero-CD / 3 family resolvers / 8 setup keys;
18 TUI screens; OUI 58,688; WPS PIN 7 models / 235 OUI algos / 605 pins; 2,300
default passwords.

**13.3 release matrix + SBOM/licence/provenance** — §13.2 matrix merged PR #9
(`25b4426`): linux-x64/arm64 musl, android-arm64 NDK, windows-x64 MSVC, macOS
universal2; packaging gates merged PR #10 (`5769bf9`): tag/version gate,
CycloneDX SBOM artifact, `dependency-licenses` artifact (`cargo deny list`),
source archive + `.sha256`, per-artifact `.sha256` + `.buildinfo`; `docs/RELEASE.md`
synced in PR #24.

**13.4 Termux artifact validation** (temporary dir outside git, removed after
recording; artifact from PR #24 CI run `53339542720`, head `4d4b168`, 11 success +
tag gate skipped):

| Check | Result |
|---|---|
| Artifact | `wifit3-android-arm64`, 11,442,136 B, `aarch64-linux-android`, release, toolchain 1.101.0, `commit=c313595…` (PR merge ref) |
| `.sha256` | sidecar `ab9c5a25…` matches `sha256sum` (exit 0) |
| `--version` | `wifit3 0.9.0+termux.1`, exit 0 |
| `--help` | exit 0, 22 lines (full CLI contract) |
| `--smoke` | exit 0, `smoke: PASS`: 86 assets, 37 firmware/licence (7,666,634 B), registry 27/416, 58,688 OUI, 18 screens, host `termux`, usbfs backend available (hardware validation pending), same-binary FD bridge handoff verified |
| `--list-usb` | exit 1, `termux-usb -l returned no USB device paths` + install hint (no adapter/device path) |

Hardware smoke (real USB adapter capture) remains blocked on G2 and is not
claimed.

**PR #24 gates (local)**: `cargo fmt --all -- --check`; `cargo clippy --workspace
--all-targets --all-features --offline -- -D warnings` 0 warnings; `cargo test
--workspace --offline` 2,189 passed / 0 failed (firmware 4 tests incl. new one);
policy grep clean; generator `--check` 95 asset / 67 audit / 1 registry.
**CI**: run `53339542720` (head `4d4b168`) green on all jobs (11 success, tag
gate skipped on non-tag).

---

## 42. Phase 10–14 expanded execution blueprint (added 2026-12-31)

This expands §16 into executable batches with explicit scope, exit evidence and
dependency gates. It also records the two-lineage constraints found by the drift
review (§34.2 decision record) so later phases do not silently assume a linear
baseline diff. Every batch must obey the repository gates: workspace dependencies
only, std threads + blocking I/O (ADR-0002), MSRV 1.85 (no `is_multiple_of`, no
let-chains), files ≤250 LOC where practical, and the CI packaging-policy greps
(no `Command::new("(python3?|node|npx|sh|bash)")`, no dynamic-library loading
tokens anywhere in Rust sources — including doc comments, which are scanned as
text).

### 42.1 Phase 10 — Platform setup (target: M, terminates without G2)

Foundation already in the tree: `wifit3-platform` (`lib.rs`: Termux detection,
`termux_usb_list`, `windows_helper`, `self_check`, `PlatformError`,
`CommandOutput`; `fd_bridge.rs`; `termux_usb.rs`; `generated_windows.rs`) and
`wifit3-usb` (backend selection/identity, pure-Rust usbfs per ADR-0001).

| Batch | Scope | Live source | Exit evidence |
|---|---|---|---|
| 10.1 | Device backend + manager + watch | `device/backend.py`, `device/manager.py`, `device/watch.py`, `device/termux_usb.py` | Typed `DeviceManager` over injectable backend; reconcile/watch semantics, hotplug polling, identity, rollback; unit + fault-injection tests; no hardware needed (mock backend) |
| 10.2 | Setup base + Termux/Linux setup | `setup/base.py`, `setup/__init__.py`, `setup/termux.py`, `setup/linux.py` | Capability detection and action plan per OS; udev rule + module blacklist content generated deterministically; privileged actions isolated behind an injectable exec seam (pkexec/sudo boundary) with dry-run and rollback tests |
| 10.3 | Windows/macOS typed-gap seams | `device/windows_pnp.py`, `device/zerocd.py`, `setup/windows.py`, `setup/macos.py` | Compiles on all targets; explicit capability report (`supported=false` + reason) and typed error/gap instead of silent stubs; no Windows helper download at runtime; windows helper embedded asset path referenced, not invoked |
| 10.4 | Capability matrix + docs | `docs/USB-ANDROID.md`, `migration/platform-matrix.md` | Matrix states per-OS/per-arch which setup actions are real, which are typed gaps, and what hardware is required; documented in one table checked by tests or generator |
| 10.5 | Verification + CI | — | `cargo test -p wifit3-platform -p wifit3-usb --offline`, clippy `-D warnings`, fmt; audit registers updated via portgen only if new files are ported from baseline; CI green on all 7 jobs |

Acceptance for Phase 10 (from §16): each OS reports accurate supported setup
actions; Termux requires no root/proot/Python; unsupported operations are explicit.
The Linux/Termux path is the primary target; Windows/macOS are seams until a
dedicated packaging lane (Phase 13) exercises them.

Execution log (branch `phase10-platform`; local Termux evidence + CI):

- `54181bd` (10.1, rebased from the original `7ea080a` which was broken in
  isolation — its `lib.rs` referenced `mod setup;` without committing the
  `setup/` files; history fixed via rebase so every commit compiles alone):
  `DeviceManager` over an injectable `UsbBackend` (sysfs desktop backend +
  `TermuxBackend`), `DeviceWatch` diff/poll/waits, `ZeroCdEjector` seam
  (per-port rate limit), family probe (`UsbfsDeviceProbe` + registry claims),
  bring-up orchestration with rollback + typed `DriverGapConnector`; 49
  fault-injection tests via mock backend.
- `ed38e77` (10.2): `Setup` trait + `CapabilityReport`, `SetupTermux`
  (`termux-usb-permission`, supported), `SetupLinux` (per-chipset udev rule +
  modprobe blacklist, `NEVER_BLACKLIST` guard, pkexec/sudo escalation seam,
  dry-run staging + rollback, narrow/wide uninstall); 61 tests (one initial
  60/1 flaky run identified for determinisation, 11 subsequent runs green).
- `524cbc7` (10.3): Windows/macOS typed-gap seams — `SetupWindows`
  (`winusb-bind-and-restore` supported=false, helper asset referenced but never
  invoked, `wdi_code` None), `SetupMacOS` (no-op, supported=false),
  `windows_pnp` (cfgmgr32 `CM_Get_Device_ID_ListW` gap), ZeroCD eject gap per
  platform; 65 tests at tip. Verified by isolated per-commit checkouts
  (49+13 / 61+13 / 65+13; fmt + clippy `-D warnings` + policy grep clean).
- Batch 10.4 (orchestrator, main `fb9f214`): capability matrix written into
  `migration/platform-matrix.md` §5 (per-OS setup actions, device-layer typed
  gaps, hardware prerequisites) + `docs/USB-ANDROID.md` §5–6.
- Batch 10.5 (orchestrator, main `e7de061`): `PHASE10_FEATURES` recorded in
  `scripts/portgen/audit.py` — 8 features `partial-phase-10` (enumeration,
  endpoint-signature family resolution, multi-instance identity, hotplug,
  permission state, setup/permission prompt, replug, bring-up failure/recovery),
  ZeroCD mode + Windows PnP stay `not-started` with explicit typed-gap evidence;
  registers regenerate 67/67.
- **CI finding (PR #7, run 53040440918):** "Clippy and unit tests" failed on
  `clippy::needless_return` at `setup/base.rs:107` (`return Box::new(SetupLinux::new())`).
  Root cause: on Termux `target_os = "android"`, so the `#[cfg(target_os =
  "linux")]` arm never compiles locally — desktop-Linux-only lints are invisible
  to Termux clippy; CI (`x86_64-unknown-linux-gnu --workspace --all-targets
  --all-features -D warnings`) is the real gate. Fix dispatched to the lane:
  all cfg arms become expression blocks (no trailing `return`). Process rule
  added: Phase 10+ code must be checked against the CI clippy command, and
  `#[cfg(target_os = "linux")]` paths get extra scrutiny because Termux cannot
  compile them.
- **Second CI finding (PR #7, run 53043874059, after the clippy fix):** the
  unit-test step failed on the Phase 9 test
  `eap::peap::tests::shutdown_rejects_a_mismatched_echo_identifier` —
  "attempt to add with overflow" at `peap.rs:1114`. Root cause:
  `PeapHandler::with_bridge` seeds `IdAllocator::from_time()`
  (`subsec_nanos() % 256`), so the inner EAP identifier can be 255 and the
  test's `inner_outstanding.unwrap() + 1` overflows in debug builds (~1 run in
  256 — a latent flake on `main` too). Fixed on `main` (`3b01c09`):
  `wrapping_add(1)` + comment; full suite 443+9 green, the specific test 20/20
  clean. The lane was told not to touch `wifit3-audit`; the PR merge picks the
  fix up via the refreshed base.

### 42.2 Phase 11 — TUI replacement (target: L; ADR-0003 accepted 2026-12-31)

Decision: ratatui (widgets/layout) + crossterm (terminal I/O, events, restore)
on top of a thin in-repo runtime layer (ADR-0003, accepted `a81b91e`). Because
the workspace currently has no ratatui/crossterm in the offline cache or vendor
tree, and the operator wants minimal downloads, the runtime layer is built
**dep-free first** (headless-testable) and the render backend is a separate
batch with a lockfile/vendor decision.

| Batch | Scope | Live source | Exit evidence |
|---|---|---|---|
| 11.1 | Dep-free runtime foundation | `ui/app.py`, `ui/focus_model.py`, `ui/screens/focus_v2/*` as behavioural reference only | `AppRuntime`, `ScreenRouter` over the existing 18-screen registry, bounded typed event channel, modal stack with result channel, focus tree + keybinding map, semantic theme registry, headless test backend; headless tests drive navigation/modal/focus without a terminal |
| 11.2 | Terminal render backend | ratatui + crossterm (locked version, licence review, vendor or offline-cache decision) | Terminal guard restores raw mode / alt screen / cursor on normal exit, error and panic (`panic="unwind"`); render does not block device I/O; only this batch may add the new dependencies |
| 11.3 | Screen migration wave 1 | Splash, Scanner, Focus, Vault, shared widgets | Each screen renders against headless backend and responds to keys; parity checklist entries with evidence; screenshot/ANSI fixture tests |
| 11.4 | Screen migration wave 2 | 18 screen groups (§28.2), including LIVE-only `enterprise_modal.py`, `portal_modal.py`, `wps_modal.py`; campaign button registry (`BUTTON_CAMPAIGNS` / `CAMPAIGN_BY_KEY` in `focus_model.py`) | Parity checklist per screen; keyboard-only navigation; modal flows; no event-loop starvation under a synthetic event flood test |
| 11.5 | Integration + parity gates | §28.3 | Full headless round-trip suite; terminal-restore failure-injection tests; CI green; documented gaps where Phase 6/G8 hardware-fed screens cannot be fully exercised |

Risk carried from §18: TUI event-loop starvation and oversized binary if crossterm
is added without care; both get explicit tests/metrics before Phase 11 is claimed
complete.

Execution log (branch `phase11-tui`, local evidence, not yet merged):

- `a81b91e` — ADR-0003 accepted (ratatui + crossterm; runtime dep-free first).
- `712d5f4` — plan 11.1 runtime foundation: `AppRuntime`, `ScreenRouter` over the
  18-screen registry, bounded typed event channel, modal stack with result
  channel, focus tree/keymap, semantic theme registry (ANSI16 quantisation),
  headless backend. `cargo test -p wifit3-tui --offline` → 39 passed; clippy
  `-D warnings` + fmt clean; no new external dependencies (only `thiserror`,
  `wifit3-types`).
- `b75eb24` — plan 11.3/11.4 wave 1 partial: `Screen` trait with mount/unmount
  lifecycle hooks reconciled by the runtime, shared widgets
  (`EncryptionFilter`, `ScanFilter`, `ToastQueue`, channel helpers), headless
  controllers for Splash, Scanner (sort 9 columns, filters), Focus (campaign
  registry, eligibility/blocked reasons, confirm modal), Vault (BSSID grouping,
  dynamic tabs, text filter), `TuiApp` event routing. 58 passed.
- `30e64f1` — plan 11.4 wave 2 partial: headless models/controllers for Focus
  sub-components and modals (`campaign_controls`, `clients`, `packet_dashboard`,
  `endpoint_cards`, `wps_modal`, `enterprise_modal`, `portal_modal`,
  `decloak`, `decloak_modal`, `eviltwin_modal`, `verify_menu`, `tx_picker`,
  `log_band`, `host_form`, `iface`, `campaign_inputs`) plus `FocusWorkspace`
  binding them to the target AP; 126 passed (2 new workspace tests). Typed
  differences: plain-text snapshots with semantic flags (no Rich/ANSI markup),
  deterministic fake dashboard generator instead of random, UTC civil time for
  the verify-key menu, FS operations behind `WordlistIo`/`RealFs` seams.
- `68603f9` — plan 11.4 wave 2 partial: headless models for the vault surface
  (`table_components`, `table_rows`, `capture_detail`, `detail_format`,
  `job_monitor`, `credential_modals`, `settings_modals`, `settings_config`,
  `config_toml`, `path_picker`, `vault_models`) with injectable `PathFs` /
  `ConfigStore` seams; 33 new tests (159 total). Typed differences: Rich markup
  → plain text + semantic flags, UTC civil dates, non-recursive glob. Interim
  `#![allow(dead_code)]` on the 11 model files (precedent exists in
  `wifit3-protocol`/`usb`/`vault`) until integration; 10 files exceed the 250
  LOC guideline; VaultScreen/TuiApp wiring pending.
- `db986bd`, `1f3f2a4`, `cd0c39f`, `49ef056`, `b1d1d50`, `a14ae91` — batch 11.5
  vault integration: `VaultWorkspace` models wired into `VaultScreen`/`TuiApp`
  (bindings `a/i/p/n`, table sync), module-level `#![allow(dead_code)]` removed
  and the 33 still-unwired helpers narrowed to item-level allows (reasons now
  cite the pending render backend), vault screens split to ≤250 LOC with
  semantic submodule names (`labels`/`manual`/`import`/`confirm`, `metrics`/
  `rows`/`monitor`/`tracker`, `fs`/`paths`/`modal`/`input`, `store`/`model`,
  `labels`/`preferences`/`nickname`) in orchestrator follow-up `988a60b`, new
  helper/workspace tests (175 total, `vault_workspace_table_model_mount_input_
  state_unmount` full mount→input→state→unmount headless round-trip). Verified:
  `cargo test -p wifit3-tui --offline` 175 passed, clippy `-D warnings`, fmt,
  policy/MSRV greps clean; PR #5 CI 7/7 green (`53083859414` @ `988a60b`).
- `20da077`, `740b0c1`, `20bb2c1`, `68b0d9b` — batch 11.6 parity gates: modal
  focus trap + invoker restore (`FocusTree` owner tracking, `FocusError::Trapped`,
  `ModalDelivery`), bounded event drain (`MAX_EVENTS_PER_STEP = 32`) with flood +
  quit-not-starved tests, shutdown cancel seam (`on_shutdown` + `cancel_in_flight`
  closing modals and restoring traps before unmount), colorless/ANSI-16 theme
  usability (`Role::ALL`, status-not-color-only), scanner AP eviction with
  baseline timings (`STALE_DURATION_S=10` / `EVICT_DURATION_S=30`, focused BSSID
  protected, bounded nickname map), a binding-action coverage gate
  (`screens/tests/bindings.rs`), and the 18-screen `PARITY.md` checklist tied to
  the registry by `parity_document_covers_every_registered_screen`. Verified:
  `cargo test -p wifit3-tui --offline` 193 passed, clippy `-D warnings`, fmt,
  policy grep clean; isolated detached-checkout verify at `740b0c1` (190 passed,
  clean tree, no untracked-file dependency). Resize/reflow, terminal-restore
  failure injection, ANSI/screenshot fixtures, the six device-setup modals and
  the clipboard/log-widget gaps remain with the 11.2 render backend.
- `6a8cb50`, `17ef773`, `e31c426`, `ae927f3`, `a3ee694` — batch 11.6 module
  split: extracted the trailing inline `mod tests` of ten modules into sibling
  `<module>/tests.rs` files (modal, clients, decloak, eviltwin_modal, host_form,
  tx_picker, portal_modal, packet_dashboard, decloak_modal, endpoint_cards),
  bringing six production files under the 250 LOC guideline; split `endpoint_cards`
  into `signals`/`card`/`router` submodules and `portal_modal` into a `config`
  submodule with the public surface unchanged. Verified: 193 tests, clippy
  `-D warnings`, fmt, policy clean; branch pushed through `a3ee694`.
- `f7f9cf0`, `3b8383d`, `a9d62c3`, `269c9cf` — batch 11.6 module split (cont.):
  finished `scanner` (`state`/`screen`) and `packet_dashboard` (`rows`/`render`)
  to <=250 LOC, split `decloak_modal` into `io`/`estimate`, `runtime/mod` into
  `lifecycle`/`quit`, and moved the frozen 18-screen registry out of `lib.rs`
  into `registry.rs`. **wifit3-tui now has no production file over the 250 LOC
  guideline.** Verified per split: 193-206 tests, clippy `-D warnings`, fmt,
  policy clean; integrated into `phase11-tui` and pushed through `269c9cf`.
- `ab3195a` — log-widgets deepening: ported `ui/eapol_aggregate.py` (baseline:
  "Pure + clock-injected / UI-free") and the `capture_log.py` display helpers
  into `screens/eapol_aggregate.rs` + `frame`/`burst`/`render` submodules —
  per-client burst buffering, most-complete representative merge,
  first-crackable-pair flush, captured-client suppression with `×N`
  re-announce, settle-time partial flush, treelog tree rendering in plain
  text; 14 behaviour tests (220 total). `PARITY.md` §18 moves
  eapol_aggregate/capture_log to present; clipboard, selectable-log and
  `pmkid_log.py` remain deferred. Verified: 220 tests, clippy `-D warnings`,
  fmt, policy clean, isolated-checkout verify at `ab3195a`; pushed.
- `e03eb1e` — log-widgets deepening (cont.): ported `ui/pmkid_log.py`
  ("Pure + UI-free") as `screens/pmkid_log.rs` — `PmkidLog` fragment builders
  (header/auth/assoc/M1), success/failure verdicts and atomic-dump renderers in
  plain text with the treelog glyphs, `PmkidFail` mirroring the audit enum 1:1
  (no new crate dependency); 5 tests (225 total). `PARITY.md` §18 leaves only
  clipboard + selectable-log deferred to 11.2. Verified: clippy `-D warnings`,
  fmt, isolated-checkout verify; pushed.
- `d4b33a0` — ENCRYPT-cell model: ported `ui/encryption_format.py` onto the
  existing `widgets::EncryptionType` — `psk_capture_supported` evidence rules,
  compact IV counts + simplified AKM tokens, SAE commit/PWE labels,
  `EncryptionSummary` plain-text cells with a semantic `Actionability` enum
  replacing the Rich colour palette; 8 tests (233 total). `PARITY.md` §2
  extended. Verified: clippy `-D warnings`, fmt, policy clean,
  isolated-checkout verify; pushed. Also confirmed the workspace gate for
  `e03eb1e`: fmt OK, clippy exit 0 (the five `cargo::unused_dependencies`
  manifest warnings are cargo 1.100 informational lints, pre-existing, not
  gate failures), 1,778 workspace tests 0 failed.
- `12b978b`, `966f98f`, `ef7ea50` — wave-3 deepening (lead-executed after Kilo
  model invocations became unreachable — 5 consecutive connection errors across
  three Kilo free models; spawns succeeded, invocations died): (1) AP-table
  sort comparators completed to baseline parity (`scanner_sort.rs`:
  direction-baked keys with sink-empty in both directions, stronger-signal
  tie-breaks, WPS version rank, raw-string ENCRYPT ordering, bssid flips with
  reverse — 7 tests); (2) headless `APRow` row model + `APTable` diff engine
  (`scanner/rows.rs` + `scanner/diff.rs`: drop/arrive/change reporting with
  per-column cell invalidation from the COLUMNS field lists, established-order
  reindex, cursor clamp + fallback — 11 tests); fast-forward merged into
  `phase11-tui` with `PARITY.md` §2 extended. Workspace gate at `ef7ea50`:
  fmt OK, clippy exit 0, 1,804 tests 0 failed; isolated-checkout verify clean;
  pushed. Lane C (focus_model guards + counting) retry pending; lead executes
  on failure.
- `b790990`, `cba7c46`, `e6d7722` — wave-3 lane C (lead-finished): the Kilo
  lane died mid-edit on a provider connection error but left a coherent
  partial worktree; the lead completed it (4 test type errors + 2 clippy
  fixes) — `blocked_reason` gains the DFS-silent >60s guard in baseline order
  with an injected clock, `focus_model.rs` adds `is_wep` /
  `other_long_running_tx` / `count_handshakes` / `deauth_blocked`,
  `beacon_rate.rs` the windowed sampler, and `pmf_required_or_invalid` is
  extracted for the Deauth rule (14 tests, 265 total). Merged into
  `phase11-tui` (lib.rs export conflict resolved keeping both sides) with
  `PARITY.md` §3 extended. Workspace gate at `e6d7722`: fmt OK, clippy exit
  0, 1,818 tests 0 failed; isolated-checkout verify clean; pushed. **Wave-3
  complete: all five recon top-PORTABLE-NOW items except the status/headline
  composition (render-adjacent) are ported.**
- `743227b` — wave-4 (recon top-5 item #5): focus status composers + passive
  headline state machine ported as plain-text headless models —
  `focus_status.rs` (fakeauth value with re-auth countdown, WEP footer with
  the 10k `CRACK_READY_THRESHOLD` tag, EAP-method line with framing-type
  exclusion and an injected method labeler, SAE PWE/seen-commit line, PMF
  posture value, `status_under_dash` composition) and `focus_headlines.rs`
  (enterprise/OWE → recovered WEP/PSK badges → silenced → WEP IVs → MediaTek
  SAE → WPA3-SAE → unsupported AKM → captured/partial/listening; campaign
  globals + vault arrive as `HeadlineInputs` views). 13 tests (278 total);
  `PARITY.md` §3 extended. Workspace gate: fmt OK, clippy exit 0, 1,831
  tests 0 failed; isolated-checkout verify clean; pushed. **Recon top-5
  PORTABLE-NOW items all ported**; remaining focus_model items are
  render-gated (markup styling) or DEPS-BLOCKED (WlanArray:
  `device_on_channel`, `wep_store`). CI confirmed green on PR #5 (runs at
  `e6d7722`) and `main` (`e379961`).
- `b61425f`, `ac60050` — wave-5 (lead-executed; Kilo lane D died on a
  provider connection error before doing work — 7th consecutive):
  `device_on_channel` ported over the `HostIface` pool view
  (focus_model.py:49-56; the runtime-side `WlanArray` stays Phases 4–6
  territory, so the TUI consumes `HostIface.current_channel` directly —
  "no array" reads as "no members"), unblocking the deauth channel guard's
  real pool source; `router_identity_details` ported as
  `screens/focus_identity.rs` over `wifit3-types` `ApIdentity` evidence
  (focus_model.py:222-257: summary + model/manuf/device/serial/type rows
  with evidence-source labels, device==model suppression, silicon-ODM
  WSC-chipset row, IEEE OUI row). 7 tests (285 total); `PARITY.md` §3
  extended. Workspace gate at `ac60050`: fmt OK, clippy exit 0, 1,838
  tests 0 failed — **watch item**: one earlier gate run hit a transient
  single-test failure in a ~445-test non-TUI binary that did not reproduce
  in two consecutive full runs (changes are wifit3-tui-scoped); bisect if
  it recurs on CI. Isolated-checkout verify clean; pushed.
- `e21b592` — wave-6 (inventory pass + flake resolution): the transient
  workspace-gate failure was pinned to the `wifit3-audit` lib binary (443
  tests; the awk totals matched a 442+1-fail line plus the 3-test firmware
  line) and did NOT reproduce in 5 consecutive targeted re-runs — most
  likely CPU contention from running the gate concurrent with an isolated
  verify; gates now run sequentially. Full inventory of the remaining
  baseline UI/runtime modules: `wep_store` is already ported in
  `wifit3-storage` (606 LOC — `RateTracker`, `WepCaptureStore`,
  `eta_seconds`/`crack_eta_seconds`, all constants); `pref.py` is pure
  Textual widget composition (render-gated); `app.py`'s job controls
  (stop/skip/pause/resume/clear) are already `JobCommand` values and
  `guessid` already arrives as a workspace input, leaving clipboard/
  selection/signals render-gated. Last pure item ported:
  `pbc_ignore_reasons` (app.py:339-351 → `wps_modal.rs`, ordered reasons
  silenced → hidden → PSK-current → PBC-disabled with injected
  Config/vault/toggle state; 2 tests, 287 total). Isolated-checkout verify
  clean; workspace gate + push pending at commit time. **The baseline UI
  inventory is now fully triaged: every headless-portable module is either
  ported or explicitly render/runtime-gated.**
- `7ec4f34`, `665cce2` — wave-7 (delegation): the user asked for powerful
  subagents. Kilo INTELLECT-4 died again on provider connection errors
  (attempts ×10 this session); the tests and manifest lanes were respawned
  on `opencode/deepseek-v4.1-flash-free` (reported swap), the CI lane is
  pending. **Tests lane DONE**: 19 deterministic property/edge tests merged
  (xorshift64* order axioms + sink + tie-break invariants for all 9 sort
  columns × both directions; a 600-step `APTable::set_rows` update-sequence
  oracle; encryption bucket/actionability matrix; the exhaustive 32-combination
  `blocked_reason` guard matrix; `count_handshakes` additivity; a 1500-step
  `EapolAggregator` flush-policy stream) — diff-verified test-only, no
  production bugs found; wifit3-tui 287→306. `PARITY.md` evidence counts
  updated and the extra Rust-side `campaign.visible` guard in `blocked_reason`
  documented as a typed difference. Workspace gate at `665cce2`: fmt OK,
  clippy exit 0, 1,859 tests 0 failed; isolated verify clean; pushed.
- `3ab684d`, `353faae`+`35df7ae` — wave-7 delegation lanes 2–3 (user asked
  for powerful subagents; Kilo INTELLECT-4 died on connection errors for the
  tests/manifest lanes — respawned on `opencode/deepseek-v4.1-flash-free`,
  reported swap — while the CI lane's INTELLECT-4 invocation succeeded):
  **manifest-hygiene (PR #8)** removed 8 unused direct deps + 2 orphaned
  workspace entries to a zero-warning fixpoint (full gate on branch, 1593/0);
  **ci-release-matrix (PR #9)** completed the §13.2 release matrix —
  windows-x64 leg + macos universal2 `lipo` job with native version/smoke,
  existing legs verified drift-free, docs updated (`RELEASE.md` §1,
  `platform-matrix.md`), YAML validated. Both branches pushed from isolated
  lane worktrees; lead-reviewed diffs (test/manifest/workflow-only, no
  production code). Watch items on PR #9 CI: first Windows-leg run exercises
  the `cfg(windows)` path (asset tally incl. the two `wdi-simple.exe`
  helpers), macOS `sha256sum` availability unverified, Android runtime smoke
  still deferred to the real-Termux lane per §13.2.
- PR outcomes + branch sync (post wave-7): **PR #8 (manifest-hygiene) — all
  checks green** (fmt, clippy+tests, audits, all three legacy build legs).
  **PR #9 (ci-release-matrix)** — existing legs green; both new legs red at
  compile, not YAML: macOS = `wifit3-platform` 7 errors (`family::UsbfsDeviceProbe`
  unresolved, Linux-only `MSG_CMSG_CLOEXEC`, 5×E0308), Windows = `std::os::unix`
  ×3 + `libc::kill`/`pid_t`. Root cause: the Phase 10 platform code (usbfs
  family probe, SCM_RIGHTS FD bridge) is not cfg-gated for darwin/windows.
  A dedicated lane (DeepSeek V4.1 Flash) cfg-gates those seams with typed
  stubs per the Phase 10 seam pattern (`cfg(any(target_os="linux",
  target_os="android"))` — Termux is android — plus windows arms for the
  hashcat tools) and iterates the CI legs on `ci-release-matrix`. Also
  discovered and fixed: `phase11-tui` had fallen 52 commits behind `main`
  (merge-base `ed32ff9`/PR #4 — main gained Phase 10 PR #7 + Phase 12 PR #6
  during the TUI waves); merged `main` into `phase11-tui` cleanly (`99c7825`)
  so PR #5 carries the current platform/devtools code; the workspace gate on
  the merged tree is the new baseline.
- wave-7 closeout — **PR #8 and PR #9 both MERGED to `main`** (`b895dbc`,
  `25b4426`). PR #9 went through two lane-fix rounds after its first red
  run: `6a2052a` cfg-gated the platform/vault seams (fixed 7 macOS + 17
  Windows compile errors; new typed gap seam
  `wifit3-platform/src/fd_bridge_gap.rs` following the Phase 10 batch-10.3
  pattern; macOS leg green from this round) and `d499a4f` added
  `.gitattributes` `assets/** -text` — Windows checkouts were CRLF-converting
  LF embedded assets (the atheros licence blob 1946→1984 B), breaking the
  byte-exact smoke gate. Final run 53269103351: **all 9 jobs green** including
  `Build wifit3-windows-x64.exe` (native `--smoke: PASS`) and
  `Build wifit3-macos-universal` (lipo + native arm64 smoke). `phase11-tui`
  re-synced with the merged main (`0d4e86d`, clean). **The §13.2 release
  matrix is now fully built by CI: linux x64/arm64 (musl, static), android
  arm64 (NDK), windows x64 (MSVC), macos universal2 — every leg with
  checksum + version/smoke where the platform allows.** Remaining release
  work is Phase 13 packaging (licence attach, SBOM, tag gate) and the real
  hardware/device lanes.
- `03ecc01`, `ca002bc`, `958e1d0`, `f895f34` — **Phase 12 merge correction +
  11.2 increment 2**. Housekeeping audit found PR #6 had been left OPEN:
  main carried only the Phase 12 ledger/disposition/plan commits — the
  12.6/12.7 ports (`wifit3-fingerprint` frame+scan) and the 12.5 docs
  refresh existed only on the `phase12-tooling` branch. Merged current main
  into the branch (`03ecc01`; conflicts resolved: devtools keeps the
  phase12 dependency set — the frame/scan ports genuinely use them and
  clippy reports ZERO unused-dependency warnings after the merge,
  superseding PR #8's devtools removal with real usage; Cargo.lock = main's
  + cargo re-resolve; `docs/RELEASE.md` = main's side, the branch's
  "deferred" paragraph stale). Merged-tree gate: fmt OK, clippy `-D
  warnings` exit 0 zero warnings, **workspace tests 2,117/0** (main had
  1,899; +218 = the Phase 12 suites). PR #6 MERGED (`ca002bc`) — **every
  phase (0–3, 7–12) plus the infra PRs now truly sits on main**. Then
  11.2 increment 2 landed: the crossterm terminal adapter (`958e1d0`, PR
  #12 merged `f895f34`) — `render/terminal.rs` `TerminalOps` seam +
  `CrosstermOps` (crossterm commands + ratatui CrosstermBackend frames) +
  `TerminalGuard` RAII (raw→alternate activation, rollback on partial
  failure, reverse-order restore on drop including panics, errors recorded
  never panicked) + 6 seam tests (tui 315). Incident + policy: Android
  purged the app `usr/tmp` worktree root mid-session (95% disk) wiping
  uncommitted lane work — lane worktrees now live under the persistent
  `.local/share/opencode/worktree/7518b9/` root and commits land
  immediately after the first green gate; stale merged worktrees/targets
  pruned (disk back to 87%, 14G free).
- `a1e3d9e`, `854fcff` — 11.2 increment 3 (runtime wiring, PR #13):
  `render/event_pump.rs` (the `EventPoller` seam + `CrosstermEventPoller` +
  pure crossterm→runtime conversion — Ctrl/Alt-baked keys, F-keys,
  navigation, `Resize(columns, rows)` → `Event::Resize{width, height}` —
  and `spawn_event_pump` forwarding until the channel closes or polling
  fails) + `render/terminal_backend.rs` (`TerminalBackend<Ops>` implements
  the runtime `Backend` contract: per-frame size re-query, minimal chrome
  frame — screen · focus · modals · theme header plus the modal/stack
  detail line — through `TerminalOps::draw`, failures mapped to
  `RuntimeError::BackendPresent`). 9 tests (tui 324) including two
  end-to-end wiring tests (pump→channel→runtime quit with a deterministic
  Arc/AtomicBool handshake). CI run 53280898393: **all 12 jobs green** —
  the first full run of the packaging workflow (Source archive + SBOM
  green; tag-version correctly skipped off-tag). Merged `854fcff`. The
  AppRuntime now has its complete headless-testable terminal path; the
  remaining 11.2 work is per-screen widget mappings over the chrome frame,
  ANSI/snapshot fixtures and resize/reflow.
- `32afbcb`, `2bc312b` — 11.2 increment 4 (per-screen frame layer, PR #14):
  `render/content.rs` adds the `ScreenContent`/`ContentSource` seam (the app
  handler's screen models wire through it in later increments);
  `TerminalBackend<Ops, C = NoContent>` now draws chrome (header + stack
  detail, with the detail line yielding to the overlay), content body lines,
  and a centered bordered modal overlay box (`Block::bordered` + centered
  modal id, drawn last); `terminal.rs` gains the shared `buffer_cells()`
  helper. 4 new tests (tui **328**): the golden chrome-only frame snapshot,
  modal overlay geometry/replacement (the first run caught the box overwriting
  the detail line — fixed by design: the overlay replaces it), content-source
  body lines, real ANSI output through `CrosstermBackend` with a collecting
  writer (CSI sequences + frame text asserted), and the resize flow
  end-to-end (pump → channel → runtime → handler sees `Resize{100,30}`). CI
  run 53284444255: **all 12 jobs green**; merged `2bc312b`.
- `9b446b1`, `45b361c` — 11.2 increment 5 (TuiApp content + SharedApp,
  PR #15): the app shell became the render lane's content source.
  `app/content.rs` adds `impl ContentSource for TuiApp` over its own screen
  models — splash body (name+status at the shared `NAME_WIDTH`), scanner
  body (short BSSID + SSID/`<hidden>` + right-aligned channel + signal +
  scanner-form ENCRYPT cell, capped at 64 lines), focus body (router
  summary + target + status lines, each skipped while empty) — plus
  `SharedApp` (`Arc<Mutex<TuiApp>>`) implementing `EventHandler`
  (delegating) and `ContentSource`: dispatch and present are separate
  runtime phases, so the lock is never re-entered. clients/vault render
  chrome-only until their model APIs exist (documented typed difference).
  6 tests (tui **334**) including the full-stack render (runtime + backend
  over one SharedApp: quit action → device row appears in the captured
  frame). CI run 53287326206: **all jobs green**; merged `45b361c`. The
  per-screen content path is now real end-to-end; remaining 11.2: the
  session function wiring guard+pump+backend+runtime into a `--tui` binary
  entry, clients/vault body APIs, ANSI fixture expansion, resize/reflow
  polish.
- `e74cf37`, `663b760`, `a88b0eb` — 11.2 increment 6 (session wiring +
  `--tui` entry, PR #16): `runtime/session.rs` adds
  `run_terminal_session` — the one place combining the TerminalGuard
  (activate → raw mode + alternate screen), the event pump (`spawn_event_pump`
  over any `EventPoller`), the `TerminalBackend` (borrowing the guard's ops
  via the new `TerminalOps for &mut Ops` passthrough + `TerminalBackend::
  borrow`) and the AppRuntime loop; the terminal is restored even when the
  runtime fails; `SessionError` separates activation from runtime errors.
  `run_default_tui` wires the crossterm defaults (splash-first `SharedApp`,
  250ms poll/tick, run-to-quit). Binary: `--tui` flag (conflicts
  smoke/list-usb) with graceful non-TTY failure (verified locally:
  "terminal activation failed", exit 1) and the stale "TUI not implemented"
  fallback replaced by a usage hint. 3 session tests (tui **337**): full
  wiring e2e, activation failure before the pump, runtime failure still
  restores. First CI run was red on one leg only — the linux-x64 smoke step
  greps the no-argument fallback message the increment replaced; `663b760`
  moves the assertion to the new hint. Re-run 53292979414: **all jobs
  green**; merged `a88b0eb`. **The TUI is now launchable end-to-end**:
  binary `--tui` → guard → pump → runtime → SharedApp content → backend →
  terminal, with the headless path (`--smoke`) unchanged.
- `5a3b5ef`, `4aa411a` — 11.2 increment 7 (clients/vault body content +
  ANSI/reflow fixtures, PR #17): `TuiApp` now owns a `ClientsList` and
  `app/content.rs` maps bodies for **every registered screen with a model** —
  clients (MAC + model-formatted power/packets per row) and vault (tab header
  with capture count + active filter, one line per visible SSID group, status
  line when set). The increment-5 "pending model APIs" deferral is resolved.
  4 new tests (tui **341**): clients rows, vault header+group, ANSI output
  carrying chrome + modal box + content in one stream, and reflow (backend
  re-queries size per frame; a mid-test resize reflows the whole frame).
  CI run 53296163129: all jobs green; merged `4aa411a`.
- `1c2ad1b`, `7a71153` — Phase 14 prep items 1–3 (PR #18, CI run
  53302224236 green incl. the audit-registers `--check` gate): the feature
  ledger is now fully accounted for — `scripts/portgen/audit.py` gains
  `RECONCILED_FEATURES` covering the 87 rows still on Phase 0/1 fallbacks
  (70 `not-started` + 17 `headless-registry-stub`), reconciled against the
  merged tree (tui 341 tests); both `feature-parity.csv` copies regenerated
  from the generator (deterministic, byte-identical): 151 rows, zero generic
  fallbacks, zero UI stubs, zero empty statuses; rows without implementation
  keep `not-started` with an explicit reason. New hand-maintained
  `migration/LIMITATIONS.md` (no TLS stack, hardware gaps, Windows/macOS
  seams, two-lineage drift, deferred log-widgets/clipboard, colorless
  terminal) and `migration/UPSTREAM-SYNC.md` (composite rule baseline
  `64be4a3e` vs LIVE `9f018fe2`, canonical-reference decision pending,
  5-step sync procedure, 10 drifted conflict hotspots, per-driver source
  version rules). Owner items remain open: canonical reference (A: merge 30
  live commits / B: Rust composite), firmware canonical bytes (13.1),
  limitations acceptance, cutover signoff.
- `0817a65`, `a68bc3f` — 11.2 real-terminal pty e2e smoke (PR #19): the
  injected-doubles session tests never exercised the real crossterm path
  (termios raw mode, /dev/tty event pump, ioctl size queries), so
  `scripts/tui_pty_smoke.py` (stdlib only) now spawns the binary via
  `os.forkpty` (real controlling tty, own session, 80×24), waits for the
  first frame, sends `q`, and asserts clean exit 0 + alternate-screen enter
  **and** leave + CSI draws + chrome text; cleanup kills the whole process
  group (no orphaned grandchildren). CI linux-x64 leg gained a
  `TUI pty end-to-end smoke (real terminal)` step against the musl artifact.
  Evidence: on-device Termux 3/3 PASS (~4–8 KB rendered/session);
  negative-tested (non-zero exit reports the code; hanging child fails at
  the 10 s first-frame timeout — the forkpty session fix removed a 224 s
  stall seen with `pty.fork`; `pgrep -x` confirms no orphans). CI run
  53308947977: first attempt red ONLY because the macOS job was cancelled
  at 15 min with 0 steps executed (transient runner-queue issue, unrelated
  leg); `gh run rerun --failed` → all 12 jobs green incl. the new pty step;
  merged `a68bc3f`. **The full TUI stack is now verified end-to-end on a
  real terminal, on-device and in CI.**
- `96fcf1c`, `74f15d3` — 11.2 increment 8 (log-widgets parity, PR #20): the
  last TUI parity gap closed. `screens/selectable_log.rs` ports
  `selectable_rich_log.py` (anchor/head selection with normalized range,
  clamped head movement, `selected_text()` payload, plain `▸` markers —
  colorless per ADR-0003; writing a line clears the selection because the
  bounded band shifts indices). `clipboard.rs` ports the `clipboard.py`
  boundary as a seam: `Clipboard` trait + headless `MemoryClipboard` +
  `SharedClipboard` newtype; `wifit3-platform::clipboard` bridges
  `termux-clipboard-set` via stdin (no shell/interpreter); root
  `src/clipboard.rs` adapts it gated by `is_termux()`;
  `run_default_tui(clipboard)` injects it. `app/log_actions.rs` handles
  `focus:log:*` at the app level before screen dispatch (focus model
  untouched) with toast feedback; keys `v`/`j`/`k`/`y` bind on focus.
  PARITY #18 partial → **ported** (18/18 screens now ported; the stale
  deferred list corrected — only the WiFFy animation remains). 18 new tests
  (tui **359**); workspace **2172/0**; CI run 53324361421 all green.
  On-device Termux: pty smoke PASS with the new binary;
  `termux-clipboard-set` exits 0 (the Rust clipboard path executes for
  real; `termux-clipboard-get` empty is a device-env quirk — the
  Termux:API app is not fully set up, not a code issue).
- `68d9de8`, `57beae8` — 11.2 increment 9 (log surface live, PR #21):
  increment 8 built the selectable-log model + clipboard seam but the
  surface was invisible in the live TUI. Now: `mirror_event` mirrors
  `focus:campaign:*` actions into the log (`campaign <x> requested`),
  `mirror_error` turns screen errors into copyable rows, the focus body
  renders the seeded log under a `log (v/k/j select · y copy):` header +
  the latest toast (copy feedback visible; empty log + no toast keeps
  fixtures stable). Typed scope: campaign actions + errors — the signals
  available without hardware. 4 tests (tui **363**); workspace **2176/0**;
  CI run 53328023404 all green; on-device pty smoke PASS. **The v/k/j/y
  selection + copy loop is now visible and usable on a real terminal.**
- `b3487b1`, `5883ef6` — 11.2 increment 10 (WiFFy assistant animation, PR #22):
  the last open 11.2 item. `widgets/wiffy.rs` ports the baseline's
  `wiffy.py` + `ansi_art.py` presentation: `WiffyState` (Idle / ChatOne /
  ChatTwo / NoChat — one embedded `.ans` frame each) + `WiffyPlayer`
  (deterministic four-frame cycle advanced by runtime ticks; `set_state`
  for the baseline's chat-bubble switches). `render_plain` strips every CSI
  sequence so the block-element shape (U+2500..=U+259F) survives on
  colorless/16-color terminals (ADR-0003). Wired: `TuiApp` owns the player
  and advances it on `Event::Tick`; the `theme-widgets` content mapping
  renders the state header + colorless frame. Typed difference: baseline
  timing machine unavailable at the pin → one-frame-per-tick cycle;
  truecolor shading dropped, `Role` palette stays the chrome color source.
  8 tests (tui **371**); workspace **2184/0**; clippy 0; fmt; policy clean;
  CI run 53331259459 all green; on-device pty smoke PASS. **The 11.2
  deferred list is fully closed.**
- `e6a1352`, `981312a` — 11.2 increment 11 (idle-wait runtime loop, PR #23):
  live TUI busy-spin fix. On `main`, a 2.0 s idle window on a real 24x80
  pty burned 99.0% CPU (1.98 s user+sys) and wrote 3.83 MB because
  `step()` drained with `try_recv()` and `run()` had no wait
  (`max_steps = usize::MAX`). Now `runtime/wait.rs` provides
  `set_idle_wait(true)`: the first event read blocks on `recv_timeout`
  until the next event or tick deadline; a disconnected channel is
  remembered and later idle steps sleep to the deadline instead of
  spinning. `run_terminal_session` enables it; headless tests keep the
  non-blocking default. 4 tests (tui **375**, workspace **2188/0**);
  clippy 0; fmt; policy clean; prod files 243/55/109 LOC.
  `scripts/tui_pty_smoke.py` gains an idle-quiet gate (0.75 s idle
  window, 64 KiB budget): fixed binary 5,214 B; old spin binary
  1,152,250 B (rejected). After: **2.0% CPU** (0.04 s), 15.7 KB in 2 s,
  clean exit 0. CI run 53336659309 all green; on-device pty smoke PASS.
- Phase 11 open gaps (not claimed complete): 11.2 render backend — **DONE**
  through increments 1–10 (PRs #11–#17, #20–#22): render seam + splash
  mapping, crossterm terminal adapter (TerminalGuard RAII + rollback),
  runtime wiring (event pump + resize flow), per-screen frame layer
  (ContentSource seam, modal overlay, golden + ANSI fixtures), TuiApp
  content mappings for every registered screen (incl. clients/vault
  bodies, increment 7), the session wiring + `--tui` binary entry
  (increment 6: guard → pump → backend → runtime → restore,
  headless-injectable; non-TTY failure verified graceful; real-terminal pty
  e2e in PR #19), the log-widgets parity (increment 8: selectable log +
  clipboard seam — PARITY 18/18 screens ported), the live log surface
  (increment 9: campaign/error seeding + focus-body render + toast), and
  the WiFFy assistant animation (increment 10: tick-driven four-frame
  cycle, colorless render). Batch 11.6 items (§28.3 colorless/16-color
  usability, cancel seam, event-flood gates, `PARITY.md`, binding-action
  coverage) remain as merged. The module split is complete — batch 11.6
  brought every wifit3-tui production file under the 250 LOC guideline;
  the `device-dialogs` models are ported (`PARITY.md` §16) and their
  modals render through the frame-layer overlay. **No non-blocked port
  work remains; every open item now awaits an owner decision (see §42.5).**

### 42.3 Phase 12 — Maintainer tooling and documentation (target: L; parallel)

Inventory exists: `migration/developer-tools.csv` has 205 rows with Phase-0
dispositions (103 keep-as-host-script, 59 port-to-Rust, 36 replace-by-test, 7
preserve-as-documentation), all currently carrying `inventory-only; no port
executed in Phase 0/1`. Phase 12 turns those dispositions into executed evidence.

**Audited script drift (2026-12-31, lane `tooling-drift-audit`, read-only):** LIVE
`9f018fe2` has 223 files under `scripts/`; the baseline-derived CSV has 205.

- Common paths: 185; content differs on 49 of them (`porting/` 5 — including
  `pcap_slicer.py`, `verify_pcap.py`, `mt76_verify_replay.py`,
  `rt2x00_pcap_replay.py`, `rtw88_pcap_replay.py`; `chips/` 28; `baseline/` 3;
  `wps/` 3; ten others).
- LIVE-only: 38 (36 `chips/` lab/capture/analysis scripts, 2 `__pycache__/*.pyc`
  artifacts). Baseline-only (CSV rows with no LIVE file): 20 — `sae/` 7
  (`crack_sae.py`, `pcap2hashcat.py`, `pcap_to_sae.py`, docs, 2 sample captures),
  `chips/` 9 (rt2870, rtl8821au_dkms, rtl8852au), `campaigns/eviltwin/twin.py`,
  `porting/usb_capture.py`, `rx/dump.py`, `station/assoc.py`.
- Disposition note: `porting/usb_capture.py` exists only in the baseline CSV (not in
  LIVE); `usb_speed.py` needs live USB/hardware and should be reclassified from
  `port-to-Rust` to `keep-as-host-script`; `id/scan.py` splits into an offline
  parser (portable) and a live-WPS lab mode. All 205 rows still say
  `inventory-only`; Phase 12 completes them with real evidence.
- Generator impact: `scripts/portgen/audit.py` currently derives `tool_csv` from the
  pinned baseline and hardcodes the `inventory-only` evidence string. Until an
  owner decision re-baselines the manifest to LIVE, the drift is tracked here and
  LIVE-only scripts must be dispositioned explicitly (no silent omission).
- Disposition decisions (batch 12.2/12.4 working set):
  - `porting/verify_pcap.py`: keep-as-host-script until the per-chip recipes
    (`scripts/chips/<chip>/verify_pcap.py`) are re-implemented as Rust replay tests
    during driver bring-up (Phases 4–6). Its routing table (25 chips) is recorded
    here so the Rust dispatcher can mirror it: `rtl8812au_dkms`, `rtl8814au_dkms`,
    `rtl8821au_dkms`, `rtl8822bu_dkms`, `rtl8822cu`, `rtl8821cu_dkms`,
    `rtl8922au`, `rt2500usb`, `rt3572`, `rt3070`, `rt5370`, `rt5372`, `rt5572`,
    `rtl8192fu`, `rtl8192eu`, `rtl8192cu`, `rtl8188eus_dkms`, `rtl8188ftv_dkms`,
    `rtl8187`, `mt7921au`, `mt7925au`, `mt76x2u`, `mt76x0u`, `mt7601u`,
    `ar9271_v2`. The Rust wire-level engines they depend on (`porting::rtw88`,
    `porting::rt2x00`, `porting::mt76`) are already ported.
  - `porting/usb_speed.py`: reclassify `port-to-Rust` → `keep-as-host-script`
    (live USB enumeration/libusb benchmark; hardware-bound).
  - `porting/usb_capture.py`: baseline-only (no LIVE file) — disposition note
    retained for the baseline-pinned inventory; not ported unless LIVE restores it.
  - `id/scan.py`: split intent — offline frame/diff parser is portable;
    live-WPS association mode is hardware-bound host tooling.
  - `chips/*` extraction/table generators (36 `port-to-Rust` rows): provenance
    tooling, not product runtime; Phase 12.3 triages them into offline deterministic
    generators worth porting (those whose outputs are embedded in the Rust assets)
    versus lab/provenance-only scripts kept as host scripts.

**Chips triage (2026-12-31, lane read-only; batch 12.4 dispositions):**
Verified against the baseline-pinned CSV (36 chips `port-to-Rust`) and LIVE
`9f018fe2`:

- Only **31/36** of those baseline rows still exist in LIVE; five are baseline-only
  because LIVE removed the `rt2870` and `rtl8852au` chip packages and retired
  `rtl8821au_dkms/extract_txpowertrack_usb_tbl.py` (plus its output; LIVE
  `txpower.py` uses `PowerIndex = pg_base`). LIVE also adds 36 new chips scripts
  that are not in the baseline CSV (7 match the old regex, e.g.
  `rt5572/extract_rt5572_fw.py`, `rtl8187/analyze_native.py`).
- Inputs `driver_sources/` and `driver_captures*/` are gitignored and absent on
  this machine; none of the 36 scripts downloads from the network. Embedded
  assets already in Rust cover the firmware blobs (`rtl8188eufw.bin`,
  `rtl8812au_fw.bin`, `rtl8814au_fw.bin`, `rtl8821au_fw.bin`, `mt7662.bin`,
  `mt7662_rom_patch.bin`); no Python-generated table module is embedded in Rust
  today (`wifit3-drivers` is registry/metadata only).
- Resulting 36-row disposition: **11 port-to-Rust** (pure offline table
  extractors → planned `wifit3-devtools::tables::<chip>` pure hex-array parsers,
  no `regex` crate), **9 replace-by-test** (constant/tables parity vectors or
  embedded-blob SHA/slice tests; `mt7662_ilm/dlm/rom_patch_body` are byte slices
  of the embedded blobs: `mt7662[0x20:0xfbe0]`, `mt7662[0xfbe0:]`,
  `mt7662_rom_patch[0x1e:]` so no duplicate embedding), **5 keep-as-host-script**
  (live USB hardware probes), **11 preserve-as-documentation** (6 one-off capture
  forensics + 5 baseline-only retired generators).
- The 27 chips `verify_pcap.py` rows: 21 LIVE recipes use engines now ported in
  `phase12-tooling` (`porting::rtw88` 10, `porting::rt2x00` 6, `porting::mt76`
  4, `porting::rtw88` control-ops for `rtl8187` 1) and stay `replace-by-test`
  pending a Rust chip driver + replay test (glue noted: `rtl8192fu`/`rtl8192cu`
  used `tshark`, `rtl8188ftv_dkms` wraps `SubsequenceTransport`). Four LIVE group
  B chips need **new** replay decoders (`ar9271_v2` ath9k_htc 5-pipe, `mt7921au`
  connac2 unified bus, `rtl8192eu` rtl8xxxu, `rtl8922au` rtw89) and were
  re-dispositioned to `keep-as-host-script` (blocked notes) until those engines
  port; `rt2870`/`rtl8852au` are marked baseline-only/retired.
- Generator implementation: `scripts/portgen/common.py` now carries
  `CHIP_TOOL_OVERRIDES` (42 entries: 36 chips + 6 `verify_pcap`) and
  `BASELINE_ONLY_CHIP_TOOLS` (9 paths); `tool_disposition()` checks overrides
  before the prefix regex, and `audit.py` uses override `rust_equivalent`/`notes`
  with honest evidence `triaged-phase-12.4 (read-only audit); implementation/test
  pending`. Resulting ledger counts: keep-as-host-script 112, replace-by-test 41,
  port-to-Rust 34, preserve-as-documentation 18; evidence: inventory-only 157,
  triaged-phase-12.4 42, ported-phase-12 6. `audit/repository-inventory.csv` notes
  follow the same dispositions.
- **LIVE-only overlay (implemented 2027-01-01, main `3335e87` + fix `53da0c5`):**
  the 36 LIVE-only chips scripts (35 `.py` + `fw_chunks.txt`; the two
  `__pycache__/*.pyc` artifacts are untracked working-tree noise, not in the
  pinned commit) are now committed as `LIVE_TOOL_OVERLAY` in
  `scripts/portgen/common.py` — explicit `(path, disposition, rust_equivalent,
  notes, size, sha256)` rows pinned to LIVE `9f018fe2` via `git show HEAD:<path>`
  hashes, appended by `audit.py` after the baseline rows with
  `len(tool_rows) == EXPECTED_SCRIPT_FILES + len(LIVE_TOOL_OVERLAY)`. The
  baseline asserts (`205` scripts, `1910` entries, `127` chip maintainer files)
  are untouched; the overlay is committed data, never read from a working tree
  at check time. Triage dispositions (read-only lane, pinned-commit hashes):
  10 `port-to-Rust` (offline pcap/log extractors → planned
  `wifit3-devtools::{extract,wire,tables,verify}::<chip>`), 8 `replace-by-test`
  (offline verify/diff → `wifit3-drivers/tests/<family>`), 14
  `keep-as-host-script` (live hardware/libusb/interactive bring-up), 4
  `preserve-as-documentation` (`fw_chunks.txt` + three hardcoded-path
  `rtl8187` one-off diffs). Ledger now 241 rows: keep 126, replace-by-test 49,
  port-to-Rust 44, preserve 22; evidence inventory-only 157, triaged-phase-12.4
  42, triaged-live-overlay 36, ported-phase-12 6.
- **Incident (2027-01-01):** the first P12.5 lane (Kilo nemotron-3-nano) wrote
  placeholder generator code and overwrote `crates/wifit3-devtools/src/lib.rs`
  in the **main repo** instead of its worktree; commit `3335e87` accidentally
  carried the overwritten lib.rs. Fixed in `53da0c5` (BuildInfo API restored,
  `cargo test/clippy` green); lane cancelled; scratch code quarantined outside
  the repo; worktree reset clean to `564fa63`. P12.5 re-dispatched on
  `kilo/prime-intellect/intellect-4:free` with explicit directory guards.
- **12.4 disposition table implemented (2027-01-01, `main` `df98aa2`):**
  `scripts/portgen/phase12_dispositions.py` pins all 152 baseline rows that were
  still `inventory-only` as `(disposition, rust_equivalent, evidence,
  rationale_contract)` keyed by path under `scripts/`; `audit.py` applies a row
  only while the row still contains `inventory-only` after
  `CHIP_TOOL_OVERRIDES`/`PHASE12_TOOL_PORTS`, asserts every table row was
  applied and no `inventory-only` evidence remains anywhere in the 241-row
  ledger. `common.tool_disposition()` consults the table first so
  `audit/repository-inventory.csv` notes agree with `developer-tools.csv`.
  Result: 152 rows dispositioned — keep-as-host-script 103 (plus 10
  reclassified from port-to-Rust: `porting/{usb_capture,usb_speed,verify_pcap}.py`,
  `baseline/{baseline_linux,baseline_wifit3}.py`, `bringup.py`, `dev.py`,
  `release.py`, `termux/release.py`, `ui/make_vault_fixture.py`), replace-by-test
  29 (21 chip `verify_pcap.py` → `crates/wifit3-drivers/tests/<chip>`, 7 UI
  benches → headless `wifit3-tui` timing tests, `id/test_scan.py` →
  `wifit3-fingerprint::scan` mirrored tests), port-to-Rust 3
  (`baseline_diff.py`, `shared.py`, `id/scan.py`), preserve-as-documentation 7;
  13 baseline-only rows marked absent from LIVE. Ledger totals now 136
  keep-as-host-script / 49 replace-by-test / 34 port-to-Rust / 22
  preserve-as-documentation; evidence `inventory-only` = 0. Registers
  regenerated and verified: `generate_audit.py --check` (67 files),
  `generate_assets.py --check` (95), `generate_registry.py --check` (1).

| Batch | Scope | Exit evidence |
|---|---|---|
| 12.1 | Porting PCAP toolkit | `pcap_slicer.py` + `peek_frame.py` → pure-Rust `wifit3-devtools::porting` (reuse `wifit3-storage::pcap`; no tshark/interpreter spawn) with synthetic-fixture tests — **DONE** (branch `phase12-tooling` commit `2e03752`, 22 tests; ledger `main` `9c96878`) |
| 12.2 | `capture.py` disposition | **DECIDED (keep as host-only lab harness, not shipped)**: `src/wifit3/scripts/capture.py` (962 lines) orchestrates root/host tools (`tshark`, `airodump-ng`, `airmon-ng`, `iw`/`iwlist`, `rmmod`/`modprobe`, `sudo`) on the capture box and is never part of the product runtime. It stays a documented host script; Rust binaries do not invoke it or any Python. Output contract preserved and consumed by Rust ports: `main.log` epoch lines → `porting::slicer` parser; usbmon pcap → `porting::usbmon`/replay engines; directory layout `captures_<chipset>/` + per-tool logs + sysinfo + fixed-channel pcap + bound firmware/DKMS source. A Rust capture subcommand is out of Phase 12 scope (would need host monitor-mode/netlink orchestration) and is reconsidered only if contributor docs require it. |
| 12.3 | Port remaining pure-logic `port-to-Rust` tools | `scripts/porting/` decoders/replays, `scripts/generators/` deterministic data tools where provenance needs them, `scripts/id/` frame/scan tools; each ported tool has tests and a CSV row with rust_equivalent + evidence — `scripts/porting/` replays **DONE** (`rtw88_pcap_replay` `057c96e` 63 tests, `rt2x00_pcap_replay` + shared `porting::usbmon` `d5d6cc5` 80 tests, `mt76usb_pcap_replay` + `mt76_verify_replay` `564fa63` 135 tests), `generators/` **DONE** (`17036b4`+`7e02965`+`23eeea2`, 143+40 tests, full-feed parity), `id/frame.py` **DONE** (`c1922ad`: `wifit3-fingerprint::frame`, 39/39 mirrored cases + 8 contract tests, ledger `7ac982d`), `id/scan.py` **DONE** (`0afae89`: offline `Tracker`/`Record`/format/M1 harvest → `wifit3-fingerprint::scan`, 20/20 mirrored + 9 contract tests, parity oracle 30 fixture lines diff 0 vs LIVE, live `Scanner`/association transport stays host-only, ledger `f4099bb`) |
| 12.4 | Keep-as-host-script / replace-by-test dispositions | Each remaining family has a concrete rationale + interface contract (inputs/outputs, fixtures) or a replacement Rust test; no row left at "inventory-only" — **DONE** (`main` `df98aa2`: 152-row `PHASE12_DISPOSITIONS` table + audit hook + repository-inventory sync; 10 reclassified to keep-as-host; ledger 136/49/34/22; `inventory-only` rows = 0; registers 67/95/1 verified) |
| 12.5 | Docs and contributor guide | Driver docs (`docs/DRIVER-PORTING.md`), Termux docs (`docs/USB-ANDROID.md`), supported hardware, firmware manifest, feature matrix, contributor guide updated to Rust instructions; no undocumented Python runtime dependency in the product path — **DONE** (`phase12-tooling` `63276ba`, 9 files +703/-181: refreshed `README.md`, `CONTRIBUTING.md`, `docs/architecture.md`, `docs/RELEASE.md`, `docs/GRADING.md`, `docs/DRIVER-PORTING.md`, `docs/USB-ANDROID.md`; new `docs/SUPPORTED-HARDWARE.md` (27 drivers, baseline grades vs Rust `not-started`, no Rust hardware evidence, G2 open) and `docs/FIRMWARE.md` (26 firmware blobs + 5 chip-data + 6 licences from `audit/firmware-manifest.csv`); feature matrix documented as generated `migration/feature-parity.csv` 151 rows/18 domains; host-only Python policy explicit; workspace 1,811 tests passed/0 failed; generators `--check` 67/95/1; relative doc links verified) |
| 12.6 | Register regeneration | `scripts/portgen` updated by orchestrator only; `generate_audit.py --check` (67 files), `generate_assets.py --check` (95), `generate_registry.py --check` (1) all pass with `WIFIT3_BASELINE`; note the two-lineage drift: LIVE-only scripts (38) are not in the baseline-derived inventory and must be dispositioned from LIVE HEAD explicitly |

Exit (from §16): every old script has a disposition; there are no undocumented
Python runtime dependencies; contributors can add a driver using Rust instructions.

Execution log (branch `phase12-tooling`, local evidence; ledger on `main`):

- `2e03752` — `porting::peek` + `porting::slicer` ported from LIVE (native
  pcap/pcapng parser; `tshark` subprocess removed). 22 tests passed; ledger
  `main` `9c96878` (`PHASE12_TOOL_PORTS` in `scripts/portgen/common.py`).
- `057c96e` — `porting::rtw88` ported from LIVE: native usbmon capture reader,
  op/ctrl/bulk extract, coverage audit, `ReplayTransport`/`ReplayDevice` with
  sticky divergence. 41 new tests (total 63); ledger `main` `803b93e`.
- `d5d6cc5` — shared `porting::usbmon` reader + `porting::rt2x00` ported from
  LIVE: card detection, control/bulk extraction, epoch timeline, coverage audit,
  `ReplayDevice`. 17 new tests (total 80); `rtw88` API kept intact; ledger
  `main` `54b44ac`.
- `564fa63` — `porting::mt76` (`mt76usb` + `verify`) ported from LIVE: extraction,
  `ReplayDevice`, `Waiver`/`WaiverSet`/`Ledger`/`Walk`/`report`, 55 new tests
  (total 135), all files ≤243 LOC; ledger `main` `5f21f5e`. Adds classic-pcap
  input in addition to pcapng; `run_async` becomes `Walk::run_with` with
  reentrancy guard; zero-division guarded in `report`.
- `17036b4` + `7e02965` + `23eeea2` — batch 12.5 generators: `wifit3-fingerprint`
  exposes `RuleSpec`/`RulePattern` read-only (additive; 40 fingerprint tests);
  `wifit3-devtools::generators` ports `gen_fingerprint_vendors` (with a
  `suffix_strip` module replicating the ordered-alternation matcher),
  `gen_wps_pindb` (pin checksum parity via `wifit3-crypto`) and
  `scan_fingerprint_rules`. **Full-feed parity against live Python:** 59,037
  vendor entries diff 0, 605 OUI pins / 235 OUI algos diff 0 (re-verified after
  the suffix-strip split), 167 scan lines identical structure. 143 devtools +
  40 fingerprint tests; ledger `main` `17ed1e4`. Typed differences: ASCII
  case-insensitive suffix matcher (Unicode exotic pairs aside),
  `GeneratorError::MalformedBitWidth` replaces the Python `ValueError` crash,
  `str::lines` vs `splitlines` exotic boundary gap, network download and Python
  source emission intentionally not ported (pure library API taking feed text).
- `c1922ad` — batch 12.6: LIVE `scripts/id/frame.py` (sha `d95f3d67`, identical to
  baseline) ported to `wifit3-fingerprint::frame` (IE allowlist/vocab, lossless
  decoder, recursive IE walk + `fmt`, diff semantics, vendor OUI lookup via the
  generated `oui_index`); `scripts/id/test_frame.py` (sha `9a052ada`, identical
  to baseline) replaced by tests — all 39/39 LIVE cases mirrored name-exact
  (`test_` prefix stripped) in `frame/tests.rs` plus 8 contract tests
  (`tests/frame_contract.rs`). Parity oracle: 62 crafted frames render diff 0
  vs LIVE Python `frame.py` before the module split. Verified on isolated
  checkout `c1922ad`: fingerprint 44 lib + 8 contract + 35 `phase3_id` = 87
  passed, devtools 143 passed, protocol suite green, `cargo fmt --check`,
  `cargo clippy -p wifit3-fingerprint --all-targets --all-features -- -D
  warnings`, policy and MSRV greps clean. New deps: `thiserror` +
  `wifit3-protocol` (workspace-only, no downloads). Reuses
  `wifit3_protocol::wsc::tlv::parse_tlvs` + `iter_information_elements` — no
  protocol code added. Typed deltas vs Python: `FrameError::TooShortFrame` Err
  instead of `None`, deterministic walk-order diff (Python set order), `u64`
  integer bound, rate `:g` exact-half emulation, `String` dict keys. Ledger
  `main` `7ac982d` (`PHASE12_TOOL_PORTS`: `id/frame.py` ported,
  `id/test_frame.py` replace-by-test; registers 67/67).
- `df98aa2` (main) — batch 12.4: `phase12_dispositions.py` + `audit.py`
  `tool_csv` hook + `tool_disposition` sync; all 152 `inventory-only` rows
  dispositioned with concrete rationale/contracts or Rust test targets (10
  host-bound/maintainer rows reclassified), zero `inventory-only` evidence left;
  `audit/maintainer-tools.csv`, `migration/developer-tools.csv` and
  `audit/repository-inventory.csv` regenerated; checks 67/95/1 pass.
- `0afae89` — batch 12.7: LIVE `scripts/id/scan.py` offline logic ported to
  `wifit3-fingerprint::scan` (`Tracker`/`Record`/`format_record`, WSC M1
  `wsc_val`/`format_wps_m1`/`ssid_for`/`harvest_m1` behind blocking `WscRxTx`);
  live hardware pieces (`Scanner` RX wiring, device selection, `Association`,
  real `WlanTransport`, `wps_probe_m1`/`main`) stay host-only in
  `scripts/id/scan.py`. `scripts/id/test_scan.py` replaced by tests: all 20/20
  LIVE cases mirrored name-exact (`test_` prefix stripped) in `scan/tests.rs`
  plus 9 contract tests in `tests/scan_contract.rs`. Parity oracle: 30 fixture
  lines (11 tracker frames + stats + 4 `ssid_for` + 6 `wsc_val` + 2
  `format_wps_m1` + 6 `harvest_m1` including exact sent frames) diff 0 vs LIVE
  Python `scan.py`. Isolated/test counts: fingerprint 64 lib + 8 `frame_contract`
  + 35 `phase3_id` + 9 `scan_contract` = 116 passed; `cargo fmt --check`,
  `cargo clippy -p wifit3-fingerprint --all-targets --all-features -- -D
  warnings` and policy/MSRV greps clean. New deps: none (reuses workspace
  `wifit3-protocol` WSC primitives). Typed deltas: `Record` enum New/Diff
  replaces `kind` + default dicts; ordered `Vec` diff entries preserve Python
  dict order; `observe(Option<&Frame>)`; sync blocking `WscRxTx` + `Duration`
  replaces async transport; `stored_ie` accessor instead of public dict. Ledger
  `main` `f4099bb` (`PHASE12_TOOL_PORTS`: `id/scan.py` ported,
  `id/test_scan.py` replace-by-test; baseline sha differs for `scan.py`:
  baseline `2c073230` vs LIVE `71e77d04`; registers 67/95/1).
- `63276ba` — batch 12.5 docs: refreshed `README.md`, `CONTRIBUTING.md`,
  `docs/architecture.md` (14 crates, current module map, feature parity register,
  Phases 1–12 boundaries), `docs/RELEASE.md` (artifact matrix, one-binary totals,
  host-only Python policy, 1,811 test cases, CI gates), `docs/GRADING.md`
  (baseline soak scripts host-only, no Rust soak results), `docs/DRIVER-PORTING.md`
  (27-driver status table + baseline grades, Rust contract/DoD), `docs/USB-ANDROID.md`
  (Phase 10 seams, G2 open, no Python runtime), and added
  `docs/SUPPORTED-HARDWARE.md` (baseline matrix clearly marked baseline evidence;
  all 27 Rust statuses `not-started`; no Rust hardware evidence; G2 open) plus
  `docs/FIRMWARE.md` (26 firmware blobs, 5 RTL8822C chip-data tables, 6 licence
  texts, licences/provenance from baseline + `audit/firmware-manifest.csv`).
  Feature matrix documented as generated `migration/feature-parity.csv` (151 rows,
  18 domains; distribution recorded). No generated files hand-edited; no Rust
  source touched; policy grep clean; relative links verified (0 missing);
  `generate_audit.py --check` 67, `generate_assets.py --check` 95,
  `generate_registry.py --check` 1; isolated `cargo test --workspace --offline`
  on `phase12-tooling` @ `63276ba`: 1,811 passed, 0 failed (exit 0).
- Common typed differences across batch 12.1–12.7: tshark replaced by native
  pcapng readers (usbmon linktypes 189/220 only, EPB only), `SystemExit`
  replaced by typed errors, output through `io::Write` sinks instead of direct
  `print`.
- CI green 7/7 jobs for `phase12-tooling` @ `d5d6cc5` (run 52933130790) and
  `phase11-tui` @ `b75eb24` (run 52933115483); `phase12-tooling` @ `23eeea2`
  pushed (CI running); `main` green through `1ac7aa0`; ledger commits
  `17ed1e4`+ running.

### 42.4 Phase 13 — Single-binary packaging and release hardening (target: M)

| Batch | Scope | Exit evidence |
|---|---|---|
| 13.1 | Firmware drift reconciliation | Decision on the byte-level Ralink drift (LIVE 4096-byte per-chip blobs vs baseline 8192-byte shared `rt2870.bin`), mt76x0u naming and mt76x2u split/combined differences; choose one canonical set, update `data-assets.csv`/`firmware-manifest.csv` via generators |
| 13.2 | Static registry + asset embedding + checksums | Exact driver count self-test (27 drivers / 416 IDs), asset hash validation at runtime, embedded asset manifest consistent with chosen firmware set |
| 13.3 | Release matrix + SBOM/licence | Windows/macOS lanes (or explicit decision to defer with documented rationale), SBOM/licence review with cargo-deny, per-artifact `.sha256`, provenance metadata (build info already in `wifit3-devtools`) |
| 13.4 | Artifact validation on Termux | Download artifact, `--version`, `--help`, `--smoke`, `--list-usb`; hardware smoke requires G2 (Phase 4–6) — until then Phase 13 exit notes "Termux artifact tested on hardware" as blocked on G2, not claimed |

**Firmware drift audit (2026-12-31, read-only lane; evidence for batch 13.1):**
The Rust manifests (`audit/firmware-manifest.csv` 31 rows, `migration/data-assets.csv`)
are generated from the **baseline** (`scripts/portgen/assets.py` globs
`baseline/src/wifit3/chips/*/assets/*`; `EXPECTED_FIRMWARE_FILES=26`,
`FIRMWARE_CONSUMERS`, `CANONICAL_FIRMWARE_PATH`). Byte-level comparison LIVE
`9f018fe2` vs baseline `64be4a3e`:

- **Identical**: ar9271 (`htc_9271-1.4.0.fw`), mt7601u blob (`mt7601u.bin`, but
  licence differs: LIVE `LICENCE.mediatek` 561 B vs baseline
  `LICENCE.ralink_a_mediatek_company_firmware` 2100 B), mt7921au, mt7925au, all
  other Realtek blobs present on both sides.
- **mt76x0u**: rename only (`mt7610e.bin`↔`mt7610e_linux-firmware.bin`,
  `mt7610u.bin`↔`mt7610u_linux-firmware.bin`, same SHA-256). LIVE adds
  `mt7610u_pcap_body.bin` (80,648 B) which equals `mt7610e_linux-firmware.bin[32:]`
  (content is mt7610e, name says mt7610u — needs explanation).
- **mt76x2u**: baseline combined `mt7662.bin` (81,908 B) == `hdr32 +
  mt7662_ilm.bin (64,448) + mt7662_dlm.bin (17,428)`; baseline
  `mt7662_rom_patch.bin` (26,350 B) == `hdr30 + mt7662_rom_patch_body.bin
  (26,320 B)`; LIVE stores the split components.
- **Ralink**: baseline `rt2870.bin` (8,192 B, sha `251b8918…`) is byte-identical
  across rt2870/rt3070/rt3572/rt5370/rt5372/rt5572. LIVE has 4,096 B splits:
  `rt3070_fw.bin` (sha `83e2be48…`) == `rt2870.bin[0:4096]`;
  `rt3072_fw.bin` == `rt3572/rt5572/rt5370_fw/rt5372_fw.bin` (sha `b94fcb60…`) ==
  `rt2870.bin[4096:8192]`. LIVE has no `rt2870` driver asset directory; baseline
  has `rtl8852au` assets absent from LIVE.
- **Missing licences in LIVE** (blobs present): `rtl8192eu`,
  `rtl8821cu_dkms`, `rtl8922au` lack `LICENCE.rtlwifi_firmware.txt`; baseline has
  two Realtek licence variants (`v2010`/`v2025` content hashes) while the actual
  filenames are `LICENCE.rtlwifi_firmware.txt` (manifest naming inconsistency).

Decision required from owner before batch 13.1/13.3 (no change executed yet):
(A) canonical = baseline (status quo manifests, complete licences, single
`rt2870.bin`), (B) canonical = LIVE (split blobs matching LIVE driver loaders, but
must re-add the missing licences and reconcile lost `rtl8852au`/`rt2870`), or
(C) hybrid per driver family matching the Rust loader eventually ported (recommended
approach): keep the licence union, pick one representation per family, fix the
`mt7610u_pcap_body.bin` anomaly and normalise Realtek licence names. Whichever is
chosen must update `scripts/portgen/assets.py` + constants, regenerate
`firmware-manifest.csv`/`data-assets.csv`, and sync `docs/FIRMWARE.md`.

**Decision record (2026-01-03): Option C implemented (PR #24, `4d4b168`, merge
`f352595`).** Selected per the §42.4 recommendation under the instruction to
proceed per plan; formal cutover signoff remains part of Phase 14. See §41.10
and `docs/FIRMWARE.md`.

**Batch status (2026-01-03):** 13.1 done (option C, PR #24); 13.2 verified;
13.3 done (PR #9 `25b4426` + PR #10 `5769bf9`); 13.4 Termux CLI/smoke validated
(§41.10), hardware smoke blocked on G2.

### 42.5 Phase 14 — Cutover and upstream synchronization (target: M; gated)

Prerequisite decisions (owner): canonical reference line (merge 30 LIVE commits
into baseline-derived reference, or declare the Rust composite the new reference),
canonical firmware bytes (**resolved**: 13.1 option C, PR #24), and acceptance
of documented limitations. Then:

1. Reconcile the two lineages in the reference tree or publish the composite rule
   explicitly in `migration/BASELINE.md`.
2. Ensure every feature-ledger row has a status; every claim has evidence.
3. Publish limitations (no TLS stack in EAP; hardware gaps; Windows/macOS seams;
   drifted files).
4. Migration-owner signoff; retain Python reference branch until signoff.
5. Record cutover in the decision log + update ADRs (ADR-0002/0003/0005 states,
   firmware canonical choice, release matrix).

### 42.6 Dependency graph and gates

- Phase 10 and Phase 12 are independent of G2 and can merge in parallel.
- Phase 11 runtime foundation (11.1) is dep-free and independent of G2; 11.2 adds
  the only new dependencies and must land behind a locked/vendored decision; 11.3+
  screens can proceed without hardware, with hardware-fed screens marked partial
  until Phase 6/G8.
- Phases 4–6 remain blocked on G2 (real USB adapter in Termux; user action).
- Phase 12's register work depends on orchestrator-owned `scripts/portgen`; lanes
  must not edit `migration/*` or `scripts/portgen/*`.
- Phase 13 starts only after the firmware canonical decision; Phase 14 starts only
  after 10–13 plus G2-dependent driver phases or an explicit owner-approved cutover
  scope.
- One branch/PR per phase; lanes work in isolated worktrees and commit explicit
  files; orchestrator resolves conflicts, regenerates registers and records CI
  evidence before updating this plan.


---

# Appendix A — Embedded 27-chipset audit register
This appendix embeds the complete per-driver register that accompanied the blueprint as a separate CSV. It is included here so this Markdown file is self-contained and can be handed to an implementation team without a second artifact. Counts are from the pinned Git tree audit; they are inventory counts, **not** claims that each driver has full test or hardware coverage.
## A.1 Coverage totals

| Metric | Total across 27 drivers |
|---|---:|
| Python source files in the 27 chipset packages | 506 |
| Python test files under tests/chips/<driver>/ | 322 |
| Per-chip maintainer files under scripts/chips/ | 127 |
| Files under each chipset package assets/ directory | 64 |
| Bytes represented by the chipset asset paths (not firmware-only) | 7,755,139 bytes (7.40 MiB) |

## A.2 Per-family summary

| Family | Drivers | Source .py | Driver tests .py | Maintainer files | Asset files | Asset bytes |
|---|---:|---:|---:|---:|---:|---:|
| Atheros | 1 | 25 | 36 | 5 | 2 | 52,954 |
| MediaTek | 5 | 77 | 60 | 31 | 17 | 2,659,604 |
| Ralink | 7 | 97 | 45 | 15 | 12 | 61,770 |
| Realtek | 14 | 307 | 181 | 76 | 33 | 4,980,811 |

## A.3 Per-driver register

| Family | Driver package | Source .py | Tests .py | Maintainer files | Asset files | Asset bytes | Audit notes |
|---|---|---:|---:|---:|---:|---:|---|
| Atheros | ar9271_v2 | 25 | 36 | 5 | 2 | 52,954 | supported hardware section; verify per-card matrix |
| MediaTek | mt7601u | 18 | 12 | 9 | 2 | 47,512 | supported hardware section; verify burst-drop known issue |
| MediaTek | mt76x0u | 17 | 20 | 7 | 3 | 161,529 | supported hardware section |
| MediaTek | mt76x2u | 15 | 19 | 5 | 3 | 110,358 | supported hardware section; intermittent LOAD_CR known issue |
| MediaTek | mt7921au | 16 | 5 | 8 | 6 | 894,884 | supported hardware section |
| MediaTek | mt7925au | 11 | 4 | 2 | 3 | 1,445,321 | supported hardware section |
| Ralink | rt2500usb | 10 | 5 | 2 | 0 | 0 | supported hardware section |
| Ralink | rt2870 | 14 | 5 | 3 | 2 | 10,295 | supported hardware section |
| Ralink | rt3070 | 15 | 7 | 3 | 2 | 10,295 | supported hardware section |
| Ralink | rt3572 | 14 | 8 | 1 | 2 | 10,295 | unsupported/untested in SUPPORTED-HARDWARE.md |
| Ralink | rt5370 | 14 | 6 | 1 | 2 | 10,295 | supported hardware section |
| Ralink | rt5372 | 14 | 7 | 2 | 2 | 10,295 | supported hardware section |
| Ralink | rt5572 | 16 | 7 | 3 | 2 | 10,295 | supported hardware section |
| Realtek | rtl8187 | 12 | 6 | 2 | 0 | 0 | supported hardware section; TX lock known issue |
| Realtek | rtl8188eus_dkms | 26 | 20 | 5 | 2 | 17,377 | supported hardware section |
| Realtek | rtl8188ftv_dkms | 37 | 24 | 4 | 2 | 23,135 | supported hardware section |
| Realtek | rtl8192cu | 22 | 7 | 1 | 4 | 50,463 | supported hardware section |
| Realtek | rtl8192eu | 10 | 7 | 6 | 2 | 34,401 | supported hardware section |
| Realtek | rtl8192fu | 10 | 7 | 4 | 2 | 33,251 | supported hardware section |
| Realtek | rtl8812au_dkms | 20 | 6 | 7 | 2 | 29,145 | supported hardware section |
| Realtek | rtl8814au_dkms | 28 | 17 | 14 | 2 | 70,435 | supported hardware section |
| Realtek | rtl8821au_dkms | 23 | 14 | 7 | 2 | 32,995 | documented Android tested adapter family; test matrix still narrow |
| Realtek | rtl8821cu_dkms | 28 | 13 | 3 | 2 | 141,099 | supported hardware section; silicon MAC known issue |
| Realtek | rtl8822bu_dkms | 30 | 13 | 2 | 2 | 163,355 | supported hardware section; product identity ambiguity |
| Realtek | rtl8822cu | 23 | 18 | 5 | 7 | 573,051 | supported hardware section |
| Realtek | rtl8852au | 24 | 21 | 5 | 2 | 1,960,763 | supported hardware section |
| Realtek | rtl8922au | 14 | 8 | 11 | 2 | 1,851,341 | supported hardware section |

## A.4 Interpretation and required follow-through

- `Source .py` counts Python files physically inside `src/wifit3/chips/<driver>/`. This is a translation inventory baseline; it is not a measure of complexity or a guarantee that every file contains executable logic.
- `Tests .py` counts files inside `tests/chips/<driver>/`. Shared chip-level tests and cross-package tests are not assigned to a driver in this table; the full test inventory remains a separate required audit register described in Section 38.
- `Maintainer files` counts tracked files under `scripts/chips/<driver>/`, including test-hardware scripts, extractors, replay gates, diagnostic scripts and reference captures where present. It excludes the shared `scripts/porting/`, `scripts/baseline/`, `scripts/rx/`, `scripts/ack/` and other common tooling.
- `Asset files` and `Asset bytes` count all tracked files under the package's `assets/` path. They are **not** firmware-only figures: Python asset modules and other payloads may be included. Firmware provenance, hashes and redistribution rights must be audited file-by-file against `docs/FIRMWARE.md` and the vendor's terms.
- Zero assets or small test counts do not mean a driver is trivial or safe to omit. Keep all 27 drivers in the parity matrix unless scope is explicitly changed and approved.
- A row is not accepted as ported until its exact VID:PIDs, C source/version, silicon variants, branch/EFUSE coverage, USB transport semantics, firmware, replay captures, mocked tests, hardware evidence, known limitations, and documentation are recorded. The numerical inventory is only the index to that work.

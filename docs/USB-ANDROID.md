# USB and Android/Termux integration

This document tracks the Android FD/permission path, the Termux command bridge and
the tested ROM/device matrix. The architecture decision is ADR-0001 (status:
**Accepted — Phase 2, Option A pure-Rust usbfs**; real-device hardware validation
pending). Current Rust state (after Phases 2 and 10, with Phases 4–6 blocked on G2):
the pure-Rust usbfs context, Termux FD bridge/manager, typed device manager/watch/
bring-up seams and Termux setup capability exist and are mock/fault tested; **no
Rust hardware USB test has been run** and no driver bring-up code exists. The
baseline Python module described in §1 is the behavioural reference only; no Python
code is embedded in or invoked by the Rust binary.

## 1. Baseline behaviour to preserve (plan §4.1; Python reference only)

`src/wifit3/device/termux_usb.py` in the pinned baseline:

- lists visible USB node paths with `termux-usb -l`;
- requests permission per device with `termux-usb -r <path>`, which re-launches the
  caller with an inherited permission-granted descriptor;
- runs a callback that sends the granted FD over an `AF_UNIX` socket with `SCM_RIGHTS`;
- keeps one entry and one libusb context per granted FD;
- checks descriptors for hangup/error and removes stale entries;
- polls for arrival/departure in the background with bounded retry backoff;
- aggregates multiple device contexts and never blocks the UI while waiting on a
  permission prompt.

`wifit3.host.is_termux` treats the host as Termux when `sys.platform == "android"`
(Rust `cfg!(target_os = "android")`), `TERMUX_VERSION` is non-empty, or `PREFIX` ends
in `/com/termux/files/usr`. Phase 1 mirrors this in `wifit3_platform::is_termux_env`
with unit tests.

## 2. Phase 2 implementation (what actually exists)

`wifit3-usb` (no native USB library linked; pure Rust + `libc` syscalls):

- `GrantedFd` owns a permission-granted descriptor exactly once through `OwnedFd`;
  it cannot be cloned, sets `FD_CLOEXEC`, and reports hangup with a zero-timeout
  `poll(POLLERR|POLLHUP|POLLNVAL)`.
- `UsbfsContext` resolves `/proc/self/fd/<fd>` to `/dev/bus/usb/BBB/DDD`, reads the
  18-byte device descriptor via `USBDEVFS_CONTROL` (`GET_DESCRIPTOR`), reads link
  speed via `USBDEVFS_GET_SPEED`, and exposes `control_transfer` / `bulk_transfer`
  through `USBDEVFS_CONTROL` / `USBDEVFS_BULK`. Invalid paths/descriptors and ioctl
  errors are typed `UsbfsError`s; descriptor ownership stays in the context.
- Implemented usbfs operations today: `USBDEVFS_CONTROL`, `USBDEVFS_BULK`,
  `USBDEVFS_GET_SPEED`. Interface claim/release, interrupt endpoints and clear-halt
  belong to the Phase 4/5 driver transport work.
- `MockBackend` / `MockContext` provide deterministic enumeration, failure, hangup
  and drop-accounting seams for unit and fault-injection tests.
- `probe_backend()` reports on Linux/Android:
  `name=usbfs available=true detail="pure-Rust usbfs transport (ADR-0001 Option A); hardware validation pending"`;
  on other hosts it reports `name=stub available=false`.

`wifit3-platform` also carries the Phase 10 typed device layer
(`device/manager.rs`, `watch.rs`, `bringup.rs`, `family.rs`, `eject.rs`) over an
injectable `UsbBackend`, and per-OS setup capabilities in `setup/` (see §6 and
`migration/platform-matrix.md`). Those seams are mock/fault tested; no driver
bring-up consumes them yet.

`wifit3-platform::fd_bridge` (Unix):

- Hidden same-binary callback mode: `wifit3 --termux-usb-callback <SOCKET>` (clap
  `hide = true`). It reads `TERMUX_USB_FD`; when the variable is absent it prints the
  exact baseline message `TERMUX_USB_FD is not set; cannot forward the descriptor` to
  stderr and exits 0 without connecting. A non-numeric value fails with exit 1.
- Socket path: `$PREFIX/tmp/wifit3-usb-{pid}-{seq}.sock`, falling back to `$HOME/tmp`
  and then `/data/data/com.termux/files/usr/tmp`; per-process atomic sequence number.
  The socket is bound before spawning `termux-usb`, stale socket files are removed
  first, permissions are set to `0600`, and the socket file is removed when the
  listener drops.
- Permission request: `Command::new("termux-usb").args(["-r", "-E", "-e", callback,
  device])` with callback `"<current_exe> --termux-usb-callback <socket>"`; no shell,
  stderr nulled. Argument arrays are used unchanged for device paths.
- Handshake protocol: sender connects to the socket and sends payload `wifit3` with
  exactly one `SCM_RIGHTS` descriptor via `sendmsg`. Receiver uses `recvmsg` with
  `MSG_CMSG_CLOEXEC`, requires payload `wifit3`, rejects truncated control data
  (`MSG_CTRUNC`/`MSG_TRUNC`), unknown control levels/types, malformed descriptor
  lengths, zero descriptors or more than one descriptor, and closes every received
  descriptor on any rejection path. Ownership passes into `GrantedFd` exactly once.
- Timeout and cleanup: acquire timeout `ACQUIRE_TIMEOUT` = 120 s; the listener is
  non-blocking and polls every 10 ms, stopping early when the child exits. On every
  path the child is reaped (already-exited check; `SIGTERM`; up to 5 s grace;
  `SIGKILL`) before the socket is unlinked, matching the baseline `finally` order.
- `bridge_self_test()` spawns the current executable with the hidden flag and a pipe
  write end as `TERMUX_USB_FD`, receives the descriptor over a Unix socket, checks
  `FD_CLOEXEC`, then writes through the received descriptor and reads from the
  original read end. It uses `$PREFIX/tmp` when present, else `$TMPDIR`, else
  `std::env::temp_dir()`, and leaves no socket behind.

`wifit3-platform::termux_usb` (Unix; `TermuxOps` production backend on Linux/Android):

- `TermuxManager<O: BridgeOps>` holds one `Box<dyn UsbContext>` per granted usbfs
  path in a `BTreeMap`, plus per-path denial entries.
- Constants match the baseline: list interval 2 s, list-failure interval 15 s,
  acquire timeout 120 s, denial backoff 30 s doubling to a 600 s cap.
- `reconcile` is reentrancy-guarded, lists paths through `termux-usb -l`, reports a
  missing helper via `last_error`, removes contexts whose path vanished or whose
  descriptor hung up, clears backoff for vanished paths, acquires new or retry-due
  paths in list order, drops a duplicate context and defers the path, and clears the
  last error on a successful list.
- `acquire(None)` takes the first visible path or sets the no-device error;
  permission denial/timeouts defer the path without setting an error; bridge errors
  set `last_error` and defer.
- `enumerate_devices` / `find_device(vid, pid, bus, address)` / `find_all_devices`
  prune hung-up contexts and aggregate across all live contexts; the bus/address
  filter applies only when both are supplied.
- `spawn_watcher(manager)` starts the named `termux-usb-watch` thread that calls
  `reconcile` every 2 s on success and 15 s on failure, in 100 ms stop slices;
  `WatcherHandle::stop`/`Drop` joins it.
- `TermuxOps::list_paths` maps helper failure to `None` (baseline `_list_raw`);
  `acquire_device` combines `acquire_fd` (permission prompt/handshake) with
  `UsbfsContext::new` (descriptor attach).

Root CLI:

- `--list-usb` (Phase 1 behaviour, unchanged): Termux-only `termux-usb -l` with a
  5 s timeout and strict JSON-string-array parser; non-Termux → exit 1; missing/failed
  helper or empty list → clear error + install hint, exit 1; otherwise one path per
  line, exit 0.
- `--smoke` runs `bridge_self_test()` on Unix and prints
  `[ok] termux usb bridge: same-binary callback descriptor handoff verified`.
- Hidden `--termux-usb-callback <SOCKET>` is invoked as a child of the same binary.

### Parity notes vs baseline `wifit3.device.termux_usb`

Intentional or known differences, all audited against the pinned baseline:

1. **Context iteration order.** The baseline dict iterates in grant/insertion order;
   Rust stores contexts in a `BTreeMap`, so `context_paths()`, `enumerate_devices()`
   and `find_*` return contexts in sorted path order. Reconcile still requests paths
   in the order `termux-usb -l` returned them.
2. **Explicit watcher start.** Baseline `_backends()` lazily starts the poller on the
   first enumerate/find call. Rust enumerates/finds synchronously and requires the
   runtime layer to call `spawn_watcher`; no thread is created as a side effect of a
   lookup. This makes ownership and tests deterministic while keeping the watcher
   cadence identical.
3. **No Python exception strings.** Baseline `_poll_loop` catches arbitrary
   exceptions and stores `"USB watcher failed: {exc}"`; baseline enumerate/find loops
   swallow per-context exceptions. Rust's `UsbContext` methods are infallible
   (`devices()` returns a vector, `hung_up()` returns bool), so there is nothing to
   catch; bridge/manager failures surface through `last_error`.
4. **List failure semantics.** `TermuxOps::list_paths` returns `None` on helper
   failure like baseline `_list_raw`; `acquire(None)` maps `None` to an empty list and
   sets the no-device error, matching baseline `list_devices()`.
5. **Stricter handshake validation.** The receiver rejects multi-descriptor,
   truncated, unknown control messages, or payloads other than `wifit3`, and requires
   `FD_CLOEXEC` via `MSG_CMSG_CLOEXEC`. The baseline `recv_fds(conn, 1, 1)` accepts a
   superset; the Rust sender is wire-compatible with the baseline sender.
6. **Socket permissions.** Rust creates the socket `0600`; the baseline relies on the
   process umask. Socket unlink happens after child reap in both implementations.
7. **Socket naming.** Baseline names the socket with `threading.get_ident()`; Rust
   uses an atomic per-process sequence number. Both are unique per request under
   `$PREFIX/tmp`.

### Failure and recovery states

| State | Behaviour |
|---|---|
| `termux-usb` missing / list fails | `reconcile` returns false, `last_error` says `termux-usb is unavailable; install the Termux:API app and its termux-api package`, watcher retries after 15 s |
| No visible device (`acquire(None)`) | `None`, `last_error` says `no USB device is visible; connect the adapter and install the Termux:API app` |
| Permission denied / dialog dismissed | `acquire_fd` returns `Ok(None)` after child exit; path deferred with 30 s backoff doubling to 600 s |
| Permission timeout | `Ok(None)` after 120 s; child reaped; path deferred; socket removed |
| Callback malformed / wrong payload / multiple FDs | `PlatformError::Bridge`; received FDs closed; path deferred; `last_error` set |
| Socket bind / spawn failure | `PlatformError::Bridge`; no child or socket leaked; path deferred; `last_error` set |
| Child exits before callback | listener stops polling on child exit, returns `None`; path deferred |
| Unplug (path gone) | Next reconcile drops the context, its `GrantedFd` closes once, backoff entry cleared |
| Descriptor hangup (same path still listed) | Next reconcile/`enumerate` drops the context; next reconcile reacquires if still listed |
| Replug | Path reappears in `termux-usb -l`; next reconcile acquires a fresh context |
| Watcher stop | Stop flag observed within 100 ms slice; thread joined; no detached poller |

### Gate G2 status

Phase 2 code, mock/fault-injection tests and CI builds are green, and the
same-binary callback self-test runs on Termux (artifact evidence: run `51918188370`,
artifact `wifit3-android-arm64` SHA-256
`dad8c2879df2ae93a0bbfbbb974a7d8da65752292c060efd36f0d84c7449b585`, recorded in
`RUST_PORTING_PLAN.md` §41.3). Gate G2's hardware exit criterion (discover and hold
an authorized USB device on real Termux and recover from disconnect/replug) is
**still open**: no USB adapter is attached to the operator's Termux device, so the
Android permission dialog, real `termux-usb -r` FD grant, `UsbfsContext` ioctls
against a real device and replug have not been exercised. No hardware USB support is
claimed until that evidence exists (R-001, R-008).

## 3. Prerequisites for Android/Termux users

- Termux on Android ARM64 (`aarch64-linux-android`, API 24 baseline).
- Termux:API Android app plus the `termux-api` package supplying `termux-usb`.
- Android USB host permission granted per device when prompted.
- No root, no proot, no Linux udev/modprobe operations on Android.
- Hashcat/Hashtopolis, if used, are separate external installations and are never
  bundled.

## 4. Tested ROM/device matrix

Rust port artifact smoke evidence is recorded in `RUST_PORTING_PLAN.md` §41. No USB
hardware tests exist yet: the only Rust on-device evidence is smoke/CLI runs with no
adapter attached, and G2 (authorized-device discovery, permission dialog, transfers,
unplug/replug) remains open.

Baseline evidence is recorded in upstream `docs/SUPPORTED-HARDWARE.md` and the
matrix in `docs/SUPPORTED-HARDWARE.md`; only RTL8821AU `2357:0120` on a Samsung device
and a Pixel 8 Pro is documented there for Android.

| Date | Device / Android / ROM / kernel | Termux & Termux:API | Artifact sha256 | Adapter | Commands / result |
|---|---|---|---|---|---|
| 2026-12-26 | POCO `fleur` (`2201117PG`), Android 13 (`TP1A.220624.014`, build `V816.0.8.0.TKEIDXM`), kernel `4.19.191-g6e5440f6a542` | Termux `0.118.0+dedc2b2`, `termux-api 0.60.1`; `termux-usb -l` → `[]` | `dad8c2879df2ae93a0bbfbbb974a7d8da65752292c060efd36f0d84c7449b585` | none attached | `--version` → `wifit3 0.9.0+termux.1` exit 0; `--help` exit 0; `--smoke` all 11 `[ok]` sections + `smoke: PASS` exit 0, incl. `[ok] termux usb bridge: same-binary callback descriptor handoff verified` and `usb backend probe: name=usbfs available=true`; `--list-usb` exit 1 (no paths); no-arg exit 2; callback with unset `TERMUX_USB_FD` prints exact diagnostic exit 0; no socket left in `$PREFIX/tmp` |
| pending G2 | operator Termux device | to record | to record | real adapter required | authorized-device discovery, permission dialog, ioctl transfers, unplug/replug |

Baseline Python evidence (not Rust): only RTL8821AU `2357:0120` on a Samsung device
and a Pixel 8 Pro. That evidence must not be used to advertise 27-chip Android support.

## 5. Desktop targets

- Linux: the pure-Rust `UsbfsContext` compiles and is mock-tested; setup parity (udev
  rules, modprobe blacklist, pkexec/sudo, replug, uninstall) **shipped in Phase 10**
  (`SetupLinux`, capability `udev-rule-and-modprobe-blacklist`; typed
  `DeviceManager`/`DeviceWatch` over an injectable `UsbBackend` — see
  `migration/platform-matrix.md` §5). Driver-transport interface claiming, kernel
  driver conflict handling and live enumeration wiring arrive with Phases 4–6.
- Windows: WinUSB binding via bundled `wdi-simple.exe` helpers (embedded only in
  Windows builds; LGPL-2.1 libwdi + WinUSB redistributables), PnP arrival/removal,
  UAC elevation and ZeroCD eject — deferred to the Phase 13 packaging lane. Phase 10
  ships **typed gaps only** (`SetupWindows` `winusb-bind-and-restore` supported=false,
  `windows_pnp` cfgmgr32 gap, ZeroCD eject gap; the helper asset path is referenced
  but never invoked).
- macOS: USB authorization and permission error surfacing — deferred beyond the
  current phases. Phase 10 ships a **typed no-op** (`SetupMacOS`: no kernel driver
  binds these cards; `install` returns the device for one connect retry).

## 6. Phase 10 Termux setup capability

Phase 10 adds `wifit3-platform::setup::termux::SetupTermux` (branch
`phase10-platform`). Android needs no privileged file step: the `termux-usb -r`
permission dialog *is* the setup. The capability report is
`supported=true`, action `termux-usb-permission`, reason "Android's own USB
authorization service is the setup; no root/proot/Python". `install` guides the
user to plug the adapter in and accept the dialog (the Termux:API **app** is
required; the `termux-api` package alone is not enough) and points at
`wifit3 --list-usb`; `uninstall` is a no-op success ("Android grants USB access
per app; nothing to remove"). Full per-OS matrix: `migration/platform-matrix.md` §5.

## 7. No Python runtime in the product path

The Rust binary invokes exactly one external program, `termux-usb` (Termux-only), with
explicit argument vectors and no shell. It never invokes `python3`, the baseline
`wifit3` Python package, or the baseline `termux_usb.py` module; no baseline Python is
embedded. Phase 12 dispositions classify remaining Python scripts as maintainer
tooling only (`scripts/portgen/` generators in CI; `scripts/rx/*`, `scripts/chips/*`
and `scripts/capture.py` host lab recipes) as recorded in
`migration/developer-tools.csv` and `scripts/portgen/phase12_dispositions.py`. The
only files installed on Termux besides the single `wifit3` binary are ordinary user
prerequisites (`termux-api` package and Termux:API app, plus an adapter); nothing in
the release artifact depends on a Python interpreter.

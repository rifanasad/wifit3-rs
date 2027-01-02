# Release, build provenance and the one-binary definition

## 1. Artifact matrix (Phase 1–2)

| Target triple | Artifact | Linkage | CI lane |
|---|---|---|---|
| `x86_64-unknown-linux-musl` | `wifit3-linux-x64` (+ `.sha256`) | fully static (musl) | build + `file` check + smoke run with `env -i` |
| `aarch64-unknown-linux-musl` | `wifit3-linux-arm64` (+ `.sha256`) | fully static (musl) | build + `file` check + smoke under `qemu-aarch64-static` |
| `aarch64-linux-android` (API 24, Bionic) | `wifit3-android-arm64` (+ `.sha256`) | NDK clang linker | cross-compile + `file` check + upload; smoke on Termux (G1/G2 bridge self-test) |
| `x86_64-pc-windows-msvc` | `wifit3-windows-x64.exe` (+ `.sha256`) | MSVC toolchain | build + native `--version`/`--smoke` (no `file`/PE inspection on the runner) |
| `aarch64-apple-darwin` + `x86_64-apple-darwin` | `wifit3-macos-universal` (+ `.sha256`) | `lipo -create` universal2 | build + slice asserts (`lipo -info`) + native arm64 `--version`/`--smoke` |

Windows and macOS artifacts are built and smoke-verified in GitHub Actions
(plan §13.2 matrix completed by the `ci-release-matrix` lane, PR #9; macOS
slices asserted with `lipo -info`, native arm64 `--version`/`--smoke` run).
Phase 13 packaging gates are wired in CI (PR #10): the `tag-version` gate
checks a `v*` tag against the workspace version (build metadata ignored),
`sbom` emits a CycloneDX JSON SBOM (`sbom-cyclonedx` + `.sha256`), `supply-chain`
attaches the `dependency-licenses` listing, `source-archive` emits the source
tarball + `.sha256`, and every build leg uploads `.sha256` and `.buildinfo`
sidecars. No Windows/macOS USB runtime validation is claimed. Builds run in
GitHub Actions (`.github/workflows/ci.yml`); no build is performed on the
Termux device.

## 2. One-binary definition (plan §11)

Embedded in the `wifit3` executable:

- 27-driver static registry (416 ID rows, 3 resolvers, 5 zero-CD IDs, 8 setup keys)
  and, in later phases, every driver implementation;
- 26 firmware blobs + 5 RTL8822C chip-data tables + 6 vendor licence texts
  (37 assets, 7,666,634 bytes — `audit/firmware-manifest.csv`);
- OUI vendor dataset (58,688 entries, 1,472,932 bytes), WPS PIN DB (78,921 bytes),
  default passphrase list (2,300 lines, 22,301 bytes);
- 46 UI ANSI/art assets (170,030 bytes);
- only on `cfg(target_os = "windows")`: the two `wdi-simple.exe` helper binaries
  (7,346,688 + 7,348,224 bytes). On Linux/Android `WINDOWS_HELPERS` is an empty slice.

Not embedded and documented as prerequisites: Android USB permission service,
Termux:API app and `termux-usb`, OS USB drivers, Hashcat, Hashtopolis.

Forbidden in release paths (checked by CI): dynamic plugin loading (`dlopen`,
`libloading`), and spawning Python/Node/shell interpreters via `Command::new`. The
only external program invoked by the binary is `termux-usb`, always with an explicit
argument vector and no shell: `termux-usb -l` for Termux-only `--list-usb` (5-second
timeout) and `termux-usb -r -E -e "<same wifit3 executable> --termux-usb-callback
<socket>" <device>` for permission requests (120-second acquire timeout). The
callback process is the same built artifact; it passes the granted descriptor over
`AF_UNIX` with `SCM_RIGHTS`. No native USB library (libusb/nusb/JNI) is linked; the
pure-Rust usbfs context uses `libc` syscalls only.

## 3. Build provenance and reproducibility

- Toolchain: pinned `1.101.0` (`rust-toolchain.toml`), components `rustfmt`, `clippy`.
- Workspace version `0.9.0+termux.1` is the single version source; `--version` prints
  `wifit3 0.9.0+termux.1` and the release tag gate must match it.
- `Cargo.lock` is generated once by CI (`cargo generate-lockfile`) and committed; every
  subsequent CI run uses `--locked`.
- The build records the target triple (`WIFIT3_BUILD_TARGET`), profile, and target
  summary in `--smoke` output. Each artifact has a `.sha256` file produced in CI.
- Release profile: `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`,
  `strip = "symbols"`, `panic = "unwind"` (ADR-0005).
- Clean builds only; `target/`, `dist/` and temp files are not committed.

## 4. CI gates (`.github/workflows/ci.yml`)

1. **audit-verify** — materialises pinned baseline `64be4a3e…`, runs
   `generate_audit.py --check`, `generate_assets.py --check`,
   `generate_registry.py --check`, and packaging-policy greps.
2. **fmt** — `cargo fmt --all -- --check`.
3. **checks** — `cargo clippy --workspace --all-targets --all-features -- -D warnings`
   and `cargo test --workspace` (on the first run, uploads the bootstrapped
   `Cargo.lock` as an artifact so it can be committed).
4. **supply-chain** — `cargo-deny` with `deny.toml` (advisories, licences, sources,
   bans; targets limited to the Phase 1 triples) and uploads the
   `dependency-licenses` listing artifact.
5. **build matrix** — compiles `wifit3-linux-x64` and `wifit3-linux-arm64` (musl),
   `wifit3-android-arm64` (NDK), `wifit3-windows-x64.exe` (MSVC), plus the
   `release-macos` job (`wifit3-macos-universal`); inspects the file type
   (statically linked for musl; ARM aarch64 for Android; `lipo -info` slices for
   macOS), runs `--version`/`--smoke` on each platform (QEMU for Linux arm64;
   Linux x64 also runs `--list-usb`/no-args failure checks and the TUI pty smoke),
   and uploads every artifact with `.sha256` and `.buildinfo` sidecars.
6. **source-archive** — `git archive` source tarball + `.sha256` (`wifit3-source`).
7. **sbom** — CycloneDX JSON SBOM from `Cargo.lock` + `.sha256` (`sbom-cyclonedx`).
8. **tag-version** (on `v*` tags) — tag must equal the workspace version before `+`.

## 5. Artifact smoke contract

`wifit3 --smoke` exits 0 only if all of these pass:

- every embedded asset's length and SHA-256 match its generated manifest entry, with
  unique IDs (86 assets on non-Windows, 88 on Windows);
- firmware counts 26 firmware + 5 chip-data + 6 licence texts = 37, total 7,666,634 B;
- registry counts: 27 drivers, 2 shared bases, 416 ID rows, 413 unique claims, 3
  duplicate claims, 5 zero-CD IDs, 3 resolvers, 8 setup keys; all drivers `not-started`;
- OUI index 58,688 entries; WPS DB 7 model / 235 OUI-algo / 605 OUI-pin entries with
  declared counts; 2,300 default passwords;
- protocol constant invariants; 18 headless TUI screen mounts;
- platform self-check; USB backend probe returns non-empty metadata (`usbfs`,
  `available=true` with hardware-validation-pending detail on Linux/Android; `stub`,
  `available=false` on other hosts);
- on Unix, the same-binary Termux USB callback self-test: a child of the same
  executable reads a pipe descriptor from `TERMUX_USB_FD`, sends it over an `AF_UNIX`
  `SCM_RIGHTS` handshake, the parent validates it (including `FD_CLOEXEC`) and proves
  the received descriptor refers to the same pipe.

`--version` must equal `wifit3 <Cargo.toml version>`; `--help` must exit 0; on a
non-Termux host `--list-usb` must fail with the Termux-only message. No-argument
launch prints the "pass --tui, --smoke, --list-usb" hint and exits 2 (the TUI is
launched with `--tui`; the headless CLI contract stays explicit). The hidden callback
flag with `TERMUX_USB_FD` unset must print the baseline diagnostic and exit 0.

## 6. Licensing and notices

- Application code: GPL-2.0-only (`LICENSE`). Rust translations derive from the
  GPL-2.0-only baseline; keep copyright/source references.
- Embedded firmware/licence texts are third-party vendor material under their own
  terms, reproduced verbatim in `assets/licenses/` and listed in
  `THIRD_PARTY_NOTICES.md` + `migration/data-assets.csv`.
- Datasets (OUI, WPS PIN DB, default passwords, UI art) and Windows helpers have their
  own provenance/licence notes in `THIRD_PARTY_NOTICES.md`.
- Dependencies are audited by `cargo-deny`; CI emits a CycloneDX SBOM
  (`sbom-cyclonedx`) and SHA-256 checksums (`*.sha256`) for every artifact. No
  cryptographic signing step exists.
- Firmware/licence provenance and the Phase 13.1 canonical firmware decision
  (option C, hybrid per driver family) are in `docs/FIRMWARE.md`.

## 7. Release checklist (Phase 13 target)

- [x] tag-matches-version gate wired (`tag-version` job on `v*` tags); `Cargo.lock`
  committed and `--locked` used by CI
- [x] all five release targets built and smoked in CI (Linux x64/arm64, Android
  arm64, Windows x64, macOS universal2)
- [x] `file`/`lipo` inspection in CI (static musl, ARM aarch64; no unexpected dynamic
  libraries; no PE inspection on the Windows runner)
- [x] checksums (`.sha256`), buildinfo sidecars, CycloneDX SBOM, source archive, and
  `dependency-licenses` artifact uploaded by CI
- [x] `THIRD_PARTY_NOTICES.md` + embedded firmware licence texts verified by
  `--smoke`; dependency licence listing attached as CI artifact
- [x] source archive and build scripts available alongside binaries
- [ ] tag push / GitHub Release publication is an operator action; Termux artifact
  validation on hardware is blocked on G2 driver bring-up (CPU-side validation
  recorded in the plan §41)
- [ ] only operator-downloaded artifacts used for Termux evidence; temp files cleaned

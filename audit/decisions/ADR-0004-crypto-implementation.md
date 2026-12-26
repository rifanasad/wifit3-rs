# ADR-0004 — Cryptographic implementations

- Status: **Accepted** (Phase 1); extended per algorithm as later phases land
- Date: 2026-12-26
- Related: plan §§8.1, 35

## Context

The port needs hashing (embedded asset verification now; WPA PMK/PBKDF2, MIC checks,
PMKID derivation, SAE and PRNG work later). Linking OpenSSL or another C crypto
library would complicate static musl builds, Android cross-compilation and the
one-binary contract, and adds a second licence family. The baseline uses Python's
`hashlib`/`hmac` (OpenSSL-backed) plus pure-Python algorithms.

## Decision

- Use **pure-Rust RustCrypto crates**. Phase 1 pins `sha2 = "0.10.9"` (MIT OR
  Apache-2.0) in the workspace and the root package; `wifit3 --smoke` recomputes the
  SHA-256 of every embedded asset with it and compares against the generated manifest.
- Do **not** link OpenSSL, libsodium or any C crypto library.
- Later phases add only the primitives they need (e.g. `hmac`, `pbkdf2`, AES for CCMP,
  BLAKE2s for SAE) with known-answer tests derived from the baseline Python functions
  and public vectors; constant-time comparisons are used for MIC/key checks.
- Security-sensitive code is isolated in `wifit3-crypto` and never logs key material,
  PSKs, PINs or handshakes at INFO or in debug bundles by default.

## Consequences

- Static musl and Android builds need no extra native crypto toolchain.
- `cargo-deny` checks advisories and licences of RustCrypto crates on every CI run.
- The port does not claim cryptographic parity until the per-algorithm KAT/replay tests
  exist; Phase 1 provides only SHA-256 asset verification and WPS-database lookups.

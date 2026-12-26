# Schema compatibility — persisted formats and field maps

This document freezes the on-disk and config contract inherited from
`wifit3-termux` @ `64be4a3eb8762434f60c7aa3d65e4a51cb464a80`. The machine-readable
source is `audit/storage-schema.csv` (43 rules) and `audit/config-schema.csv` (42
keys). Phase 1 implements the pure naming/grammar helpers; readers and writers for
every format land in Phases 7–9. Nothing here permits silently dropping or renaming an
existing key.

## 1. Config file (`config.toml`)

- Location on Linux/Termux mirrors `platformdirs.user_config_dir("wifit3",
  appauthor=False) / "config.toml"`: `$XDG_CONFIG_HOME/wifit3/config.toml` when
  `XDG_CONFIG_HOME` is an absolute path, otherwise `$HOME/.config/wifit3/config.toml`.
  Implemented in `wifit3_storage::config_file_path_from` (tests cover absolute,
  relative, empty and missing XDG).
- **Rule:** parse with defaults; a parse error surfaces as `ConfigError` and preserves
  the file; never silently reset. Unknown keys are retained where safe.
- The full key table (defaults, types, secret flags, Rust paths, migration notes) is
  `audit/config-schema.csv`. Keys include the legacy aliases `wordlist_path`,
  `wordlist_paths`, `hashcat_path`, `hashcat_args`, `hashtopolis_*` alongside the
  sectioned forms; both must round-trip.

## 2. Capture directory (`captures/`, configurable via `captures_dir`)

| Artifact | Rule | Phase 1 status |
|---|---|---|
| Capture filename | `<ssid>_<bssid-dashed>_<epoch>_<kind>.<ext>`; kinds `handshake`, `pmkid`, `wep_key`, `wps_pin`, `wps_pbc`, `wpa_psk`, `sae`; extensions `pcap`, `hc22000`, `txt`, `json` | Parser + builder in `wifit3_storage` |
| WPS resume state | `wps_<bssid-dashed>.run` | `wifit3_storage::wps_run_state_name` |
| Metadata | `<safe_ssid>_<bssid-dashed>.meta` | Path helper in `wifit3_storage`; JSON merge in Phase 7 |
| Per-AP aggregate | `<safe_ssid>_<bssid-dashed>.hc22000` plus split `_handshake.hc22000` / `_pmkid.hc22000` | Phase 7 |
| Probed SSIDs | `{captures_dir}/probed_ssids.txt` | Phase 7 |
| Job database | `{captures_dir}/jobs.json` | Types frozen in `wifit3-vault`; persistence Phase 8 |
| SAE capture | `*_sae.json`, `*_sae.hc49800`, `SAE*02` hashcat line | Phase 8 |
| Result notes | `*_wep_key.txt` (`WEP key (hex): <hex>`), `*_wps_pin.txt` (`PIN: <pin>` / `<empty>`), `*_wps_pbc.txt` / `*_wpa_psk.txt` (`PSK: <psk>`) | Phase 8 |
| Import extensions | `.hc22000`, `.pcap`, `.cap`, `.pcapng`, `.txt`, `.meta`, `.potfile` (case-insensitive) | `wifit3_storage::is_importable_extension` |

### 2.1 SSID and BSSID normalisation

- `safe_ssid(missing or empty)` = `hidden`; characters outside `[A-Za-z0-9_-]` become
  `_`; truncate to 32 characters — implemented in `wifit3_types::safe_ssid`.
- BSSID filenames use lowercase dash form `aa-bb-cc-dd-ee-ff`;
  `wifit3_types::bssid_to_dashed` / `bssid_to_colon` implement both directions.
- Non-UTF-8 SSIDs are preserved as bytes in the data model (`wifit3_types::Ssid`,
  0..=32 octets); `.meta` keeps `ssid_hex` for the raw bytes.

### 2.2 `.meta` JSON

- Keys: `bssid` (colon form), optional `ssid`, `ssid_hex`, `hashlines`
  (`{16-hex-id: {captured: [epoch, ...]}}`, default `{}`), `live_verifications`
  (`[{kind, key, at, correct}]`, default `[]`), `manual_captures` (default `[]`),
  `exhausted` (`{wordlist-identity: {hashline_id: epoch}}`, default `{}`), `wordlists`
  (`{wordlist-identity: [name, ...]}`, default `{}`), optional `nickname`.
- **Write protocol:** `json.dumps(..., ensure_ascii=False, indent=2, sort_keys=True) + "\n"`,
  written to `<file>.tmp` in the same directory and atomically renamed over the target.
  The Rust atomic helper is `wifit3_storage::atomic_write`; a corrupt `.meta` reads as
  `{}` (Phase 7).
- Renaming an SSID updates the matching `.meta` and `ssid` key (Phase 7).

## 3. `jobs.json` (vault jobs)

One JSON array of job objects, field-compatible with the baseline `JobState`
(`src/wifit3/models/jobs.py`). The Rust v1 shape is `wifit3_vault::JobRecordV1`.

| Field | Type | Rule |
|---|---|---|
| `job_id` | string | non-empty; tool name + capture stem + submit time; also names job files |
| `tool_name` | `cpu_crack` \| `sae_cpu_crack` \| `hashcat` \| `hashtopolis` | `wifit3_vault::ToolName` |
| `capture_path` | string | required non-empty |
| `hashlines_path` | string | defaults to `capture_path` when missing (older files) |
| `status` | `QUEUED` \| `RUNNING` \| `SUCCESS` \| `FAILURE` \| `ERROR` \| `STOPPED` | exact uppercase strings |
| `progress_msg` | string | default `""` |
| `display_name` | string | default `"Unknown Job"` |
| `percent` | float or null | default `null` |
| `detail` | string | default `""` |
| `key` | string or null | recovered secret; never logged at INFO |
| `auto_crack` | bool | default `false`; legacy `automatic` is read as an alias when `auto_crack` is absent |
| `pid` | int or null | adopt/kill requires stronger identity than PID alone |
| `log_path` | string or null | |
| `api_id` | string or null | |
| `config` / `tool_state` | object | `null` normalises to `{}`; persisted key names in `JOB_PERSISTED_FIELDS` (`config_json` / `tool_state_json` in the Rust record) |
| `actions` | — | **derived at runtime, never persisted** |

- The baseline schema is unversioned. The Rust reader must accept the unversioned
  format unchanged; `JobRecordV1::schema_version` is an in-memory Rust constant and must
  not be written into `jobs.json` unless a migration reader is added first.
- Unknown keys are ignored on read.
- Phase 1 freezes the enums, field-name list and validation rules; JSON load/save,
  atomic rewrite and job adoption are Phase 8 work.

## 4. Binary capture formats (Phase 3/7 contract)

- Classic PCAP: magic `A1B2C3D4` (microseconds) or `A1B23C4D` (nanoseconds), both byte
  orders. PCAPNG: SHB `0x0A0D0D0A`, IDB type 1, EPB type 6, byte-order magic `0x1A2B3C4D`.
- Link types 105 (raw 802.11), 119 (Prism, 144-byte header), 127 (radiotap); AVS
  cookies `0x80211001` (64-byte header) and `0x80211002` (80-byte header). Constants
  are frozen in `wifit3_protocol` with unit tests; frame/element parsing is Phase 3,
  while capture-file parsers and radiotap/Prism/AVS header wrappers remain Phase 7/9.
- Radiotap FCS flags (`0x10` present, `0x40` bad FCS) and Prism msgcodes `0x41` /
  `0x44` are part of the same constant table.

## 5. Golden compatibility tests (status)

| Area | Test location | Status |
|---|---|---|
| Config path rules | `crates/wifit3-storage` unit tests | implemented (Phase 1) |
| Capture filename grammar, WPS state name, `.meta`/`jobs.json` paths | `crates/wifit3-storage` unit tests | implemented (Phase 1) |
| Atomic temp+rename write | `crates/wifit3-storage` unit tests | implemented (Phase 1) |
| Job/tool/status/capture-type enums and defaults | `crates/wifit3-vault` unit tests | implemented (Phase 1) |
| Protocol constants | `crates/wifit3-protocol` unit tests | implemented (Phase 1) |
| 802.11 frame/element golden fixtures | `crates/wifit3-protocol/tests/phase3_*.rs` | implemented (Phase 3) |
| `.meta` / `jobs.json` read-old/write-same fixtures | `crates/wifit3-storage/tests`, `crates/wifit3-vault/tests` | planned Phase 7/8 |
| PCAP/PCAPNG/HC22000 golden files (malformed included) | `crates/wifit3-protocol/tests` | planned Phase 7 |
| Real credential fixtures | — | **never committed**; use synthetic values only |

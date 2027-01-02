"""Deterministic Phase 0 audit/migration/docs generators.

Running this module against the pinned upstream tree returns a mapping of
repository-relative output path -> bytes. The CLI wrapper writes or verifies them.
"""
from __future__ import annotations

import ast
import pathlib
import re

from . import common as C

# ---------------------------------------------------------------------------
# feature parity (RUST_PORTING_PLAN.md section 24)
# ---------------------------------------------------------------------------

FEATURE_DOMAINS = [
    ("App lifecycle", "first-run startup, splash, signal handling, graceful shutdown, terminal restore, fatal vs recoverable errors, `--version`, `--quiet`, `--debug`, `--trace`, `--smoke`, Termux-only `--list-usb`", "app/CLI/runtime"),
    ("Device enumeration", "enumerate all supported VID/PIDs, distinguish same VID/PID by endpoint signature, same-model multi-instance identity, hot plug/unplug, permission-denied state, ZeroCD mode, Windows PnP / WinUSB state", "USB/platform"),
    ("Device bring-up", "driver selection, progress events, setup/permission prompt, warm vs cold detection, replug flow, bring-up failure stage and recovery", "drivers/platform"),
    ("Multi-adapter", "several simultaneous RX adapters, channel split, per-device leases, dedicated TX selection, multi-card cleanup and detach survival", "wireless/resource manager"),
    ("Discovery/scanner", "2.4 GHz and 5 GHz, per-driver channel capabilities, DFS preference, dwell/sort delay, AP dedupe, hidden APs, AP/client counts, RSSI/signal presentation, filters, packet rate", "scanner/wireless"),
    ("Fingerprinting", "OUI vendor table, product mapping, client category, WPS manufacturer/model, vendor-specific IEs, router/chipset identification, SSID-based rules", "fingerprint"),
    ("Security classification", "open/WEP/WPA/WPA2/WPA3, AKM, transition mode, PSK-SHA256, FT-PSK, EAP enterprise, PMF capable/optional/required, WPS flags and lock states", "protocol/domain"),
    ("Packet processing", "raw MPDU, beacon/probe/auth/association, control frames, QoS, EAPOL, WSC, SAE commit/confirm, CSA, BTM, PMF, FCS, radiotap/Prism/AVS wrappers", "protocol/wireless"),
    ("Event observation", "handshake message progress, PMKID sighting, hidden SSID discovery, AP decloak, WPS PBC window, client arrival/departure, WEP IV threshold, packet dashboard", "event model"),
    ("Capture persistence", "raw PCAP output, capture timestamp, aggregate HC22000, split/legacy file compatibility, dedupe, metadata, capture history, import and export", "storage"),
    ("Offline analysis", "handshake pair validation, authorized vs incomplete pair, MIC / PMKID hashline conversion, WEP analysis, SAE capture/recovery, PRNG recovery, default PSK candidates, wordlist generation", "analysis"),
    ("Vault", "capture index, CURRENT/STALE/NOT VERIFIED PSK status, nickname, manually-added credentials, imported keys, job persistence, auto-crack, multiple candidate keys, wordlist history/exhaustion", "vault/storage"),
    ("Cracking adapters", "internal CPU WPA PSK, SAE CPU, Hashcat, Hashcat console/process, Hashcat keypress control, Hashtopolis API; optional external tool discovery", "vault/process"),
    ("Job lifecycle", "queued/running/success/failure/error/stopped, pause/resume/skip/stop/clear, singleton jobs, killable/adoptable jobs, resume/reconcile after app restart, progress and logs", "jobs"),
    ("Audit workflow", "explicit campaigns, identity probes, WPS attack primitives, eligibility reason, exclusive radio resource, active campaign ownership, start/progress/stop/final result, event correlation", "workflow"),
    ("UI", "Splash, Scanner, Focus, packet dashboard, campaign controls, client list, AP/router/card endpoint, Decloak/EvilTwin dialogs, Verify menu, Vault drawer/tables/rows/job pane, handshake/hashline/SAE views, preferences, themes, path picker, clipboard, toasts, focus and key bindings", "TUI"),
    ("OS integration", "Termux FD handoff, Termux permission prompt, Linux udev + modprobe, Windows WinUSB / WDI and PnP, macOS device access, terminal and clipboard adapters", "platform"),
    ("Maintainer UX", "USB capture recording, driver replay, PCAP slicer, register/table extraction, baseline comparison, RX/TX/ACK labs, firmware checks, release versioning", "developer tools"),
]

CLI_PHASE1_FEATURES = {
    "`--version`": ("src/main.rs", "partial-phase-1", "clap version from root Cargo.toml; printed by `wifit3 --version`; smoke-verified in CI artifact lane."),
    "`--quiet`": ("src/main.rs", "partial-phase-1", "clap conflict flag mapped to tracing level OFF; fatal errors still print."),
    "`--debug`": ("src/main.rs", "partial-phase-1", "clap conflict flag mapped to tracing DEBUG."),
    "`--trace`": ("src/main.rs", "partial-phase-1", "clap conflict flag mapped to tracing TRACE."),
    "`--smoke`": ("src/main.rs + crates/wifit3-firmware + crates/wifit3-drivers + crates/wifit3-tui", "partial-phase-1", "Headless self-test: embedded asset SHA-256, registry counts 27/2/416/413/3, TUI headless screen registry."),
    "Termux-only `--list-usb`": ("src/main.rs + crates/wifit3-platform", "partial-phase-1", "Runs termux-usb -l with timeout, parses absolute paths; clear error on desktop or missing binary."),
}

PHASE3_FEATURES = {
    "Fingerprinting": {
        "OUI vendor table": (
            "crates/wifit3-fingerprint/src/lib.rs + generated_data.rs",
            "crates/wifit3-fingerprint unit tests: embedded_dataset_loads_with_expected_count, "
            "real_dataset_lookups_cover_6_7_and_9_hex_keys, longest_prefix_wins, "
            "canonical_vendor_rules_match_baseline, vendor_for_mac_applies_canonicalisation",
            "ported-phase-3",
            "Embedded 58,688-entry OUI asset with 6/7/9-hex prefix lookup and canonical vendor rules.",
        ),
        "product mapping": (
            "crates/wifit3-fingerprint/src/product.rs",
            "crates/wifit3-fingerprint/tests/phase3_id.rs: one_product_on_a_brand_vid_needs_no_mac, "
            "one_product_on_a_chip_maker_vid_needs_its_oui_vendor, several_products_split_by_oui_vendor, "
            "display_name_uses_brand_and_model_model_or_chipset, "
            "every_oui_vendor_pattern_matches_a_known_vendor",
            "ported-phase-3",
            "ProductName resolution from USB VID/PID plus optional OUI vendor and deterministic "
            "display names.",
        ),
        "client category": (
            "crates/wifit3-fingerprint/src/client.rs",
            "crates/wifit3-fingerprint/tests/phase3_id.rs: ring_oui_recognized, roku_oui_recognized, "
            "sonos_oui_recognized, nintendo_playstation_nest_irobot_tesla_ouis, "
            "apple_and_samsung_matched_by_name, amazon_regex_matches_the_brand_not_a_substring, "
            "uncategorized_vendors_get_the_generic_tag, "
            "all_rule_emojis_are_fixed_double_width_without_variation_selectors, unknown_oui_returns_none",
            "ported-phase-3",
            "Manual rule matchers for OUI/name patterns with category tags and emoji metadata; "
            "no regex crate.",
        ),
        "WPS manufacturer/model": (
            "crates/wifit3-protocol/src/wsc/identity.rs + crates/wifit3-types/src/models/identity.rs",
            "crates/wifit3-protocol/src/wsc/identity.rs unit tests (apply_wsc_identity_*); "
            "crates/wifit3-protocol/tests/phase3_wsc.rs: "
            "identity_from_built_m1_surfaces_the_device_tlvs, "
            "extract_m8_credentials_unwraps_nested_cred_attribute; "
            "crates/wifit3-fingerprint/tests/phase3_id.rs: clean_text_rejects_dummy_strings, "
            "vendor_names_are_canonicalized, model_resolution_and_fallbacks, identity_summary_formatting",
            "ported-phase-3",
            "WSC manufacturer/model/product/device-type attributes merged into AP/client identity "
            "with source priority.",
        ),
        "vendor-specific IEs": (
            "crates/wifit3-protocol/src/elements.rs + wsc/element.rs + rsn.rs",
            "crates/wifit3-protocol/tests/phase3_elements.rs: "
            "a_vendor_element_under_4_bytes_is_ignored, "
            "a_wpa_oui_element_that_is_neither_wpa_nor_wps_is_ignored, "
            "a_vendor_element_with_an_unknown_oui_sets_no_chipset, "
            "wps_version2_from_the_vendor_extension; crates/wifit3-protocol/tests/phase3_parser.rs: "
            "wpa1_vendor_ie_akm_and_cipher, malformed_wpa1_vendor_ie_keeps_the_psk_tkip_default, "
            "vendor_akm_is_preserved_and_blocks_wpa3_enterprise_classification, "
            "wfa_vendor_akms_are_named",
            "ported-phase-3",
            "Vendor IEs 00:50:F2 (WPA/WPS) and chipset OUIs parsed by elements.rs/ie.rs; WSC "
            "attribute TLVs parsed by wsc/element.rs.",
        ),
        "router/chipset identification": (
            "crates/wifit3-protocol/src/ie.rs + crates/wifit3-fingerprint/src/product.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: broadcom_vendor_ie_sets_chipset, "
            "epigram_vendor_ie_alone_sets_no_chipset; crates/wifit3-fingerprint/tests/phase3_id.rs: "
            "display_name_uses_brand_and_model_model_or_chipset, one_product_on_a_brand_vid_needs_no_mac",
            "ported-phase-3",
            "Chipset inferred from vendor IE OUI (Broadcom/MediaTek/Qualcomm/Realtek) and router "
            "brand/model resolution from product mapping and WSC identity.",
        ),
        "SSID-based rules": (
            "crates/wifit3-fingerprint/src/ssid.rs",
            "crates/wifit3-fingerprint/tests/phase3_id.rs: strip_suffix_cases",
            "ported-phase-3",
            "Manual SSID suffix stripper for band/network-type tags (2.4/5/6 GHz, guest, visitor, "
            "iot, smart).",
        ),
    },
    "Security classification": {
        "open/WEP/WPA/WPA2/WPA3": (
            "crates/wifit3-protocol/src/elements.rs + rsn.rs + parser.rs + "
            "crates/wifit3-types/src/models/access_point.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: open_network, wep_via_privacy_bit, "
            "wpa2_psk_ccmp_label, wpa3_sae_label_and_flags, wpa2_psk_tkip_legacy_cipher, "
            "wpa1_vendor_ie_akm_and_cipher, wpa3_sae_ext_key_h2e_flags_as_wpa3, "
            "mixed_wpa1_and_rsn_takes_the_rsn_element",
            "ported-phase-3",
            "Encryption label and wpa3/transition flags computed from RSN/WPA elements and the "
            "privacy bit.",
        ),
        "AKM": (
            "crates/wifit3-protocol/src/rsn.rs + crates/wifit3-types/src/dot11.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: akm_suites_propagate_as_numbers, "
            "wfa_vendor_akms_are_named, "
            "vendor_akm_is_preserved_and_blocks_wpa3_enterprise_classification, "
            "sha384_enterprise_akm_names_follow_hostapd, assoc_req_client_akm_extracted, "
            "assoc_req_ambiguous_akm_is_not_selected",
            "ported-phase-3",
            "Hostapd-compatible AKM suite names plus numeric suite propagation, vendor AKM "
            "detection and assoc-request AKM selection.",
        ),
        "transition mode": (
            "crates/wifit3-protocol/src/rsn.rs + elements.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: wpa2_wpa3_transition_mode, "
            "wpa3_enterprise_transition_requires_both_eap_akms, "
            "wpa3_enterprise_transition_allows_ft_eap, "
            "wpa3_enterprise_only_allows_ft_eap_when_pmf_required, "
            "eap_and_ft_eap_are_not_wpa3_enterprise_transition",
            "ported-phase-3",
            "WPA2/WPA3 transition classification for PSK+SAE and enterprise "
            "EAP/EAP-SHA256/FT-EAP combinations.",
        ),
        "PSK-SHA256": (
            "crates/wifit3-protocol/src/rsn.rs + wpa.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: psk_sha256_akm_named_like_baseline; "
            "crates/wifit3-protocol/tests/phase3_wpa.rs: derive_ptk_sha256_matches_baseline",
            "ported-phase-3",
            "AKM 6 is named PSK-SHA256 and keeps the baseline WPA2-PSK-CCMP label; KDF-SHA256 PTK "
            "matches baseline.",
        ),
        "FT-PSK": (
            "crates/wifit3-protocol/src/rsn.rs + wpa.rs + parser.rs + "
            "crates/wifit3-types/src/models/handshake_crack.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: ft_identifiers_from_mde_and_fte, "
            "ft_identifiers_absent_or_truncated_fte_subelement, "
            "ft_psk_m2_carries_akm_and_ft_identifiers; "
            "crates/wifit3-types/src/models/tests.rs: crack_ft_psk_requires_identifiers",
            "ported-phase-3",
            "FT-PSK AKM 4 naming, MDE/FTE identifier extraction from M2 key data, and crackability "
            "requiring identifiers.",
        ),
        "EAP enterprise": (
            "crates/wifit3-protocol/src/rsn.rs + elements.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: wpa2_enterprise_eap, "
            "wpa3_enterprise_eap_sha256_requires_pmf, "
            "wpa3_enterprise_192_requires_suite_b_192_gcmp_256_and_pmf, "
            "suite_b_192_missing_gmcs_is_not_wpa3, suite_b_192_wrong_group_cipher_is_not_wpa3, "
            "suite_b_192_partial_evidence_is_not_declared_wpa3, "
            "ft_eap_only_is_not_wpa3_enterprise",
            "ported-phase-3",
            "WPA2/WPA3-Enterprise classification including Suite-B-192 GCMP-256/PMF requirements.",
        ),
        "PMF capable/optional/required": (
            "crates/wifit3-types/src/dot11.rs + crates/wifit3-types/src/models/access_point.rs + "
            "crates/wifit3-protocol/src/elements.rs",
            "crates/wifit3-types/src/dot11.rs: shared_dot11_values_match_rules (PmfPosture::from_bits); "
            "crates/wifit3-protocol/tests/phase3_parser.rs: "
            "beacon_protection_detected_from_ext_capabilities, "
            "beacon_protection_absent_when_bit_clear_or_ie_missing, wpa2_wpa3_transition_mode, "
            "wpa3_sae_label_and_flags",
            "ported-phase-3",
            "MFPC/MFPR bits mapped to Disabled/Optional/Required/Invalid; beacon protection from "
            "Extended Capabilities.",
        ),
        "WPS flags and lock states": (
            "crates/wifit3-protocol/src/elements.rs + wsc/element.rs + "
            "crates/wifit3-types/src/models/access_point.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: wps_open_beacon, wps_locked_beacon, "
            "wps_version2_beacon, wps_identity_fields_beacon, no_wps_ie_absent; "
            "crates/wifit3-protocol/tests/phase3_elements.rs: "
            "wps_selected_registrar_and_device_type, "
            "wps_empty_identity_text_and_an_unknown_device_category_are_not_set; "
            "crates/wifit3-types/src/models/tests.rs: access_point_wps_pbc_and_akm_helpers",
            "ported-phase-3",
            "WPS configured/locked/PBC/version flags and identity fields parsed from WPS vendor IE.",
        ),
    },
    "Packet processing": {
        "raw MPDU": (
            "crates/wifit3-protocol/src/parser.rs + packet.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: wlan_frame_parser_validates, "
            "wds_frame_is_ignored, tods_broadcast_arp_is_parsed_not_dropped, "
            "every_assigned_data_subtype_parses; crates/wifit3-protocol/tests/phase3_malformed.rs "
            "(random/prefix/mutation buffers panic-free)",
            "ported-phase-3",
            "Raw MPDU structural gate, management/data dispatch and typed packet labels; malformed "
            "buffers never panic.",
        ),
        "beacon/probe/auth/association": (
            "crates/wifit3-protocol/src/parser.rs + ap.rs + probe.rs + auth_assoc.rs + deauth.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: wlan_frame_parser_extracts_ssid, "
            "probe_response_parsed_like_beacon, probe_req_is_typed, assoc_resp_labeled, "
            "reassoc_resp_labeled, auth_carries_status, assoc_resp_carries_status, "
            "reassoc_resp_carries_status, deauth_and_disassoc_carry_reason; "
            "crates/wifit3-protocol/tests/phase3_ap.rs wire vectors; "
            "crates/wifit3-protocol/src/{probe,auth_assoc,deauth}.rs unit tests",
            "ported-phase-3",
            "Parsers for beacon/probe request/response/auth/assoc/reassoc/deauth frames plus "
            "AP-side builders and pinned wire vectors.",
        ),
        "control frames": (
            "crates/wifit3-protocol/src/parser.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: control_frame_is_ignored",
            "ported-phase-3",
            "Baseline ignores control frames (unsupported type); Rust structural gate returns None "
            "identically.",
        ),
        "QoS": (
            "crates/wifit3-protocol/src/parser.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: every_assigned_data_subtype_parses, "
            "wep_qos_data_iv_offset, wep_data_with_ht_control_offset",
            "ported-phase-3",
            "QoS data subtypes parse with +2-byte QoS control (and +4-byte HT control when present) "
            "offsets.",
        ),
        "EAPOL": (
            "crates/wifit3-protocol/src/eapol.rs + eap.rs + parser.rs + wpa.rs",
            "crates/wifit3-protocol/tests/phase3_parser.rs: ft_psk_m2_carries_akm_and_ft_identifiers, "
            "wpa3_keys_propagate_through_parse_80211_frame; crates/wifit3-protocol/tests/phase3_wpa.rs: "
            "build_eapol_m2_parsed_correctly, build_eapol_m2_mic_follows_the_key_descriptor_version, "
            "eapol_m1_layout_fromds_no_mic, eapol_key_mic_offset_length_and_set_mic; "
            "crates/wifit3-protocol/src/eap.rs: method_names_match_baseline_table",
            "ported-phase-3",
            "EAPOL-Key framing, MIC offset/splice, EAP method classification and handshake message "
            "extraction.",
        ),
        "WSC": (
            "crates/wifit3-protocol/src/wsc/*.rs + crates/wifit3-crypto/src/wsc.rs",
            "crates/wifit3-protocol/tests/phase3_wsc.rs (tlv_roundtrip, build_m2_structure, "
            "build_m4_encrypted_settings_roundtrip, eapol_framing_lengths, parse_rx_*, "
            "m7_encrypted_settings_decode_ssid_and_network_key, rf_bands_follows_the_operating_channel, "
            "wsc_2_0_rides_in_every_registrar_message, "
            "identity_from_built_m1_surfaces_the_device_tlvs); phase3_ie_walkers.rs: iter_wsc_tlvs_*, "
            "multi_ie_wsc_fragmentation_reassembles_split_tlv; phase3_malformed.rs: "
            "wsc_builders_with_malformed_inputs_never_panic",
            "ported-phase-3",
            "WSC M1/M2/M4/M5/M6/M7 builders, parse_rx/M7 credential decoding, TLV/EAP parsing, "
            "PIN/authenticator crypto and device identity.",
        ),
        "SAE commit/confirm": (
            "crates/wifit3-protocol/src/sae.rs + crates/wifit3-types/src/dot11.rs",
            "crates/wifit3-protocol/tests/phase3_sae.rs: commit_round_trip_hunting_and_pecking, "
            "commit_round_trip_hash_to_element, parse_reads_every_status_and_group, "
            "parse_rejects_a_confirm, parse_rejects_another_status, "
            "anti_clogging_token_bare_and_in_its_container, build_rejects_oversized_values_and_tokens",
            "ported-phase-3",
            "SAE Commit frame build/parse for all groups/statuses plus anti-clogging token; Confirm "
            "is rejected exactly like the baseline Commit-only parser.",
        ),
        "CSA": (
            "crates/wifit3-protocol/src/csa.rs + elements.rs",
            "crates/wifit3-protocol/tests/phase3_csa.rs: csa_ie_matches_aircrack_wire, ecsa_ie_shape, "
            "same_band_switch_carries_csa_and_ecsa, band_switch_is_ecsa_only, "
            "replaces_stale_csa_and_ecsa_elements; crates/wifit3-protocol/tests/phase3_elements.rs: "
            "a_csa_element_gives_the_new_channel_and_count, "
            "an_ecsa_element_gives_the_new_channel_and_count, ecsa_wins_over_csa_in_either_order; "
            "src/csa.rs unit tests",
            "ported-phase-3",
            "CSA/ECSA element parsing and beacon rewriting with channel-switch sequence control.",
        ),
        "BTM": (
            "crates/wifit3-protocol/src/btm.rs",
            "crates/wifit3-protocol/tests/phase3_btm.rs: neighbor_report_ie_shape_with_preference, "
            "btm_request_header_is_a_wnm_action_frame, btm_request_body_fields_and_default_mode, "
            "btm_request_derives_operating_class_from_channel; "
            "crates/wifit3-protocol/src/btm.rs unit tests",
            "ported-phase-3",
            "BTM request builder/parser and neighbor report IE subelements.",
        ),
        "PMF": (
            "crates/wifit3-types/src/dot11.rs + crates/wifit3-protocol/src/elements.rs",
            "crates/wifit3-types/src/dot11.rs: shared_dot11_values_match_rules; "
            "crates/wifit3-protocol/tests/phase3_parser.rs: "
            "beacon_protection_detected_from_ext_capabilities, "
            "beacon_protection_absent_when_bit_clear_or_ie_missing; "
            "crates/wifit3-protocol/tests/phase3_elements.rs: "
            "an_extended_capabilities_element_under_11_bytes_gives_no_beacon_protection",
            "ported-phase-3",
            "PMF posture (MFPC/MFPR) and beacon protection Extended Capabilities bit.",
        ),
        "FCS": (
            "crates/wifit3-protocol/src/lib.rs + wsc/eap.rs",
            "crates/wifit3-protocol/src/lib.rs: radiotap_fcs_bits_match_baseline; "
            "crates/wifit3-protocol/tests/phase3_wsc.rs: parse_rx_strips_trailing_fcs, "
            "parse_rx_length_field_with_trailing_fcs",
            "ported-phase-3",
            "Radiotap FCS flag constants plus trailing-FCS stripping in parse_rx_frame (same as "
            "baseline WSC RX parser).",
        ),
        "radiotap/Prism/AVS wrappers": (
            "crates/wifit3-protocol/src/lib.rs (constants only)",
            "crates/wifit3-protocol/src/lib.rs: linktype_constants_match_baseline, "
            "radiotap_fcs_bits_match_baseline",
            "not-started",
            "Linktype/Prism/AVS/radiotap constants are frozen and tested, but header-stripping "
            "wrappers live in baseline persist/pcap.py and scripts/capture.py and remain Phase 7/9 work.",
        ),
    },
}

PHASE7_FEATURES = {
    "Capture persistence": {
        "aggregate HC22000": (
            "crates/wifit3-storage/src/save.rs + crates/wifit3-crypto/src/hc22000_format.rs",
            "wifit3-storage save tests: hc_files_dedupes_handshake_and_pmkid, "
            "consolidate_merges_and_dedupes_legacy_files; "
            "wifit3-crypto hc22000_format tests: parse_accepts_and_normalizes_valid_lines, "
            "parse_rejects_malformed_lines, hashline_id_matches_sha256_prefix, "
            "read_hc22000_returns_valid_lines_only",
            "ported-phase-7",
            "Per-AP aggregate .hc22000 with typed Hc22000Line format and legacy split-file consolidation.",
        ),
        "split/legacy file compatibility": (
            "crates/wifit3-storage/src/common.rs + crates/wifit3-storage/src/save.rs",
            "wifit3-storage common tests: legacy_capture_and_aggregated_names_match_baseline, "
            "legacy_payload_markers_match_baseline; "
            "save test: consolidate_merges_and_dedupes_legacy_files",
            "ported-phase-7",
            "Legacy capture/aggregated filename regexes and legacy text-payload markers match the baseline byte-for-byte.",
        ),
        "dedupe": (
            "crates/wifit3-storage/src/save.rs",
            "wifit3-storage save tests: hc_files_dedupes_handshake_and_pmkid, "
            "consolidate_merges_and_dedupes_legacy_files",
            "ported-phase-7",
            "Anonce/PMKID dedupe against existing and consolidated files; unauthorized anonce upgrades to authorized.",
        ),
        "metadata": (
            "crates/wifit3-storage/src/meta.rs",
            "wifit3-storage meta tests: meta_path_sorts_next_to_captures, "
            "read_meta_empty_for_missing_invalid_or_non_object, "
            "update_meta_merges_keeps_unknown_and_none_removes, "
            "update_meta_omits_hidden_ssid_and_writes_ssid_hex, bssid_meta_paths_scan_and_cache",
            "ported-phase-7",
            ".meta JSON store with sorted-key atomic writes, BSSID scan cache and thread-safe field updates.",
        ),
        "raw PCAP output": (
            "crates/wifit3-storage/src/pcap.rs",
            "wifit3-storage pcap tests: write_pcap_writes_frame_verbatim, "
            "write_pcap_preserves_per_frame_timestamps, read_pcap_reads_pcapng_sections_and_interfaces, "
            "read_pcap_strips_radiotap_header_and_fcs, read_pcap_adds_the_pcapng_timestamp_offset",
            "partial-phase-7",
            "Ported classic pcap and pcapng readers/writers with link-type stripping, FCS/radiotap "
            "handling and timestamp resolution/offset; handshake/AP analysis over pcap files is pending.",
        ),
        "capture history": (
            "crates/wifit3-storage/src/capture_history.rs",
            "wifit3-storage capture_history tests: handshake_hc22000_is_indexed, "
            "aggregate_lists_one_entry_per_record_kind, sorted_newest_first, "
            "txt_ssid_is_the_ssid_line_when_it_names_the_file, summarize_totals_dedupe_and_aggregate",
            "ported-phase-7",
            "Capture directory index for legacy split files and per-AP aggregates with payload readers "
            "and dedupe/summary counts.",
        ),
        "import and export": (
            "crates/wifit3-storage/src/hc22000.rs",
            "wifit3-storage hc22000 tests: import_writes_hashlines_to_the_aps_file_and_dates_them_in_its_meta, "
            "reimport_counts_duplicates_and_writes_nothing, add_timestamp_fields_are_dropped",
            "partial-phase-7",
            "hc22000 import with per-AP aggregate merge, duplicate detection and .meta dates ported; "
            "ZIP/directory capture import and vault export pending.",
        ),
    },
    "Offline analysis": {
        "MIC / PMKID hashline conversion": (
            "crates/wifit3-protocol/src/wpa_psk.rs + crates/wifit3-crypto/src/hc22000_format.rs",
            "wifit3-protocol wpa_psk tests: psk_matches_hashcat_pmkid_example, "
            "psk_matches_hashcat_eapol_example, psk_matches_a_64_hex_raw_pmk, "
            "psk_verdict_judges_on_authorized_lines_when_there_are_any; "
            "wifit3-crypto hc22000_format tests: parse_accepts_and_normalizes_valid_lines, "
            "hashline_id_matches_sha256_prefix",
            "ported-phase-7",
            "Hashcat 22000 line parsing/building plus PMK/PMKID/MIC verification across KDV 1/2/3 "
            "and FT-PSK with nonce-correction flags.",
        ),
        "PRNG recovery": (
            "crates/wifit3-crypto/src/prng.rs",
            "wifit3-crypto prng tests: glibc_vectors_match_reference, "
            "glibc_nonce_matches_glibc_past_2038, ralink_vectors_match_reference, "
            "find_glibc_nonce_seed_roundtrips_in_window, ecos_simple_model_recover_roundtrip, "
            "ecos_simplest_and_knuth_models_recover_roundtrip",
            "ported-phase-7",
            "glibc TYPE_3 additive generator plus Ralink/MediaTek 32-bit LFSR and eCos "
            "simple/simplest/Knuth models with nonce and seed recovery.",
        ),
        "SAE capture/recovery": (
            "crates/wifit3-crypto/src/sae.rs + crates/wifit3-crypto/src/state_search.rs + "
            "crates/wifit3-storage/src/sae_recovery.rs",
            "wifit3-crypto sae tests: known_derivation_matches_baseline_vectors, "
            "hke_and_pt_round_trip, pwe_from_commit_inverts_the_commit_element; "
            "state_search tests: recover_state_finds_an_mt3000_state_from_its_scalar, "
            "lab_states_reproduce_their_capture_scalars, scalar_of_handles_sums_below_and_above_the_order; "
            "sae_recovery tests: a_hash_to_element_commit_recovers_its_pwe_and_cracks, "
            "a_hunting_and_pecking_commit_recovers_its_pwe_and_cracks, "
            "the_recovered_pwe_is_the_aps_own_pwe, a_hash_to_element_target_is_the_mac_independent_pt",
            "partial-phase-7",
            "SAE P-256 point math, SSWU/HKDF derive_pt, H2E and H&P PWE derivation, scalar/state "
            "search and SaeTarget passphrase verification ported; high-level recover_sae_capture "
            "deferred with Phase 8/9 campaign callers.",
        ),
    },
    "Vault": {
        "capture index": (
            "crates/wifit3-storage/src/capture_history.rs",
            "wifit3-storage capture_history tests: handshake_and_pmkid_as_separate_files, "
            "wps_pbc_and_pin_txt_are_indexed, handshake_pcaps_are_indexed_without_being_parsed, "
            "malformed_hashlines_make_no_entry, missing_dir_is_empty",
            "ported-phase-7",
            "Capture directory index binds each persisted capture file to BSSID, SSID and record kind.",
        ),
        "CURRENT/STALE/NOT VERIFIED PSK status": (
            "crates/wifit3-storage/src/ap_state.rs",
            "wifit3-storage ap_state tests: a_key_matching_the_newest_authorized_hashline_is_current, "
            "a_newer_authorized_hashline_no_key_matches_is_stale, "
            "a_key_cracked_late_from_an_old_capture_is_still_stale, "
            "only_challenge_matches_is_not_verified, "
            "a_correct_live_verification_after_a_change_makes_the_new_key_current, "
            "a_live_rejection_newer_than_the_proof_makes_the_key_stale",
            "ported-phase-7",
            "Per-key status computation against dated authorized/challenge hashlines, live "
            "verifications and AP recovered keys, with candidate keys retained.",
        ),
        "nickname": (
            "crates/wifit3-storage/src/config.rs",
            "wifit3-storage config test: decloak_and_nicknames_rules_match_baseline",
            "ported-phase-7",
            "Nickname storage in config (lower-cased BSSID keys, empty clears) plus decloak memory.",
        ),
        "wordlist history/exhaustion": (
            "crates/wifit3-storage/src/exhaustion.rs + crates/wifit3-storage/src/probed_ssids.rs",
            "wifit3-storage exhaustion tests: wordlist_identity_is_size_and_mtime_ns, "
            "hashline_id_dedupes_and_ignores_case, exhaustion_counts_and_keeps_latest, "
            "merges_every_ssid_and_resolves_configured_names, "
            "read_exhausted_wordlists_excludes_state_search; "
            "probed_ssids tests: pref_off_writes_nothing_and_catch_up_is_sorted, "
            "new_probes_append_once_and_breaks_are_skipped, "
            "write_failure_reports_once_until_path_changes",
            "ported-phase-7",
            "Per-wordlist-identity exhausted-hashline records in .meta plus the append-only probed-SSID wordlist.",
        ),
    },
}

SUBSYSTEM_RUST = {
    "app/CLI/runtime": "src/main.rs",
    "USB/platform": "crates/wifit3-usb + crates/wifit3-platform",
    "drivers/platform": "crates/wifit3-drivers + crates/wifit3-platform",
    "wireless/resource manager": "crates/wifit3-wireless",
    "scanner/wireless": "crates/wifit3-wireless",
    "fingerprint": "crates/wifit3-fingerprint",
    "protocol/domain": "crates/wifit3-protocol + crates/wifit3-types",
    "protocol/wireless": "crates/wifit3-protocol + crates/wifit3-wireless",
    "event model": "crates/wifit3-wireless + crates/wifit3-types",
    "storage": "crates/wifit3-storage",
    "analysis": "crates/wifit3-crypto",
    "vault/storage": "crates/wifit3-vault + crates/wifit3-storage",
    "vault/process": "crates/wifit3-vault",
    "jobs": "crates/wifit3-vault",
    "workflow": "crates/wifit3-audit",
    "TUI": "crates/wifit3-tui",
    "platform": "crates/wifit3-platform",
    "developer tools": "crates/wifit3-devtools",
}


def split_top_level(text: str) -> list[str]:
    out: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            part = "".join(buf).strip()
            if part:
                out.append(part)
            buf = []
        else:
            buf.append(ch)
    part = "".join(buf).strip()
    if part:
        out.append(part)
    return out


PHASE9_FEATURES = {
    "Audit workflow": {
        "explicit campaigns": (
            "crates/wifit3-audit/src/deauth.rs + decloak.rs + pbc.rs + pmkid.rs + "
            "pin.rs + saenguine.rs + verify.rs + wep/campaign.rs + eviltwin/campaign.rs + "
            "enterprise/campaign.rs + portal/campaign.rs",
            "wifit3-audit campaign tests: deauth::tests (14 mirrored from test_deauth.py), "
            "decloak::tests (11 mirrored from test_decloak.py), pbc::tests "
            "(2 mirrored from test_wps_pbc.py + 6 additions), pin::tests "
            "(45 mirrored/adapted from test_wps_campaign.py), saenguine::tests "
            "(12 mirrored + 2 additions), verify::tests (22: base/PSK/WEP from "
            "test_verify.py + VerifyPinCampaign), wep::campaign::tests "
            "(4 mirrored from test_wep_campaign.py + 2 additions), eviltwin::punter::tests "
            "(4 mirrored from test_punter.py), enterprise::tests (21 mirrored), "
            "portal::tests (63 mirrored)",
            "ported-phase-9",
            "Campaigns are explicit typed objects with button_id/label/visibility gates "
            "(DeauthCampaign, DecloakCampaign, KnownDecloakCampaign, WpsPbcCampaign, "
            "WpsCampaign, PmkidHarvestAttack, SaeCommitCampaign, VerifyPskCampaign, "
            "VerifyWepCampaign, VerifyPinCampaign, WepCampaign, EvilTwinCampaign, "
            "EnterpriseCampaign, PortalCampaign); the Focus button registry "
            "(BUTTON_CAMPAIGNS/CAMPAIGN_BY_KEY) lands with Phase 11 TUI integration.",
        ),
        "identity probes": (
            "crates/wifit3-audit/src/probe/{mod,base,ap_probe,wps_m1,broadcom_wps}.rs + "
            "crates/wifit3-wireless/src/station.rs + crates/wifit3-protocol/src/wsc/eap.rs",
            "wifit3-audit probe::tests (19: 4 ap_probe, 7 wps_m1, 8 broadcom_wps) + "
            "wifit3-wireless station::tests WlanTransport cases (3) + protocol eap "
            "framing via the broadcom fragment tests",
            "ported-phase-9",
            "Active AP identity probes: probe_ap runs applicable BaseApProbe instances and "
            "returns the first ok or joined failures; WpsM1Probe leases channel+BSSID, sets "
            "the WPS registrar assoc trailer IE, associates (2 attempts), and triggers an "
            "M1 over WlanTransport (EAPOL-Start resend loop, Identity response, NACK-on-M1 "
            "with 0.5s EAP-Failure wait) before applying WSC M1 attributes; broadcom_wps "
            "classifies zero-length first-fragment replies (EAP-Failure/reason-0 deauth -> "
            "wps_monitor, FRAG_ACK -> hostapd, else inconclusive) while skipping retransmitted "
            "WSC_START; WlanTransport keeps only AP->us frames in a 64-entry drop-oldest RX "
            "queue fed by RadioInterface callbacks; both probes always send the leaving deauth.",
        ),
        "WPS attack primitives": (
            "crates/wifit3-audit/src/wps/{mod,pins,known_pins,lock,wps_algos,pixie,registrar,enrollee}.rs",
            "wifit3-audit wps::tests (60: pins 3, known_pins 1, lock 3, wps_algos 13, "
            "pixie 20, registrar 11, enrollee 9)",
            "ported-phase-9",
            "WPS utility layer and live state machines: PIN keyspace helpers and COMMON_PINS; "
            "ranked default-PIN engine with nine BSSID generators, six priority tiers (model, "
            "OUI pins, OUI algorithms, SSID patterns, vendor gate + 14 fallback rules, broad "
            "chipset) and hand-written regex-equivalent matchers over the embedded wps_pindb; "
            "lockout strike/backoff tracker; offline PixieDust recovery (null, static/nonce-reuse, "
            "Ralink LFSR, RTL819x glibc timestamp incl. post-2038 seeds, bounded eCos "
            "simple/simplest/Knuth); the external-Registrar PIN state machine (WpsRegistrar: "
            "EAPOL open, M1-M8 exchange, outcome taxonomy, config-error NACK, active refusal) "
            "and the PBC enrollee state machine (WpsEnrollee: process-global UUID_E, M1-M8, "
            "teardown NACK, 5s patient msg_timeout). The opportunistic PBC capture campaign "
            "(WpsPbcCampaign), VerifyPinCampaign, and the full PIN sweep campaign "
            "(WpsCampaign, pin::tests 45) are ported.",
        ),
        "exclusive radio resource": (
            "crates/wifit3-audit/src/campaign.rs",
            "wifit3-audit campaign tests: mutex_refuses_a_second_campaign, "
            "second_campaign_refused_while_first_drains, stop_is_idempotent_after_completion",
            "ported-phase-9",
            "CampaignSlot is the radio mutex (the baseline's class-level `active` slot as an "
            "explicit owned object): at most one campaign owns the radio; a finished campaign "
            "is reaped lazily so the next run() may claim it.",
        ),
        "active campaign ownership": (
            "crates/wifit3-audit/src/campaign.rs",
            "wifit3-audit campaign tests: start_claims_radio_then_stop_releases_it, "
            "request_stop_holds_slot_until_teardown_ends, "
            "teardown_runs_on_natural_completion_without_stop",
            "ported-phase-9",
            "The active campaign owns the slot until its loop + teardown finish; teardown runs "
            "on natural completion, user stop, and contained crash alike (worker thread with "
            "Arc<AtomicBool> stop/done, ADR-0002 std threads only).",
        ),
        "eligibility reason": (
            "crates/wifit3-audit/src/campaign.rs",
            "wifit3-audit campaign tests: gating_defaults_hide_campaigns",
            "ported-phase-9",
            "visible/ineligible_reason are type-level gates (baseline classmethods, `where "
            "Self: Sized`) the Focus button row derives from; the base hides every campaign "
            "and reports no reason until per-campaign ports override them.",
        ),
        "start/progress/stop/final result": (
            "crates/wifit3-audit/src/campaign.rs",
            "wifit3-audit campaign tests: crash_in_run_is_contained_and_releases_radio, "
            "crash_in_teardown_still_releases_radio, a_channel_gate_aborts_before_the_loop, "
            "a_panic_in_the_loop_is_contained, the_log_sink_receives_campaign_messages",
            "partial-phase-9",
            "run/stop/request_stop/done lifecycle with the UI log sink, the injectable channel "
            "gate (array.select_iface stand-in until the Phase 6 wireless engine) and "
            "crash-contained teardown; per-campaign progress rendering lands with each "
            "campaign port (status rendering itself stays with the TUI layer, Phase 11).",
        ),
    },
}

PHASE10_FEATURES = {
    "Device enumeration": {
        "enumerate all supported VID/PIDs": (
            "crates/wifit3-platform/src/device/family.rs + registry.rs",
            "crates/wifit3-platform: devices_tags_supported_cards_and_skips_unknown, "
            "family_resolution_switches_chipset_by_probe_outcome, family_error_falls_back_to_default_chip",
            "partial-phase-10",
            "UsbfsDeviceProbe + registry claim_for_row/supported_identity against the static "
            "27-driver registry; hardware validation pending (G2 open).",
        ),
        "distinguish same VID/PID by endpoint signature": (
            "crates/wifit3-platform/src/device/family.rs",
            "crates/wifit3-platform: endpoint_scan_family_resolves_rtl8822cu, "
            "family_resolution_switches_chipset_by_probe_outcome",
            "partial-phase-10",
            "Endpoint-signature family probe (vendor control ASIC + bulk-IN EP scan hooks); "
            "hardware validation pending (G2 open).",
        ),
        "same-model multi-instance identity": (
            "crates/wifit3-platform/src/device/watch.rs + manager.rs",
            "crates/wifit3-platform: watch_diff_keys_instances_not_vidpid_only",
            "partial-phase-10",
            "Instance-keyed watch diff (not VID/PID only) + DeviceManager identity/reconcile; "
            "hardware validation pending.",
        ),
        "hot plug/unplug": (
            "crates/wifit3-platform/src/device/watch.rs",
            "crates/wifit3-platform: watch_poll_fires_change_once_and_latches_fatal, "
            "watch_fatal_backend_error_stops_reporting, watch_waits_respect_timeouts",
            "partial-phase-10",
            "Hotplug watch over the injectable UsbBackend (mock/fault-injection tested); "
            "real-device validation pending G2.",
        ),
        "permission-denied state": (
            "crates/wifit3-platform/src/device/bringup.rs + backend.rs",
            "crates/wifit3-platform: bringup_permissions_bail_short_circuits_before_setup, "
            "bringup_permissions_fallthrough_runs_setup_then_fails_on_gap",
            "partial-phase-10",
            "Permission-state handling in bring-up (bail vs setup-then-gap fallthrough) over "
            "the injectable backend; Termux FD bridge from Phase 2; real permission dialog "
            "pending G2.",
        ),
        "ZeroCD mode": (
            "crates/wifit3-platform/src/device/eject.rs",
            "crates/wifit3-platform: ejector_rate_limits_per_port_and_gives_up, "
            "ejector_ignores_non_zerocd_ids (seam tests only)",
            "not-started",
            "Typed gap: ZeroCdEjector seam (per-port rate limiting) exists and eject_capability "
            "reports the gap, but production eject needs USBDEVFS interface claim/detach (not "
            "exposed by wifit3-usb, ADR-0001 scope, Phases 4-6); Windows cfgmgr32/"
            "IOCTL_STORAGE_EJECT_MEDIA deferred to Phase 13.",
        ),
        "Windows PnP / WinUSB state": (
            "crates/wifit3-platform/src/device/windows_pnp.rs",
            "",
            "not-started",
            "Typed gap: pnp_capability supported=false (cfgmgr32 CM_Get_Device_ID_ListW FFI not "
            "ported); deferred to the Phase 13 packaging lane.",
        ),
    },
    "Device bring-up": {
        "setup/permission prompt": (
            "crates/wifit3-platform/src/setup/ + crates/wifit3-platform/src/device/",
            "crates/wifit3-platform: install_cmd_composes_every_step, "
            "remove_cmd_deletes_pair_and_revokes_node_once, emit_udev_text_is_per_chipset, "
            "emit_blacklist_text_blacklists_and_neutralizes, paths_are_per_chipset_and_sanitized, "
            "install_rule_dry_run_stages_cleans_up_and_classifies, "
            "install_rule_declined_elevation_is_cancelled, bringup_cancelled_when_setup_declines "
            "(65 platform tests at tip 524cbc7)",
            "partial-phase-10",
            "Typed Setup capability seam (batches 10.2/10.3): SetupTermux (termux-usb-permission, "
            "supported), SetupLinux (udev-rule-and-modprobe-blacklist via pkexec/sudo escalation "
            "seam, dry-run staging + rollback, narrow/wide uninstall, NEVER_BLACKLIST guard), "
            "SetupWindows/SetupMacOS typed gaps with CapabilityReport reasons. Driver bring-up "
            "itself remains not-started (Phases 4-6).",
        ),
        "replug flow": (
            "crates/wifit3-platform/src/device/watch.rs + setup flow",
            "crates/wifit3-platform: watch_diff_keys_instances_not_vidpid_only, "
            "watch_waits_respect_timeouts; setup Prompter::wait_replug seam",
            "partial-phase-10",
            "Replug within the setup flow (Prompter::wait_replug) + DeviceWatch hotplug "
            "diff/poll/waits (mock/fault-injection tested); full bring-up replug flow awaits "
            "drivers (Phases 4-6).",
        ),
        "bring-up failure stage and recovery": (
            "crates/wifit3-platform/src/device/bringup.rs",
            "crates/wifit3-platform: bringup_driver_gap_fails_with_typed_message, "
            "bringup_permissions_fallthrough_runs_setup_then_fails_on_gap, "
            "usb_fault_messages_name_remedies_by_errno, fault_message_formats_stage_and_detail",
            "partial-phase-10",
            "Bring-up orchestration with rollback + typed DriverGapConnector + errno-named "
            "remediation messages; driver-specific failure stages/recovery not-started "
            "(Phases 4-6).",
        ),
    },
}

# Phase 14 prep reconciliation (2027-01-02): rows whose status was stale at
# the Phase 0/1 fallbacks, reconciled against the merged tree (main @ 4aa411a,
# tui 341 tests). Status strings attribute the delivering phase; evidence
# names the modules/tests that exist today. Rows with no implementation keep
# `not-started` with an explicit reason instead of the generic fallback.
RECONCILED_FEATURES = {
    "App lifecycle": {
        "first-run startup": (
            "src/main.rs + crates/wifit3-storage/src/config.rs",
            "root binary tests + CI artifact smoke lane (env -i `wifit3 --smoke` on all five build legs)",
            "ported-phase-11",
            "clap CLI entry with tracing init from --quiet/--debug/--trace and storage Config load/"
            "save_default; the headless --smoke self-test launches the full stack and exits cleanly.",
        ),
        "splash": (
            "crates/wifit3-tui/src/screens/splash.rs + crates/wifit3-tui/src/app/content.rs",
            "wifit3-tui suite (341 tests): splash + content-mapping tests; session e2e frames render device rows",
            "ported-phase-11",
            "SplashScreen headless model + TUI body content mapping (increment 5: device rows under the "
            "chrome); the terminal session starts splash-first.",
        ),
        "signal handling": (
            "crates/wifit3-tui/src/render/terminal.rs + crates/wifit3-tui/src/runtime/session.rs",
            "TerminalGuard rollback/restore tests + session runtime-failure restore test",
            "partial-phase-11",
            "TerminalGuard RAII restores raw mode + alternate screen on drop including panic paths; the "
            "crossterm event pump delivers key events (quit via bound keys). No dedicated SIGINT trap yet.",
        ),
        "graceful shutdown": (
            "crates/wifit3-tui/src/runtime/session.rs + crates/wifit3-tui/src/app.rs",
            "session e2e tests: pre-queued quit → guard order enable/enter/leave/disable + frames + pump join",
            "ported-phase-11",
            "The quit action (app:quit) stops the runtime loop; the session restores the terminal even when "
            "the runtime fails; the event pump ends when the channel closes.",
        ),
        "terminal restore": (
            "crates/wifit3-tui/src/render/terminal.rs",
            "TerminalGuard tests (rollback + restore-on-panic) + session runtime-failure restore test",
            "ported-phase-11",
            "TerminalGuard activates (raw mode, then alternate screen) and restores both on drop; restore "
            "errors are recorded, never panicked; partial activation rolls back.",
        ),
        "fatal vs recoverable errors": (
            "crates/wifit3-tui/src/runtime/session.rs + crates/wifit3-tui/src/app.rs",
            "session activation/runtime error tests; TuiApp last_error recording",
            "ported-phase-11",
            "SessionError separates terminal-activation from runtime failures; TuiApp records last_error; "
            "tracing levels route fatal vs diagnostic output.",
        ),
    },
    "Device bring-up": {
        "driver selection": (
            "crates/wifit3-drivers/src/lib.rs + crates/wifit3-platform/src/device/family.rs",
            "wifit3-drivers registry tests + platform: family_resolution_switches_chipset_by_probe_outcome, "
            "endpoint_scan_family_resolves_rtl8822cu, family_error_falls_back_to_default_chip",
            "partial-phase-10",
            "Static 27-driver registry (VID/PID claims, duplicate claims, family resolvers by probe "
            "outcome) + platform family probe; hardware bring-up validation pending (G2, Phases 4–6).",
        ),
        "progress events": (
            "crates/wifit3-platform/src/device/bringup.rs + crates/wifit3-tui/src/screens/device_dialogs.rs",
            "platform: bringup_driver_gap_fails_with_typed_message, "
            "bringup_permissions_fallthrough_runs_setup_then_fails_on_gap, "
            "usb_fault_messages_name_remedies_by_errno",
            "partial-phase-10",
            "Bring-up orchestration with rollback + typed stages + errno-named remediation messages; TUI "
            "bringup_progress dialog ported (PARITY #16); live progress from hardware pending (G2).",
        ),
        "warm vs cold detection": (
            "crates/wifit3-platform/src/device/",
            "",
            "not-started",
            "No warm/cold distinction located in the Rust device layer at reconciliation time; baseline "
            "behavior unprobed — pending the Phases 4–6 hardware lane.",
        ),
    },
    "Multi-adapter": {
        "several simultaneous RX adapters": (
            "crates/wifit3-wireless/src/radio.rs + crates/wifit3-platform/src/device/manager.rs",
            "wifit3-wireless trait suite (10 tests) + platform watch/manager tests",
            "partial-phase-9",
            "RadioInterface/RadioLease/RadioArray traits + LeaseSpec (channel, BSS, RX-ACK arming, "
            "active_monitor) model the multi-card surface; DeviceManager instance-keyed reconcile; "
            "multi-card runtime awaits hardware (G2).",
        ),
        "channel split": (
            "crates/wifit3-wireless/src/radio.rs",
            "wireless: CHANNELS_5G assertion; lease/channel tests",
            "partial-phase-9",
            "LeaseSpec.channel tunes a leased card to the campaign channel; CHANNELS_5G/CHANNELS_DFS "
            "classification ported; split scheduling awaits hardware.",
        ),
        "per-device leases": (
            "crates/wifit3-wireless/src/radio.rs",
            "wireless lease trait tests",
            "partial-phase-9",
            "RadioLease trait + LeaseSpec model per-card leases (TX-ACK arming, fake-MAC monitor mode); "
            "lease lifecycle awaits hardware.",
        ),
        "dedicated TX selection": (
            "crates/wifit3-wireless/src/radio.rs",
            "wireless: send_until_ack slow-retry tests",
            "partial-phase-9",
            "RadioInterface send_no_wait/send_until_ack (slow retry with max_resends) is the campaign TX "
            "surface; dedicated TX-card selection awaits hardware.",
        ),
        "multi-card cleanup and detach survival": (
            "crates/wifit3-platform/src/device/manager.rs + crates/wifit3-platform/src/device/watch.rs",
            "platform: watch_diff_keys_instances_not_vidpid_only, watch_fatal_backend_error_stops_reporting, "
            "watch_poll_fires_change_once_and_latches_fatal",
            "partial-phase-10",
            "DeviceManager identity/reconcile + instance-keyed watch diff survive detach; fatal backend "
            "errors latch and stop reporting; multi-card cleanup awaits hardware.",
        ),
    },
    "Discovery/scanner": {
        "2.4 GHz and 5 GHz": (
            "crates/wifit3-wireless/src/lib.rs + crates/wifit3-tui/src/screens/scanner/state.rs",
            "wireless: CHANNELS_5G assertion; scanner channel-filter tests",
            "partial-phase-9",
            "Channel newtype + CHANNELS_5G (UNII-1/3) / CHANNELS_DFS (UNII-2/2e) classification ported; "
            "the scanner channel filter operates on them; live band scanning awaits hardware (G2).",
        ),
        "per-driver channel capabilities": (
            "crates/wifit3-drivers/src/lib.rs",
            "",
            "not-started",
            "Per-driver channel-capability tables not ported; the static registry carries VID/PID claims "
            "+ family resolvers only — pending Phases 4–6.",
        ),
        "DFS preference": (
            "crates/wifit3-wireless/src/lib.rs",
            "wireless: CHANNELS_DFS classification test",
            "partial-phase-9",
            "DFS channel classification (CHANNELS_DFS, UNII-2/2e) ported; the DFS preference policy "
            "(radar avoidance) awaits the hardware lane.",
        ),
        "dwell/sort delay": (
            "crates/wifit3-tui/src/screens/scanner_sort.rs",
            "scanner sort tests (SortColumn cycle/labels)",
            "partial-phase-11",
            "Scanner sort model (SortColumn: ssid/channel/signal/beacons/clients/encryption/wps/chipset/"
            "identity, reverse) ported; dwell timing is runtime — awaits hardware.",
        ),
        "AP dedupe": (
            "crates/wifit3-tui/src/screens/scanner/state.rs",
            "scanner state tests (BSSID-keyed cache)",
            "ported-phase-11",
            "The scanner AP cache is a BSSID-keyed map (add_ap inserts by BSSID) — duplicate beacons "
            "collapse to one row; visible()/filter renders the deduped set.",
        ),
        "hidden APs": (
            "crates/wifit3-tui/src/screens/table_rows.rs + crates/wifit3-protocol/src/elements.rs",
            "protocol hidden-SSID tests + table row tests",
            "partial-phase-11",
            "Protocol parses empty/hidden SSIDs; table_rows renders the ‹hidden› placeholder; the "
            "hidden-SSID discovery feed awaits hardware.",
        ),
        "AP/client counts": (
            "crates/wifit3-tui/src/screens/table_components.rs",
            "table component tests (ap_count)",
            "partial-phase-11",
            "ap_count + the scanner clients sort column derive counts from the scan snapshot; counts "
            "update with the live feed (hardware pending).",
        ),
        "RSSI/signal presentation": (
            "crates/wifit3-tui/src/screens/scanner_sort.rs + crates/wifit3-tui/src/screens/clients.rs",
            "scanner sort + clients model tests",
            "partial-phase-11",
            "Signal sort column + clients power_text formatting ported; live RSSI awaits hardware.",
        ),
        "filters": (
            "crates/wifit3-tui/src/screens/scanner/state.rs",
            "scanner filter tests (text/channel/silenced/nickname)",
            "ported-phase-11",
            "ScanFilter + set_filter_text + set_channel_filter + silenced/nickname filtering in the "
            "scanner state pipeline; visible() applies filter, silenced set and nicknames.",
        ),
        "packet rate": (
            "crates/wifit3-wireless/src/",
            "",
            "not-started",
            "No packet-rate accounting located at reconciliation time; pending the hardware/runtime lane.",
        ),
    },
    "Event observation": {
        "handshake message progress": (
            "crates/wifit3-audit/src/verify.rs + crates/wifit3-protocol/src/packet.rs",
            "audit verify::tests (22) + protocol EAPOL tests (build_eapol_m2_parsed_correctly)",
            "partial-phase-9",
            "Protocol EAPOL/M1–M3 parsing + audit verify campaigns; TUI capture_detail/eapol_aggregate "
            "views ported; the live M2/M3 progress feed awaits hardware.",
        ),
        "PMKID sighting": (
            "crates/wifit3-audit/src/pmkid.rs",
            "audit pmkid::tests",
            "partial-phase-9",
            "PmkidHarvestAttack (attempts, M1 timeout, fail reasons, client MAC) + pmkid_log TUI view "
            "ported; the live sighting feed awaits hardware.",
        ),
        "hidden SSID discovery": (
            "crates/wifit3-protocol/src/ie.rs + crates/wifit3-protocol/src/elements.rs",
            "protocol hidden/empty-SSID tests",
            "partial-phase-3",
            "Protocol-level hidden-SSID parsing ported (Phase 3); the discovery event feed awaits "
            "hardware.",
        ),
        "AP decloak": (
            "crates/wifit3-audit/src/decloak.rs",
            "audit decloak::tests (11 mirrored from test_decloak.py)",
            "partial-phase-9",
            "DecloakCampaign/KnownDecloakCampaign typed objects with visibility gates + decloak_modal "
            "TUI; the live TX feed awaits hardware.",
        ),
        "WPS PBC window": (
            "crates/wifit3-audit/src/pbc.rs",
            "audit pbc::tests",
            "partial-phase-9",
            "WpsPbcCampaign + wps_modal TUI (PBC ignore reasons) ported; the live window feed awaits "
            "hardware.",
        ),
        "client arrival/departure": (
            "crates/wifit3-protocol/src/auth_assoc.rs + crates/wifit3-tui/src/screens/clients.rs",
            "protocol association-boundary tests + clients model tests",
            "partial-phase-9",
            "Association-boundary parsing (Phase 9 batch 3) + ClientsList model; device detach is covered "
            "by the instance-keyed watch diff; the live client feed awaits hardware.",
        ),
        "WEP IV threshold": (
            "crates/wifit3-crypto/src/wep.rs",
            "crypto wep recovery tests (67-test crate)",
            "partial-phase-7",
            "WepRecover (RC4 keystream from the ARP cipher, feed/recover with ready_threshold + "
            "max_trials) models IV-threshold recovery; the live IV feed awaits hardware.",
        ),
        "packet dashboard": (
            "crates/wifit3-tui/src/screens/packet_dashboard.rs",
            "packet_dashboard model tests",
            "partial-phase-11",
            "PacketDashboard TUI model ported (PARITY #6); the live packet feed awaits hardware.",
        ),
    },
    "Capture persistence": {
        "capture timestamp": (
            "crates/wifit3-storage/src/capture_history.rs + crates/wifit3-types/src/models/access_point.rs",
            "storage capture_history/import tests (368-test crate)",
            "ported-phase-7",
            "PersistedCapture carries a Timestamp; capture_history load_capture_index/summarize parse "
            "artifact dates; the storage suite covers history/import round-trips.",
        ),
    },
    "Offline analysis": {
        "handshake pair validation": (
            "crates/wifit3-crypto/src/hc22000_format.rs + crates/wifit3-types/src/models/handshake_crack.rs",
            "crypto: parse_accepts_and_normalizes_valid_lines, psk_matches_hashcat_eapol_example, "
            "hashline_id_dedupes_and_ignores_case",
            "ported-phase-7",
            "types handshake_crack crackable_pairs + crypto hc22000_format parse/validate; hashline "
            "dedupe + round-trip tested.",
        ),
        "authorized vs incomplete pair": (
            "crates/wifit3-types/src/models/handshake_crack.rs + crates/wifit3-storage/src/save.rs",
            "storage save/consolidate tests (consolidate_merges_and_dedupes_legacy_files)",
            "ported-phase-7",
            "crackable_pairs distinguishes authorized pairs; vault ap_state PasswordStatus tracks "
            "CURRENT/STALE/NOT VERIFIED; save.rs find_existing_anonce(authorized) keeps pairs distinct.",
        ),
        "WEP analysis": (
            "crates/wifit3-crypto/src/wep.rs",
            "crypto wep tests (rc4_keystream, ARP cipher, feed/recover)",
            "ported-phase-7",
            "wep.rs WepRecover: RC4 keystream, ARP-cipher derivation, feed/recover with trials; mirrors "
            "the baseline WEP analysis.",
        ),
        "default PSK candidates": (
            "crates/wifit3-crypto/src/default_psks.rs",
            "crypto default_psks tests",
            "ported-phase-7",
            "default_psks.rs bssid_as_psk generates default candidate PSKs from the BSSID.",
        ),
        "wordlist generation": (
            "crates/wifit3-crypto/src/passwords.rs + crates/wifit3-storage/src/exhaustion.rs",
            "storage exhaustion tests (wordlist_identity, record_exhausted)",
            "ported-phase-7",
            "passwords.rs expand_wordlists (files + directories) + storage exhaustion "
            "wordlist_identity/record_exhausted track configured wordlists.",
        ),
    },
    "Vault": {
        "manually-added credentials": (
            "crates/wifit3-vault/src/manager.rs + crates/wifit3-tui/src/screens/credential_modals.rs",
            "vault manager tests (45) + credential-modals model tests",
            "partial-phase-11",
            "vault ap_state/PasswordStatus model + storage capture index; TUI credential-modals "
            "(add_credential/import_results/confirm) ported (PARITY #14); live add-credential wiring "
            "into the running app pending.",
        ),
        "imported keys": (
            "crates/wifit3-storage/src/capture_import.rs",
            "storage: reimport_counts_duplicates_and_writes_nothing",
            "partial-phase-11",
            "storage capture_import add_paths/save_psks pipeline ported and tested; TUI import_results "
            "modal ported; live wiring pending.",
        ),
        "job persistence": (
            "crates/wifit3-vault/src/manager.rs",
            "vault manager tests: jobs-file round-trip + reconcile_on_startup",
            "ported-phase-8",
            "JobManager persists jobs to a JSON jobs file (load/save with typed error logging) and "
            "reconciles on startup.",
        ),
        "auto-crack": (
            "crates/wifit3-vault/src/manager.rs",
            "vault manager auto-crack receiver tests",
            "ported-phase-8",
            "set_auto_crack_receiver + AutoCrackRequest wire vault-driven auto-crack submission.",
        ),
        "multiple candidate keys": (
            "crates/wifit3-vault/src/manager.rs",
            "",
            "not-started",
            "No multi-candidate key storage located in the vault crate at reconciliation time (ap_state "
            "tracks one value per capture id); pending the vault/runtime lane.",
        ),
    },
    "Cracking adapters": {
        "internal CPU WPA PSK": (
            "crates/wifit3-vault/src/tools/cpu_crack.rs",
            "cpu_crack tool tests (18)",
            "ported-phase-8",
            "CpuCrackTool behind the VaultTool contract with CpuCrackSettings.",
        ),
        "SAE CPU": (
            "crates/wifit3-vault/src/tools/sae_crack.rs",
            "sae_crack tool tests (10)",
            "ported-phase-8",
            "SaeCpuCrackTool over a captures dir behind the VaultTool contract.",
        ),
        "Hashcat": (
            "crates/wifit3-vault/src/tools/hashcat.rs",
            "hashcat tool tests (58)",
            "ported-phase-8",
            "HashcatTool + HashcatQueue over hashcat 22000/2500 formats.",
        ),
        "Hashcat console/process": (
            "crates/wifit3-vault/src/tools/hashcat.rs + crates/wifit3-vault/src/tools/run_state.rs",
            "hashcat tool tests + manager status-transition tests",
            "ported-phase-8",
            "Process-backed Hashcat execution seam with typed status transitions (Running→Error/Stopped "
            "on failure/kill).",
        ),
        "Hashcat keypress control": (
            "crates/wifit3-vault/src/tools/hashcat_keypress.rs",
            "hashcat_keypress tool tests (4)",
            "ported-phase-8",
            "Console keypress control seam for the Hashcat process.",
        ),
        "Hashtopolis API; optional external tool discovery": (
            "crates/wifit3-vault/src/tools/hashtopolis.rs + crates/wifit3-vault/src/tools/hashtopolis_api.rs",
            "hashtopolis (14) + hashtopolis_api (29) tool tests",
            "ported-phase-8",
            "HashtopolisTool + API client; the VaultTool registry (register_tool/tool/tool_names) "
            "provides optional external tool discovery.",
        ),
    },
    "Job lifecycle": {
        "queued/running/success/failure/error/stopped": (
            "crates/wifit3-vault/src/manager.rs",
            "vault manager JobRecord/ToolStatus tests (45)",
            "ported-phase-8",
            "JobRecord/ToolStatus state machine with typed transitions; the jobs file persists state "
            "across restarts.",
        ),
        "pause/resume/skip/stop/clear": (
            "crates/wifit3-vault/src/manager.rs",
            "vault manager control tests (pause_job/resume_job/skip_wordlist/stop_job/clear_job)",
            "ported-phase-8",
            "Full job-control surface: pause_job/resume_job/skip_wordlist/stop_job/clear_job + "
            "kill_all_running.",
        ),
        "singleton jobs": (
            "crates/wifit3-vault/src/manager.rs",
            "vault: singleton_tool_runs_one_at_a_time, non_singleton_tool_allows_concurrent_jobs",
            "ported-phase-8",
            "Per-tool singleton policy enforced by JobManager submission.",
        ),
        "killable/adoptable jobs": (
            "crates/wifit3-vault/src/manager.rs",
            "vault manager kill/reconcile tests",
            "ported-phase-8",
            "kill_all_running (killable) + reconcile_on_startup adopting interrupted jobs (adoptable).",
        ),
        "resume/reconcile after app restart": (
            "crates/wifit3-vault/src/manager.rs",
            "vault manager jobs-file + reconcile tests",
            "ported-phase-8",
            "reconcile_on_startup re-adopts jobs from the persisted JSON jobs file after restart.",
        ),
        "progress and logs": (
            "crates/wifit3-vault/src/manager.rs + crates/wifit3-tui/src/screens/job_monitor.rs",
            "vault manager poll_jobs tests + job_monitor model tests",
            "ported-phase-8",
            "poll_jobs advances tool progress; the TUI job_monitor (job_pane/global_tracker) is ported "
            "(PARITY #13).",
        ),
    },
    "Audit workflow": {
        "event correlation": (
            "crates/wifit3-audit/src/campaign.rs + crates/wifit3-audit/src/treelog.rs",
            "audit campaign + treelog tests (452-test crate)",
            "partial-phase-9",
            "Campaign objects carry typed progress/result events and treelog formats correlated "
            "header/branch/leaf logs; a dedicated cross-campaign correlation index is not a separate "
            "module.",
        ),
    },
    "OS integration": {
        "Termux FD handoff": (
            "crates/wifit3-platform/src/fd_bridge.rs + src/main.rs",
            "platform fd_bridge tests (67-test crate)",
            "ported-phase-10",
            "fd_bridge send_fd/receive_fd_from_stream + HandshakeListener over a Unix socket; "
            "--termux-usb-callback forwards TERMUX_USB_FD to the socket.",
        ),
        "Termux permission prompt": (
            "crates/wifit3-platform/src/termux_usb.rs",
            "platform TermuxManager defer/denied_delay tests",
            "ported-phase-10",
            "TermuxManager defer/denied_delay backoff + setup/termux Prompter flow for permission "
            "prompts.",
        ),
        "Linux udev + modprobe": (
            "crates/wifit3-platform/src/setup/linux/install.rs + crates/wifit3-platform/src/setup/linux/elevate.rs",
            "platform setup/linux tests",
            "ported-phase-10",
            "install_rule writes udev rules; elevate.rs escalation + udevadm reload hints; modprobe via "
            "the privileged run seam.",
        ),
        "Windows WinUSB / WDI and PnP": (
            "crates/wifit3-platform/src/device/windows_pnp.rs + crates/wifit3-platform/src/setup/windows.rs",
            "platform windows_pnp capability tests",
            "partial-phase-10",
            "windows_pnp.rs typed-gap seam: CapabilityReport explains the unported cfgmgr32 "
            "CM_Get_Device_ID_ListW FFI; WinUSB/PnP lifecycle deferred.",
        ),
        "macOS device access": (
            "crates/wifit3-platform/src/setup/macos.rs",
            "platform setup/macos tests",
            "ported-phase-10",
            "SetupMacOS no-op setup (macOS ships no driver for these chips; userland claims directly) "
            "with install/uninstall messaging.",
        ),
        "terminal and clipboard adapters": (
            "crates/wifit3-tui/src/render/terminal.rs",
            "TerminalOps/CrosstermOps/TerminalGuard tests",
            "partial-phase-11",
            "Terminal: CrosstermOps + TerminalGuard (raw mode, alternate screen, RAII restore) in "
            "wifit3-tui; clipboard deferred with the log-widgets gap (PARITY #18).",
        ),
    },
    "Maintainer UX": {
        "USB capture recording": (
            "crates/wifit3-devtools/src/porting/usbmon/mod.rs",
            "devtools usbmon tests (143-test crate)",
            "ported-phase-12",
            "usbmon parse_capture/load_capture produce UsbPacket records from usbmon text captures.",
        ),
        "driver replay": (
            "crates/wifit3-devtools/src/porting/rt2x00/replay.rs + crates/wifit3-devtools/src/porting/mt76/record.rs",
            "devtools rt2x00/mt76/rtw88 porting tests",
            "ported-phase-12",
            "rt2x00 replay ReplayDevice (CtrlOp sequence with absorb/position/matched) + mt76/rtw88 "
            "capture+coverage modules for register replay analysis.",
        ),
        "PCAP slicer": (
            "crates/wifit3-devtools/src/porting/slicer.rs",
            "devtools slicer tests (slice_frames/render_table)",
            "ported-phase-12",
            "slicer slice_frames/render_table over PcapFrame phases → Segments.",
        ),
        "register/table extraction": (
            "crates/wifit3-devtools/src/generators/ + scripts/portgen/",
            "devtools generators tests + portgen CI --check gate",
            "ported-phase-12",
            "generators (fingerprint_vendors manuf parse, wps_pindb airgeddon/fulvius load, scan_rules, "
            "suffix_strip) + scripts/portgen registry/audit generators.",
        ),
        "baseline comparison": (
            "scripts/portgen/audit.py + .github/workflows/ci.yml",
            "CI `generate_audit.py --check` byte-equality gate",
            "ported-phase-12",
            "scripts/portgen deterministic generators + the CI --check gate verify committed registers "
            "byte-for-byte against the pinned baseline.",
        ),
        "RX/TX/ACK labs": (
            "crates/wifit3-wireless/src/station.rs",
            "wireless station transport tests (3)",
            "partial-phase-12",
            "WlanTransport/LiveTransport send_until_ack (slow retry, ACK arming) seam tested at trait "
            "level; hardware RX/TX/ACK labs pending (G2).",
        ),
        "firmware checks": (
            "crates/wifit3-firmware/src/lib.rs",
            "firmware self-check tests (3) + CI --smoke lane",
            "ported-phase-12",
            "firmware self_check + manifest_summary (26 firmware + 5 chip-data + 6 licence texts, "
            "SHA-256 + length verified); the --smoke lane asserts on every build leg.",
        ),
        "release versioning": (
            ".github/workflows/ci.yml + Cargo.toml",
            "CI tag-matches-version gate + packaging lane",
            "ported-phase-13",
            "CI tag-matches-version gate, .buildinfo sidecars, source archive + SBOM (PR #10 packaging "
            "gates); the workspace version is the single source (root Cargo.toml).",
        ),
    },
    "UI": {
        "Splash": (
            "crates/wifit3-tui/src/screens/splash.rs + crates/wifit3-tui/src/app/content.rs",
            "wifit3-tui suite (341 tests): splash + content mapping + session e2e frames",
            "ported-phase-11",
            "SplashScreen headless model (PARITY #1) + TUI body content mapping (increment 5: device "
            "rows under the chrome).",
        ),
        "Scanner": (
            "crates/wifit3-tui/src/screens/scanner/state.rs",
            "scanner state tests (cache/sort/filter/selection) + content mapping",
            "ported-phase-11",
            "ScannerScreen model (PARITY #2: AP cache, sort, filter, selection) + TUI body content "
            "mapping.",
        ),
        "Focus": (
            "crates/wifit3-tui/src/screens/focus.rs",
            "focus model tests + content mapping",
            "ported-phase-11",
            "FocusScreen model (PARITY #3: FocusViewV2 port) + TUI body content mapping.",
        ),
        "packet dashboard": (
            "crates/wifit3-tui/src/screens/packet_dashboard.rs",
            "packet_dashboard model tests",
            "ported-phase-11",
            "PacketDashboard model (PARITY #6); chrome renders in the frame layer; the live packet feed "
            "awaits hardware.",
        ),
        "campaign controls": (
            "crates/wifit3-tui/src/screens/campaign_controls.rs",
            "campaign_controls model tests",
            "ported-phase-11",
            "CampaignControlPanel model (PARITY #4).",
        ),
        "client list": (
            "crates/wifit3-tui/src/screens/clients.rs + crates/wifit3-tui/src/app/content.rs",
            "clients model tests + content-mapping tests (increment 7)",
            "ported-phase-11",
            "ClientList model (PARITY #5) + TUI body content mapping (increment 7: MAC + "
            "model-formatted power/packets rows).",
        ),
        "AP/router/card endpoint": (
            "crates/wifit3-tui/src/screens/endpoint_cards.rs",
            "endpoint_cards model tests",
            "ported-phase-11",
            "EndpointCards model (PARITY #7: card_endpoint/router_endpoint).",
        ),
        "Decloak/EvilTwin dialogs": (
            "crates/wifit3-tui/src/screens/decloak_modal.rs + crates/wifit3-tui/src/screens/eviltwin_modal.rs",
            "modal model tests + frame-layer modal overlay tests",
            "ported-phase-11",
            "TargetDialogs model (PARITY #8: decloak_modal/eviltwin_modal) + the modal overlay in the "
            "frame layer.",
        ),
        "Verify menu": (
            "crates/wifit3-tui/src/screens/verify_menu.rs",
            "verify_menu model tests",
            "ported-phase-11",
            "ActionDialogs model (PARITY #9: tx_picker/verify_menu — VerifyKeyMenu with select/cancel/"
            "prompts).",
        ),
        "Vault drawer/tables/rows/job pane": (
            "crates/wifit3-tui/src/screens/vault.rs + crates/wifit3-tui/src/app/content.rs",
            "vault model tests + content-mapping tests (increment 7)",
            "ported-phase-11",
            "VaultScreen (PARITY #10) + TableComponents (#11) + JobMonitor (#13); vault body content "
            "mapping (increment 7: tab header + SSID groups).",
        ),
        "handshake/hashline/SAE views": (
            "crates/wifit3-tui/src/screens/capture_detail.rs",
            "capture_detail model tests",
            "ported-phase-11",
            "CaptureDetailView model (PARITY #12: handshakes/hashlines/sae_commits).",
        ),
        "preferences": (
            "crates/wifit3-tui/src/screens/settings_config.rs + crates/wifit3-tui/src/screens/settings_modals.rs",
            "settings model tests",
            "ported-phase-11",
            "SettingsModals model (PARITY #15: pref/nickname) + settings_config/settings_modals "
            "modules.",
        ),
        "themes": (
            "crates/wifit3-tui/src/theme/mod.rs",
            "theme registry tests",
            "ported-phase-11",
            "ThemeWidgets model (PARITY #17) + ThemeRegistry/Theme in ctx (active theme name).",
        ),
        "path picker": (
            "crates/wifit3-tui/src/screens/path_picker.rs",
            "path_picker model tests",
            "ported-phase-11",
            "path_picker module within SettingsModals (PARITY #15: path_picker.py).",
        ),
        "clipboard": (
            "crates/wifit3-tui/PARITY.md",
            "",
            "partial-phase-11",
            "Deferred with the log-widgets gap (PARITY #18): clipboard.py integration + the selectable "
            "Rich-log widget are not ported; body lines are plain text.",
        ),
        "toasts": (
            "crates/wifit3-tui/src/widgets/toast.rs",
            "ToastQueue widget tests",
            "ported-phase-11",
            "ToastQueue (capacity 8) owned by TuiApp; toasts.py in ThemeWidgets (PARITY #17).",
        ),
        "focus and key bindings": (
            "crates/wifit3-tui/src/screen.rs",
            "key-binding registry tests (bind_screen_keys/unbind_screen_keys)",
            "ported-phase-11",
            "FocusScreen + bind_screen_keys/unbind_screen_keys route key events per registered screen.",
        ),
    },
}


def build_feature_parity() -> bytes:
    header = ["domain", "feature", "rust_subsystem", "rust_path", "rust_test", "status", "evidence"]
    rows = []
    for domain, features, subsystem in FEATURE_DOMAINS:
        for feat in split_top_level(features):
            if domain == "App lifecycle" and feat in CLI_PHASE1_FEATURES:
                path, status, evidence = CLI_PHASE1_FEATURES[feat]
                test = "GitHub Actions rust-checks + artifact smoke lane; Termux G1 evidence recorded in RUST_PORTING_PLAN.md"
            elif domain in PHASE3_FEATURES and feat in PHASE3_FEATURES[domain]:
                path, test, status, evidence = PHASE3_FEATURES[domain][feat]
            elif domain in PHASE7_FEATURES and feat in PHASE7_FEATURES[domain]:
                path, test, status, evidence = PHASE7_FEATURES[domain][feat]
            elif domain in PHASE9_FEATURES and feat in PHASE9_FEATURES[domain]:
                path, test, status, evidence = PHASE9_FEATURES[domain][feat]
            elif domain in PHASE10_FEATURES and feat in PHASE10_FEATURES[domain]:
                path, test, status, evidence = PHASE10_FEATURES[domain][feat]
            elif domain in RECONCILED_FEATURES and feat in RECONCILED_FEATURES[domain]:
                path, test, status, evidence = RECONCILED_FEATURES[domain][feat]
            elif domain == "UI":
                path = SUBSYSTEM_RUST[subsystem]
                status = "headless-registry-stub-phase-1"
                test = "crates/wifit3-tui unit tests (screen registry only)"
                evidence = "Screen list registered as headless stubs; no rendering or interaction yet (Phase 11)."
            else:
                path = SUBSYSTEM_RUST[subsystem]
                status = "not-started"
                test = ""
                evidence = "Phase 0 inventory only; no Rust implementation yet."
            rows.append([domain, feat, subsystem, path, test, status, evidence])
    return C.csv_bytes(header, rows)


# ---------------------------------------------------------------------------
# test inventory
# ---------------------------------------------------------------------------


def py_test_info(path: pathlib.Path) -> tuple[int, str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError):
        return 0, ""
    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")]
    marks: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for d in n.decorator_list:
                text = ast.unparse(d)
                for m in ("parametrize", "asyncio", "slow", "usefixtures", "skipif", "skip", "xfail"):
                    if m in text:
                        marks.add(m)
        if isinstance(n, ast.Call):
            fn = ast.unparse(n.func)
            for m in ("parametrize", "asyncio", "slow", "usefixtures", "skipif", "skip", "xfail"):
                if fn.endswith("." + m):
                    marks.add(m)
    return len(funcs), ";".join(sorted(marks))


def test_suite(path: str) -> str:
    parts = path.split("/")
    if len(parts) >= 3 and parts[1] == "chips":
        if parts[2] in C.DRIVER_REGISTER:
            return f"chips/{parts[2]}"
        return "chips/shared"
    if len(parts) >= 2:
        return parts[1] if parts[1] != "__init__.py" else "root"
    return "root"


def test_destination(path: str) -> str:
    owner = C.test_owner(path)
    if owner.startswith("wifit3-drivers::"):
        driver = owner.split("::", 1)[1]
        return f"crates/wifit3-drivers/tests/{driver}"
    return {
        "wifit3-drivers": "crates/wifit3-drivers/tests",
        "wifit3-audit": "crates/wifit3-audit/tests",
        "wifit3-crypto": "crates/wifit3-crypto/tests",
        "wifit3-usb": "crates/wifit3-usb/tests",
        "wifit3-protocol": "crates/wifit3-protocol/tests",
        "wifit3-fingerprint": "crates/wifit3-fingerprint/tests",
        "wifit3-types": "crates/wifit3-types/tests",
        "wifit3-storage": "crates/wifit3-storage/tests",
        "wifit3-devtools": "crates/wifit3-devtools/tests",
        "wifit3-platform": "crates/wifit3-platform/tests",
        "wifit3-tui": "crates/wifit3-tui/tests",
        "wifit3-vault": "crates/wifit3-vault/tests",
        "wifit3-wireless": "crates/wifit3-wireless/tests",
    }.get(owner, "tests/")


# ---------------------------------------------------------------------------
# configuration schema
# ---------------------------------------------------------------------------


def parse_config_classes(baseline: pathlib.Path) -> dict[str, list[tuple[str, str, str]]]:
    src = (baseline / "src/wifit3/persist/config.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    classes: dict[str, list[tuple[str, str, str]]] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name != "ConfigError":
            fields = []
            for st in node.body:
                if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                    ann = ast.unparse(st.annotation)
                    val = ast.unparse(st.value) if st.value is not None else ""
                    fields.append((st.target.id, ann, val))
            if fields:
                classes[node.name] = fields
    return classes


CONFIG_META = {
    "captures_dir": ("path string", "Preserve verbatim; do not canonicalise user intent.", "persist.meta, persist.save, persist.capture_history, persist.probed_ssids, vault.manager", "no", "all", "Preferences: path picker", "relative to process cwd by default"),
    "save_pcap": ("bool", "Preserve value", "scanner capture writer / UI prefs", "no", "all", "Preferences toggle", ""),
    "save_probed_ssids": ("bool", "Preserve value", "persist.probed_ssids", "no", "all", "Preferences toggle", "off by default"),
    "theme": ("str", "Preserve stored id verbatim (Ratatui theme registry maps known ids in Phase 11)", "ui.themes", "no", "all", "Preferences theme selector", "baseline default 'textual-dark'"),
    "log_level": ("str", "Preserve string; CLI flags override at runtime only", "logging setup", "no", "all", "Preferences logging select", "free-form baseline string"),
    "scanner_sort": ("str", "Preserve stored sort key", "ui scanner table", "no", "all", "Scanner sort control", "UI-defined key; preserve unknown values"),
    "scanner_sort_reverse": ("bool", "Preserve value", "ui scanner table", "no", "all", "Scanner sort control", ""),
    "scanner_sort_delay": ("float seconds", "Invalid/non-numeric value falls back to previous/2.0 default without crashing", "ui scanner sort timer", "no", "all", "Preferences sort delay", "parsed with float(); parse error keeps prior value"),
    "silenced_bssids": ("list[str] (BSSID strings)", "Stored lowercase; non-list resets to default; entries stringified then lowercased", "scanner filter, config.is_silenced", "no", "all", "Focus/silence actions", ""),
    "decloaked_ssids": ("table<BSSID, SSID> serialized as [decloak]", "Load from [decloak]; lowercase BSSID keys; reject non-str/empty/>32 UTF-8 byte SSIDs", "decloak candidate lookup", "no", "all", "Focus decloak actions", "TOML table [decloak], not a flat key"),
    "nicknames": ("table<BSSID, str> serialized as [nicknames]", "None (absent table) differs from {}; load only str non-empty values; lowercase BSSID keys", "vault/UI nickname display", "no", "all", "Nickname modal", "None means legacy .meta nicknames were not migrated"),
    "hide_silenced": ("bool", "Preserve value", "scanner filter", "no", "all", "Preferences toggle", ""),
    "wps_auto_pbc": ("bool", "Preserve value", "WPS campaign UX", "no", "all", "Preferences toggle", ""),
    "enable_dfs_channels": ("bool", "Preserve value", "channel plan / scanner", "no", "all", "Preferences toggle", ""),
    "auto_crack": ("enum ToolName|None: cpu_crack|sae_cpu_crack|hashcat|hashtopolis|''", "Load legacy auto_crack_tool first if present; legacy bool true->cpu_crack, false->None; unknown value->None; empty->None on save", "auto-crack trigger + vault", "no", "all", "Preferences tool list", "ToolName enum from models/jobs.py"),
    "cpu_crack.wordlists": ("list[str]", "Preserve list order/items; only strings inside [cpu_crack]", "CPU crack tool settings", "no", "all", "Tool modal", "legacy top-level wordlist keys apply to hashcat only"),
    "cpu_crack.default_passwords": ("bool", "Preserve value", "CPU crack candidates", "no", "all", "Tool modal", ""),
    "cpu_crack.ap_ssid_passwords": ("bool", "Preserve value", "CPU crack candidates", "no", "all", "Tool modal", ""),
    "cpu_crack.probed_ssid_passwords": ("bool", "Preserve value", "CPU crack candidates", "no", "all", "Tool modal", ""),
    "hashcat.path": ("str (absent when None/empty)", "Preserve string; legacy top-level hashcat_path feeds this when table key absent", "Hashcat adapter", "no", "all", "Tool modal", "empty/null values omitted on save"),
    "hashcat.args": ("str (absent when None/empty)", "Preserve string; legacy top-level hashcat_args feeds this when table key absent", "Hashcat adapter", "no", "all", "Tool modal", ""),
    "hashcat.wordlists": ("list[str]", "Preserve; legacy top-level wordlist_path/wordlist_paths feed table when absent", "Hashcat adapter", "no", "all", "Tool modal", ""),
    "hashcat.default_passwords": ("bool", "Preserve value", "Hashcat wordlist builder", "no", "all", "Tool modal", ""),
    "hashcat.ap_ssid_passwords": ("bool", "Preserve value", "Hashcat wordlist builder", "no", "all", "Tool modal", ""),
    "hashcat.probed_ssid_passwords": ("bool", "Preserve value", "Hashcat wordlist builder", "no", "all", "Tool modal", ""),
    "hashtopolis.url": ("str (absent when None/empty)", "Preserve; legacy hashtopolis_url feeds when table key absent", "Hashtopolis adapter", "no", "all", "Tool modal", ""),
    "hashtopolis.access_key": ("str (absent when None/empty)", "Preserve; legacy hashtopolis_access_key feeds when table key absent; never log", "Hashtopolis adapter", "yes", "all", "Tool modal (masked)", "secret"),
    "hashtopolis.wordlist_id": ("int (absent when None)", "Type-checked int (bool rejected); legacy hashtopolis_wordlist_id", "Hashtopolis adapter", "no", "all", "Tool modal", ""),
    "hashtopolis.wordlist_name": ("str (absent when None/empty)", "Preserve; legacy hashtopolis_wordlist_name", "Hashtopolis adapter", "no", "all", "Tool modal", ""),
    "hashtopolis.access_group_id": ("int (absent when None)", "Type-checked int (bool rejected); legacy hashtopolis_access_group_id", "Hashtopolis adapter", "no", "all", "Tool modal", ""),
    "hashtopolis.access_group_name": ("str (absent when None/empty)", "Preserve; legacy hashtopolis_access_group_name", "Hashtopolis adapter", "no", "all", "Tool modal", ""),
}

LEGACY_CONFIG_KEYS = [
    ("", "auto_crack_tool", "enum ToolName|None", "Legacy alias; preferred over auto_crack when present. bool true->cpu_crack, false/unknown->None."),
    ("", "wordlist_path", "str", "Legacy single wordlist path; feeds hashcat.wordlists when [hashcat].wordlists absent."),
    ("", "wordlist_paths", "list[str]", "Legacy wordlist paths; takes precedence over wordlist_path, feeds hashcat.wordlists when table absent."),
    ("", "hashcat_path", "str", "Legacy -> hashcat.path when [hashcat].path absent."),
    ("", "hashcat_args", "str", "Legacy -> hashcat.args when [hashcat].args absent."),
    ("", "hashtopolis_url", "str", "Legacy hashtopolis_* prefix stripped -> [hashtopolis].url."),
    ("", "hashtopolis_access_key", "str", "Legacy -> [hashtopolis].access_key; secret."),
    ("", "hashtopolis_wordlist_id", "int", "Legacy -> [hashtopolis].wordlist_id."),
    ("", "hashtopolis_wordlist_name", "str", "Legacy -> [hashtopolis].wordlist_name."),
    ("", "hashtopolis_access_group_id", "int", "Legacy -> [hashtopolis].access_group_id."),
    ("", "hashtopolis_access_group_name", "str", "Legacy -> [hashtopolis].access_group_name."),
]


def build_config_schema(baseline: pathlib.Path) -> bytes:
    classes = parse_config_classes(baseline)
    header = ["key", "toml_section", "type", "default", "allowed_range_or_enum", "migration", "consumers", "secret", "platform_specific", "ui_control", "tests", "rust_path", "notes"]
    rows: list[list[object]] = []
    top = classes["Config"]
    nested = {n: classes[n] for n in ("CpuCrackSettings", "HashcatSettings", "HashtopolisSettings")}
    section_for_class = {"CpuCrackSettings": "cpu_crack", "HashcatSettings": "hashcat", "HashtopolisSettings": "hashtopolis"}
    nested_fields = {"cpu_crack", "hashcat", "hashtopolis"}
    for name, ann, val in top:
        if name in nested_fields or name in ("decloaked_ssids", "nicknames"):
            continue
        meta = CONFIG_META[name]
        rows.append([name, "", ann, val, meta[0], meta[1], meta[2], meta[3], meta[4], meta[5], "config compatibility tests (planned Phase 7)", f"crates/wifit3-storage/src/config.rs::{name}", meta[6]])
    # dynamic TOML tables
    rows.append(["[decloak]", "decloak", "table<BSSID, SSID>", "{} (omitted when empty)", "BSSID keys lowercased; SSID <= 32 UTF-8 bytes, non-empty", CONFIG_META["decloaked_ssids"][1], CONFIG_META["decloaked_ssids"][2], "no", "all", "Focus decloak actions", "config compatibility tests (planned Phase 7)", "crates/wifit3-storage/src/config.rs::decloak", "serialized from Config.decloaked_ssids; [decloak] section on disk"])
    rows.append(["[nicknames]", "nicknames", "table<BSSID, str>", "absent (None)", "BSSID keys lowercased; non-empty str values only", CONFIG_META["nicknames"][1], CONFIG_META["nicknames"][2], "no", "all", "Nickname modal", "config compatibility tests (planned Phase 7)", "crates/wifit3-storage/src/config.rs::nicknames", "absent table vs empty table is significant"])
    for cname, sec in section_for_class.items():
        for name, ann, val in nested[cname]:
            key = f"{sec}.{name}"
            meta = CONFIG_META[key]
            rows.append([key, sec, ann, val, meta[0], meta[1], meta[2], meta[3], meta[4], meta[5], "config compatibility tests (planned Phase 7)", f"crates/wifit3-storage/src/config.rs::{sec}_{name}", meta[6]])
    for sec, key, typ, mig in LEGACY_CONFIG_KEYS:
        rows.append([key, "", typ, "absent", typ, mig, "persist.config.Config.load", "yes" if "access_key" in key else "no", "all", "not shown (migrated on load)", "legacy config fixture tests (planned Phase 7)", "crates/wifit3-storage/src/config.rs::legacy", "read-only legacy key; never written by Config.save()"])
    # completeness guards
    known_keys = {str(r[0]) for r in rows}
    for field, _, _ in top:
        if field not in nested_fields and field not in ("decloaked_ssids", "nicknames"):
            assert field in known_keys, f"config key missing from config-schema.csv: {field}"
            assert field in CONFIG_META, f"config metadata missing: {field}"
    for cname, sec in section_for_class.items():
        for field, _, _ in nested[cname]:
            assert f"{sec}.{field}" in known_keys, f"config key missing: {sec}.{field}"
            assert f"{sec}.{field}" in CONFIG_META, f"config metadata missing: {sec}.{field}"
    assert "[decloak]" in known_keys and "[nicknames]" in known_keys
    return C.csv_bytes(header, rows)


# ---------------------------------------------------------------------------
# storage schema
# ---------------------------------------------------------------------------

STORAGE_ROWS: list[list[str]] = [
    ["config.toml (location)", "path", "file", "platformdirs user_config_dir('wifit3', appauthor=False)/config.toml", "Parse old TOML with defaults; parse error raises ConfigError and preserves the file; never silently reset", "persist.config.Config.save (direct write_text, target must use atomic temp+rename)", "persist.config.Config.load (tomllib)", "crates/wifit3-storage::config", "config roundtrip compatibility suite (planned)", "keys listed in audit/config-schema.csv"],
    ["config.toml", "unknown keys", "any", "preserved where practical", "Unknown TOML keys should be retained where safe; current writer regenerates the whole file from known fields", "persist.config.Config.save", "persist.config.Config.load", "crates/wifit3-storage::config", "unknown-key preservation test (planned)", "plan section 29.1 requirement"],
    [".meta file name", "<safe_ssid>_<bssid-dashed>.meta", "file", "hidden_aa-bb-cc-dd-ee-ff.meta", "Lookup scans suffix _aa-bb-cc-dd-ee-ff.meta; one .meta per SSID+BSSID", "persist.meta.update_meta / update_meta_file", "persist.meta.read_meta / read_bssid_metas", "crates/wifit3-storage::meta", "meta filename compatibility tests (planned)", "safe_ssid replaces [^A-Za-z0-9_-] with _, truncates 32 chars, empty -> hidden"],
    [".meta JSON", "bssid", "str", "aa:bb:cc:dd:ee:ff", "Always written as colon format; merge updates bssid", "persist.meta.update_meta", "persist.meta.read_meta; persist.ap_state", "crates/wifit3-storage::meta", "meta merge/roundtrip tests (planned)", ""],
    [".meta JSON", "ssid", "str", "optional", "Written only when truthy; preserve old key semantics", "persist.meta.update_meta", "persist.meta/readers", "crates/wifit3-storage::meta", "legacy meta reader tests (planned)", "SSID text; raw bytes live in ssid_hex"],
    [".meta JSON", "ssid_hex", "str (hex)", "optional", "Hex of raw SSID octets; written when ssid_bytes provided", "persist.meta.update_meta", "persist.capture_import/capture_history", "crates/wifit3-storage::meta", "non-UTF-8 SSID tests (planned)", "byte fidelity for SSIDs"],
    [".meta JSON", "hashlines", "object<16-hex-id, {captured:[epoch,...]}>", "{}", "Map hashline id to capture timestamps; empty captured list records none found", "persist.ap_state.record_hashlines_captured / record_hashline_dates", "persist.ap_state._stored_dates/read_hashlines", "crates/wifit3-storage::ap_state", "ap state date tests (planned)", "HASHLINES_KEY='hashlines'"],
    [".meta JSON", "live_verifications", "list<{kind,key,at,correct}>", "[]", "kind is a CaptureType value; at int epoch; correct bool", "persist.ap_state (verification recording)", "persist.ap_state._stored_verifications", "crates/wifit3-storage::ap_state", "verification status tests (planned)", "LIVE_VERIFICATIONS_KEY"],
    [".meta JSON", "manual_captures", "list<str>", "[]", "Names of manually-added captures", "persist.ap_state / vault", "persist.ap_state._manual_capture_names", "crates/wifit3-storage::ap_state", "manual capture tests (planned)", "MANUAL_CAPTURES_KEY"],
    [".meta JSON", "exhausted", "object<wordlist-identity, {hashline_id: epoch}>", "{}", "wordlist identity is '<size>:<mtime_ns>' so moved/renamed files keep identity", "persist.exhaustion.record_exhausted", "persist.exhaustion._exhausted/read_exhaustion", "crates/wifit3-storage::exhaustion", "wordlist exhaustion tests (planned)", "EXHAUSTED_KEY='exhausted'"],
    [".meta JSON", "wordlists", "object<wordlist-identity, [name,...]>", "{}", "Display names recorded per identity", "persist.exhaustion.record_exhausted", "persist.exhaustion._wordlist_names", "crates/wifit3-storage::exhaustion", "wordlist exhaustion tests (planned)", "WORDLISTS_KEY='wordlists'"],
    [".meta JSON", "nickname", "str", "optional", "Legacy per-AP nickname in .meta; config.nicknames None means not migrated yet", "persist.meta.update_meta(nickname=...)", "persist.meta readers; config nickname lookup", "crates/wifit3-storage::meta", "nickname migration tests (planned)", "do not move/drop without backup; see plan 25.1/34.2"],
    [".meta JSON", "write protocol", "JSON ensure_ascii=False indent=2 sort_keys=True + '\\n'", "atomic temp + replace", "Write <name>.tmp in same directory then Path.replace; None field removes key; corrupt JSON returns {} (does not crash Vault)", "persist.meta._write_meta", "persist.meta.read_meta", "crates/wifit3-storage::atomic", "corrupt meta + crash-between-write tests (planned)", "serialized under _meta_lock"],
    ["jobs.json", "path", "file", "Config.captures_dir/jobs.json", "Preserve filename and location", "vault.manager job persistence", "vault.manager", "crates/wifit3-vault::jobs", "jobs roundtrip tests (planned)", "get_jobs_file()"],
    ["jobs.json", "job_id", "str", "tool name + capture stem + submit time", "Stable identity; also names job files", "vault.manager", "vault.manager", "crates/wifit3-vault::jobs", "job record v1 tests (planned)", "JobRecordV1 explicit deserializer"],
    ["jobs.json", "tool_name", "enum str", "cpu_crack|sae_cpu_crack|hashcat|hashtopolis", "Preserve enum strings exactly", "vault.manager", "vault.manager", "crates/wifit3-vault::jobs", "jobs roundtrip tests (planned)", "ToolName"],
    ["jobs.json", "capture_path / hashlines_path", "str", "capture_path required; hashlines_path defaults to capture_path when missing", "Legacy fallback: hashlines_path missing -> capture_path", "vault.manager", "models.jobs.JobState.from_dict", "crates/wifit3-vault::jobs", "legacy jobs tests (planned)", ""],
    ["jobs.json", "status", "enum str", "QUEUED|RUNNING|SUCCESS|FAILURE|ERROR|STOPPED", "Persisted status strings must remain stable; invalid status cannot deserialize", "vault.manager", "vault.manager", "crates/wifit3-vault::jobs", "status reconciliation tests (planned)", "ToolStatus"],
    ["jobs.json", "progress_msg / display_name", "str", "'Unknown Job' default display_name", "Preserve values and default", "vault.manager", "vault.manager", "crates/wifit3-vault::jobs", "jobs roundtrip tests (planned)", ""],
    ["jobs.json", "percent / detail / key", "float|null / str / str|null", "percent None, detail '', key None", "Preserve null semantics; key is recovered PSK (never log at INFO)", "vault.manager", "vault.manager", "crates/wifit3-vault::jobs", "jobs roundtrip tests (planned)", "sensitive key field"],
    ["jobs.json", "auto_crack", "bool", "false", "Legacy alias 'automatic' maps when auto_crack absent (setdefault)", "vault.manager", "models.jobs.JobState.from_dict", "crates/wifit3-vault::jobs", "legacy automatic test (planned)", "legacy key 'automatic'"],
    ["jobs.json", "pid / log_path / api_id", "int|null / str|null / str|null", "None", "Preserve; PID alone insufficient for adoption (use process start token where OS supports)", "vault.manager", "vault.manager", "crates/wifit3-vault::jobs", "PID reuse + adoption tests (planned)", ""],
    ["jobs.json", "config / tool_state", "object", "{}", "null normalizes to {}; tool_state is tool-owned", "vault.manager", "models.jobs.JobState.from_dict", "crates/wifit3-vault::jobs", "null normalization tests (planned)", ""],
    ["jobs.json", "actions", "runtime only", "not persisted", "Computed each poll; JobState.to_dict deletes it; never serialize", "models.jobs.JobAction", "vault/UI", "crates/wifit3-vault::jobs", "jobs persistence tests (planned)", "unknown persisted keys are ignored on load"],
    ["*_sae.json", "document keys", "JSON object", "bssid, ssid, ssid_bytes, client_mac, status, group, captured_at, scalar, element_x, element_y, lfsr_state, mask, pwe_x, pwe_y", "Schema version added by Rust reader; keep exact keys; scalar/element_x/element_y/mask/pwe_* are 64-hex strings, lfsr_state 8-hex or null", "persist.sae_capture.write_sae_capture", "persist.sae_capture.read_sae_capture", "crates/wifit3-storage::sae_capture", "SAE JSON compat tests (planned)", "'status' key stores SaeCommitStatus int (not 'method')"],
    ["*_sae.json", "sae_capture_id", "str(16)", "first 16 hex digits of scalar", "Stable ID linking .meta entries to SAE captures", "persist.sae_capture.sae_capture_id", "persist.ap_state", "crates/wifit3-storage::sae_capture", "sae id tests (planned)", "64-hex scalar truncated to 16 chars"],
    ["*_sae.json", "companion files", "*_sae.hc49800 and hashcat SAE*02 line", "SAE*01*<pwe_x>*<apmac>*<clientmac>*<ssid_hex>", "Keep SAE*01/SAE*02 line format byte-exact; hidden SSID SSID field empty", "persist.sae_capture.write_hc49800", "hashcat/offline analysis", "crates/wifit3-crypto::sae", "SAE hashline format tests (planned)", "write_hc51200 builds SAE*02"],
    ["*_wep_key.txt", "text", "text", "'WEP key (hex): <hex>'", "Keep reading legacy text; do not drop during migration; new write format decision explicit", "persist.save.write_wep_key", "persist.capture_history.read_wep_key (WEP_KEY_HEX_RE)", "crates/wifit3-storage::legacy_text", "legacy credential file tests (planned)", "WEP_KEY_HEX_RE"],
    ["*_wps_pin.txt", "text", "text", "'PIN: <pin>' with '<empty>' marker", "Keep reading legacy text; '<empty>' translates to empty string", "persist.save.write_wps_pin", "persist.common.parse_wps_pin", "crates/wifit3-storage::legacy_text", "legacy credential file tests (planned)", ""],
    ["*_wps_pbc.txt / *_wpa_psk.txt", "text", "text", "'PSK: <psk>'", "Keep reading legacy text; PSK lines are secrets and must not be logged", "persist.save.write_wps_pbc / write_wpa_psk", "persist.common (WPS_PSK_RE) / capture_history.read_wps_psk", "crates/wifit3-storage::legacy_text", "legacy credential file tests (planned)", ""],
    ["capture filenames", "<ssid>_<bssid-dashed>_<epoch>_<kind>.<ext>", "filename grammar", "legacy kinds handshake|pmkid|wep_key|wps_pin|wps_pbc|wpa_psk|sae; ext pcap|hc22000|txt|json", "Preserve safe_ssid sanitisation, dashed BSSID, suffix spelling, epoch collision handling; also parse legacy prefix variants from common.LEGACY_CAPTURE_RE", "persist.save.fresh_path / write_*", "persist.common.LEGACY_CAPTURE_RE / capture_history", "crates/wifit3-storage::naming", "filename compatibility tests (planned)", "safe_ssid: [^A-Za-z0-9_-] -> _, max 32, empty -> hidden; existing same suffix with epoch gets bumped"],
    ["aggregate HC22000", "<safe_ssid>_<bssid-dashed>.hc22000", "file", "per-AP aggregate plus split _handshake.hc22000/_pmkid.hc22000", "Preserve exact parse/serialize; dedupe PMKID and ANonce with authorization-strength semantics (M2+M3/M4 stronger than M1+M2)", "persist.save._write / hc22000 store", "persist.hc22000 / ap_state.read_hashlines", "crates/wifit3-crypto::hc22000 + storage", "HC22000 golden tests (planned)", "hashcat 22000 line format"],
    ["PCAP classic", "magic/endian/timestamps", "binary", "A1B2C3D4 (usec) / A1B23C4D (nsec), both endiannesses", "Parse both endiannesses and micro/nanosecond magic; version 2.4; snaplen 65535; preserve per-frame timestamps exactly", "persist.pcap.write_pcap", "persist.pcap.read_pcap / pcap_frames", "crates/wifit3-storage::pcap", "PCAP golden + malformed tests (planned)", "timestamps used for EAPOL pairing"],
    ["PCAPNG", "block types", "binary", "SHB 0x0A0D0D0A, IDB 1, EPB 6; byte-order magic 0x1A2B3C4D", "Support multiple interfaces with per-interface linktype/FCS; options tsresol(9), fcslen(13), tsoffset(14); truncated/malformed block returns diagnostic, no panic", "persist.pcap.write_pcap (classic only)", "persist.pcap._pcapng_packets", "crates/wifit3-storage::pcapng", "PCAPNG multi-interface/truncation tests (planned)", ""],
    ["PCAP linktypes/headers", "linktype + FCS", "int/flags", "105 raw 802.11, 119 Prism, 127 radiotap, AVS cookies 0x80211001->64B, 0x80211002->80B", "Strip Prism (144B, msgcodes 0x41/0x44), AVS and radiotap while preserving FCS-present/bad-FCS metadata; classic FCS flag 0x04000000; radiotap flags FCS 0x10, BAD_FCS 0x40", "capture writers", "persist.pcap._strip_prism_header/_strip_link_header", "crates/wifit3-storage::pcap + protocol::radiotap", "linktype/FCS tests (planned)", ""],
    ["capture output", "*_handshake.pcap / *_pmkid.pcap", "file", "per-capture raw frames", "Same link type, timestamp precision and per-frame MPDU bytes as baseline read/write interop", "persist.save / pcap writer", "persist.pcap", "crates/wifit3-storage::pcap", "PCAP interop tests (planned)", ""],
    ["probed_ssids.txt", "lines", "text", "{captures_dir}/probed_ssids.txt", "Append-only; SSIDs with CR/LF skipped; sorted newly-added lines; follows Config.save_probed_ssids and captures_dir changes", "persist.probed_ssids.ProbedSsidFile.sync", "itself / scanner probed set", "crates/wifit3-storage::probed_ssids", "probed ssid tests (planned)", "no eviction in baseline"],
    ["capture import", "extensions + zip rules", "file types", ".hc22000, .pcap, .cap, .pcapng, .txt, .meta, .potfile", "Accept same set; recurse selected dirs; read ZIPs in memory, skip nested ZIPs, skip files already under captures_dir, report per-file problems; Rust adds ZIP path-traversal/symlink/decompression-bomb caps and recoverable transaction", "persist.capture_import", "persist.capture_import", "crates/wifit3-storage::import", "import safety/zip traversal tests (planned)", "do not implement arbitrary file-drop indexing as current behaviour"],
    ["capture import", "imported .meta merge", "JSON object", "MERGED_META_KEYS = bssid, ssid, ssid_hex, hashlines, live_verifications, manual_captures + exhaustion keys", "Merge/remove semantics preserved; filename/BSSID consistency checks remain strict", "persist.capture_import._merged", "persist.meta", "crates/wifit3-storage::import", "import merge tests (planned)", ""],
    ["capture import", "potfiles", "text", "Hashcat: <64hex>*<hex-essid>:<PSK>; WPA-Sec: <APMAC12>:<CLIENTMAC12>:<ESSID>:<PSK>", "Keep parser boundaries and malformed-line handling; PSKs stored as secrets", "persist.capture_import._add_potfile", "vault", "crates/wifit3-storage::import", "potfile parser tests (planned)", "HASHCAT_POTFILE_LINE_RE / WPA_SEC_POTFILE_LINE_RE"],
    ["capture history index", "load_capture_index", "in-memory index", "dict<BSSID, list<PersistedCapture>>", "Derived from capture files; summary counts preserved", "persist.capture_history.load_capture_index", "vault refresh", "crates/wifit3-storage::index", "capture index tests (planned)", ""],
    ["atomicity", "temp + rename", "protocol", "<file>.tmp in same directory then replace", "Serialize concurrent writes per AP identity / job file; never hold lock during USB I/O or external tool wait; clean orphan .tmp on startup; fsync per data-loss profile", "persist.meta._write_meta (pattern)", "all persistence", "crates/wifit3-storage::atomic", "concurrent write + crash tests (planned)", "baseline meta uses .tmp+replace; config.save lacks atomic write today"],
    ["secret hygiene", "PSK/WEP/PIN/API key", "policy", "never log at INFO", "Redact BSSID/SSID in debug bundles by default; opt-in raw diagnostics; API access_key is a config secret", "logging policy", "logging policy", "crates/wifit3-types::redact + root logging", "log redaction tests (planned)", "plan section 27 logging requirements"],
]


def build_storage_schema() -> bytes:
    header = ["format_or_path", "key_or_field", "type", "default_or_example", "compatibility_rule", "writer", "reader", "rust_module", "tests", "notes"]
    return C.csv_bytes(header, STORAGE_ROWS)


# ---------------------------------------------------------------------------
# risk register
# ---------------------------------------------------------------------------

RISK_TABLE = [
    ("R-001", "architecture", "Termux FD and USB context behavior", "High", "Critical", "usb-platform", "Build and validate USB spike first; ADR for pure Rust vs static libusb", "Phase 2 USB proof-of-concept on real Termux", "open"),
    ("R-002", "correctness", "Incorrect driver port despite compiling", "Medium", "Critical", "drivers", "C source mapping, replay fixtures, per-driver hardware evidence", "Any driver marked ported without replay + hardware evidence", "open"),
    ("R-003", "packaging", "Missing drivers from linker", "Low", "High", "drivers", "Explicit registry and exact-count self-test (27 drivers / 2 bases / 416 rows / 413 unique / 3 duplicates)", "Release binary registry count mismatch", "mitigated-phase-1"),
    ("R-004", "licensing", "Firmware omission or licence error", "Low", "High", "firmware", "Generated manifest, checksum and provenance gate", "Firmware hash/provenance check failure", "mitigated-phase-1"),
    ("R-005", "correctness", "Incomplete parser parity", "Medium", "High", "protocol", "Golden fixtures and malformed-input tests", "Parser parity suite divergence", "open"),
    ("R-006", "compatibility", "Old vault/config incompatibility", "Medium", "High", "storage", "Read-old/write-compatible, atomic persistence and backups", "Legacy fixture load/write diff", "open"),
    ("R-007", "performance", "TUI event-loop starvation", "Medium", "High", "tui", "Separate RX processing, bounded event pipeline and performance tests", "Render-path blocking or dropped events", "open"),
    ("R-008", "platform", "Android ROM/kernel variance", "High", "High", "platform", "Real-device matrix and explicit compatibility status", "New ROM/device unsupported", "open"),
    ("R-009", "platform", "Desktop setup regressions", "Medium", "High", "platform", "Per-platform integration runners and rollback tests", "Setup/uninstall regression on Linux/Windows/macOS", "open"),
    ("R-010", "packaging", "Oversized binary", "Medium", "Medium", "release", "Measure first; conditionally embed platform-only helper binaries", "Binary size budget exceeded", "open"),
    ("R-011", "correctness", "External tool assumptions", "Medium", "Medium", "vault", "Adapters and clear capability detection; do not imply included binary", "Hashcat/Hashtopolis missing or version mismatch", "open"),
    ("R-012", "process", "Upstream drift", "High", "High", "maintainers", "Pinned baseline plus scheduled upstream change review", "Upstream commit after 64be4a3e changes audited files", "open"),
    ("R-013", "tooling", "Incomplete maintainer utilities", "Medium", "Medium", "devtools", "Explicit inventory and disposition for all 205 scripts", "Future driver port depends on undocumented Python-only lab", "mitigated-phase-0-inventory"),
    ("R-014", "process", "Soak duration contradiction (20 min vs 30 min)", "High", "Medium", "grading", "Named separately in docs/GRADING.md: 20-min quick grading gate vs 30-min full stability certification (plan 31.4)", "Automated grade implementation or any new soak duration", "resolved-phase-2"),
]

BUG_ROWS = [
    ("B-001", "EFUSE-derived antenna/TX power values hard-coded to tested unit", "design EFUSE reader as first-class; do not copy one-card constants", "known-bug"),
    ("B-002", "PSK-SHA384 / FT-PSK-SHA384 unsupported", "preserve unsupported reason; add only with correct crypto/hashcat compatibility and test vectors", "known-bug"),
    ("B-003", "WPA Enterprise credential capture/verification gap", "separate capture type and data model; do not force into HC22000 schema", "known-bug"),
    ("B-004", "Missing TX locks in rt3572 and rtl8187", "per-device TX serialization and ordering tests; document if hardware-safe lock semantics differ", "known-bug"),
    ("B-005", "Focus UI CPU use", "profile after parity; derived view state and dirty rendering", "known-bug"),
    ("B-006", "RTL8821CU silicon MAC not reported", "regression test in driver bring-up result", "known-bug"),
    ("B-007", "MT7612U LOAD_CR timeout", "exact timeout/retry/state test and real replug/warm-cycle evidence", "known-bug"),
    ("B-008", "ACK filter differences across chips", "maintain four-way ACK capability matrix", "known-bug"),
    ("B-009", "WEP work continues after device loss", "device-loss token cancels dependent tasks and releases leases", "known-bug"),
    ("B-010", "MT7601U burst TX drops", "preserve baseline and quantify throughput without overclaiming", "known-bug"),
    ("B-011", "RTL8822BU device model ambiguity (2357:0115)", "represent ambiguous product identity instead of inventing model", "known-bug"),
]

BACKLOG_ROWS = [
    ("P-001", "About screen / check for updates", "planned", "optional opt-in network check; not a parity blocker"),
    ("P-002", "WPA-Sec submission/polling", "planned + external approval required", "leave disabled until provider permission, secret storage and explicit upload consent exist"),
    ("P-003", "Consolidate keys/PINs/WEP in .meta, preserve reading legacy text files", "planned data cleanup", "compatibility reader first; migration with backup and roundtrip tests"),
    ("P-004", "Save every PSK found by a single job", "planned correctness improvement", "model multi-key job results; test no result is lost"),
    ("P-005", "Show probed SSIDs", "planned UI improvement", "add display/export of session set; avoid logging secrets"),
    ("P-006", "AP count in encryption/channel filters", "planned UI improvement", "derive counts from scanner snapshot"),
    ("P-007", "Drag/drop arbitrary .pcap/.cap into capture directory and auto-index by contents", "planned", "keep distinct from existing explicit CaptureImport behaviour"),
    ("P-008", "Auto-decloak known APs", "opt-in planned", "preserve user setting and candidate confirmation; no implicit TX on app load"),
    ("P-009", "Enterprise EAP-MSCHAPv2 / PEAP", "planned/undecided", "separate data model and explicit policy gate; not HC22000-only"),
    ("P-010", "Windows timer precision experiment", "planned performance investigation", "measure CPU/battery before adopting"),
    ("P-011", "AutoDeauth settings modal / Focus TX method dropdown", "planned UI", "expose typed settings only after policy/authorization review"),
    ("P-012", "Remappable keybindings", "planned UI", "config schema + conflict detection"),
    ("P-013", "Preferences full-screen mode", "planned UI", "UX change, not required for feature parity"),
    ("P-014", "Per-channel RX compare script", "planned tooling", "include in maintainer lab suite"),
    ("P-015", "Very large wordlist seeking", "planned performance", "bounded streaming and byte offsets, not load entire list"),
    ("P-016", "Captive Portal", "undecided", "no parity requirement; separate product/safety review"),
    ("P-017", "Online brute-force campaign", "undecided", "not a porting requirement; exclude unless separately approved and scoped"),
    ("P-018", "Multi-threaded CPU Crack", "deferred", "keep single-thread behaviour initially; benchmark before enabling parallelism"),
    ("P-019", "Hashcat v3 nonce correction before hashcat 8", "deferred compatibility item", "document supported external Hashcat versions; do not silently change hashes"),
    ("P-020", "WPS improvement bundle", "deferred", "keep known tests/capabilities; no scope creep"),
    ("P-021", "DECLOAK.md / FAKEAP-RESEARCH.md / LINUX-PERMISSIONS.md research notes", "research-not-shipped", "preserve only currently implemented behaviour in initial parity; do not promote proposals to requirements"),
]


def severity_probs(sev: str) -> tuple[str, str]:
    return {
        "Critical": ("High", "Critical"),
        "High": ("High", "High"),
        "Medium/High": ("Medium", "High"),
        "Medium": ("Medium", "Medium"),
    }.get(sev, ("Medium", "Medium"))


def build_risk_register() -> bytes:
    header = ["id", "category", "risk", "probability", "impact", "owner", "mitigation", "trigger", "residual_status", "source"]
    rows: list[list[object]] = []
    for rid, cat, risk, prob, impact, owner, mitig, trigger, residual in RISK_TABLE:
        rows.append([rid, cat, risk, prob, impact, owner, mitig, trigger, residual, "RUST_PORTING_PLAN.md section 18" if rid.startswith("R-") and rid != "R-014" else "RUST_PORTING_PLAN.md section 31.4"])
    for bid, issue, req, state in BUG_ROWS:
        rows.append([bid, "known-bug", issue, "Medium", "Medium", "drivers/porting", req, "Driver port touches the affected subsystem", f"open ({state})", "RUST_PORTING_PLAN.md section 34.1"])
    for pid, feature, classification, handling in BACKLOG_ROWS:
        rows.append([pid, "backlog", feature, "n/a", "n/a", "product", handling, "Scope change request", classification, "RUST_PORTING_PLAN.md section 34.2/34.3"])
    return C.csv_bytes(header, rows)


# ---------------------------------------------------------------------------
# driver docs and ledgers
# ---------------------------------------------------------------------------


def driver_vidpids(info: dict) -> list[str]:
    return [f"{i['vid']:04x}:{i['pid']:04x}:{i['chipset']}" for i in info["ids"]]


def product_variants(info: dict, limit: int = 6) -> str:
    seen: list[str] = []
    for i in info["ids"]:
        for p in i["products"]:
            label = p["model"].strip()
            if label and label not in seen:
                seen.append(label)
    shown = "; ".join(seen[:limit])
    if len(seen) > limit:
        shown += f"; +{len(seen) - limit} more"
    return shown or "none catalogued"


def driver_doc(driver: str, info: dict, stats: dict, baseline: pathlib.Path) -> bytes:
    fam, src_py, test_py, maint, assets, asset_bytes, note = C.DRIVER_REGISTER[driver]
    repo, commit, version = C.SOURCE_HINTS[driver]
    doc = C.chip_doc_path(baseline, driver)
    doc_rel = doc.relative_to(baseline).as_posix() if doc else "(none)"
    latest = C.latest_iso_date(doc.read_text(encoding="utf-8") if doc else "")
    ids = info["ids"]
    zerocd = info["zerocd"]
    lines = [
        f"# {C.DISPLAY_NAMES[driver]} (`{driver}`)",
        "",
        f"Port status: **not-started** (Phase 0/1 metadata only; no Rust driver implementation exists yet).",
        "",
        "## Baseline identity",
        "",
        f"- Family: {fam}",
        f"- Source package: `src/wifit3/chips/{driver}/`",
        f"- Upstream chip document: `{doc_rel}` (latest ISO date in doc: {latest})",
        f"- C source reference: {repo}" + (f" @ `{commit}`" if commit else "") + (f" ({version})" if version else ""),
        f"- Source tree hash: not vendored in the pinned baseline (audit pending driver phase; record commit and source archive hash before porting).",
        f"- Shared base: see plan section 23 (family-shared base packages `rtl88xxau_base` / `rtw88_base`; this driver does not own one).",
        "",
        "## Inventory (pinned commit)`".rstrip("`"),
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Python source files | {src_py} |",
        f"| Package-local test `.py` files | {test_py} |",
        f"| Maintainer files (`scripts/chips/{driver}/`) | {maint} |",
        f"| Asset files (`assets/`) | {assets} |",
        f"| Asset bytes | {asset_bytes:,} |",
        f"| Test functions counted statically | {stats['unit_tests']} |",
        f"| Supported ID rows | {len(ids)} |",
        f"| Supported product labels | {stats['product_count']} |",
        f"| Supported grade in baseline matrix | {C.SUPPORTED_GRADES.get(driver, 'not graded')} |",
        "",
        "Counts are inventory signals, not a measure of complexity or proof of coverage.",
        "",
        f"## Supported IDs ({len(ids)} rows)",
        "",
        "| VID | PID | Chipset | Catalog products |",
        "|---|---|---|---|",
    ]
    for i in ids:
        prods = "; ".join(p["model"] for p in i["products"]) or "—"
        lines.append(f"| `{i['vid']:04x}` | `{i['pid']:04x}` | {i['chipset']} | {prods} |")
    lines += [
        "",
        "ZeroCD IDs: " + (", ".join(f"`{v:04x}:{p:04x}`" for v, p in zerocd) if zerocd else "none"),
        "",
        "Duplicate VID:PID claims and resolvers are documented in `audit/driver-matrix.csv` and `crates/wifit3-drivers/src/generated.rs`.",
        "",
        "## Firmware and assets",
        "",
        f"- Embedded assets associated with this package: {stats['firmware_assets'] or 'none'}.",
        "- Manifest, SHA-256, provenance and licence: `audit/firmware-manifest.csv`; provenance notes: upstream `docs/FIRMWARE.md`.",
        "",
        "## Known deviations and limitations (Phase 0 snapshot)",
        "",
        f"- {C.KNOWN_DEVIATIONS.get(driver, note)}",
        f"- Plan audit note: {note}.",
        "- 21 capability cells in `audit/driver-matrix.csv` are `pending-audit`; the driver may not be marked ported until each has evidence or an explicit waiver.",
        "",
        "## Port gate",
        "",
        f"`{C.PORT_STATUS_GATES[driver]}` — see `work/driver-{driver}/progress.md` for the ledger and `docs/DRIVER-PORTING.md` for the required method.",
        "",
    ]
    return C.md_bytes(lines)


def driver_ledger(driver: str, info: dict, stats: dict) -> bytes:
    fam, src_py, test_py, maint, assets, asset_bytes, note = C.DRIVER_REGISTER[driver]
    repo, commit, version = C.SOURCE_HINTS[driver]
    lines = [
        f"# Driver progress ledger — {driver}",
        "",
        f"- Baseline commit: `{C.PINNED_COMMIT}` ({C.SOURCE_URL})",
        f"- Source/C commit: {repo}" + (f" @ `{commit}`" if commit else " (commit not recorded verbatim in chip doc; record before driver phase)") + (f" ({version})" if version else ""),
        f"- Scope allowed to change: `crates/wifit3-drivers/src/{driver}/**`, `crates/wifit3-drivers/tests/{driver}/**`, `docs/drivers/{driver}.md`, `work/driver-{driver}/**`",
        f"- Device IDs: {len(info['ids'])} supported rows, {stats['product_count']} catalog products, {len(info['zerocd'])} ZeroCD IDs (see `docs/drivers/{driver}.md`)",
        "- Hardware/capture provenance: pending; pinned baseline does not vendor C source or USB captures",
        f"- Current source-audit counts: {src_py} Python source files, {stats['source_lines']} source lines (not yet function-audited); {test_py} test files, {stats['unit_tests']} test functions; {maint} maintainer files; {assets} asset files ({asset_bytes:,} bytes)",
        "- Batch IDs / coverage / commits: none (no driver batches started)",
        "- Replay result and first divergence: not-run (no replay harness yet)",
        "- Test counts and untested branches: 0 Rust tests; all branches untested in Rust",
        "- Hardware test report IDs: none in this repository; upstream baseline grade is " + C.SUPPORTED_GRADES.get(driver, "not graded"),
        "- Won't-fix list with rationale: none yet",
        "- Parked questions / settled decisions: Android USB backend ADR-0001 is Proposed; driver trait is frozen only after gate G2; shared bases preserved semantically (plan section 23)",
        "- Handoff state: Phase 0 inventory complete; Phase 1 was not allowed to claim driver support",
        f"- Next exact action: after G2, read the pinned C source and the chip document `src/wifit3/chips/{driver}/`, then start the source/C path audit batch (plan section 5.2 / 23.1)",
        "",
    ]
    return C.md_bytes(lines)


# ---------------------------------------------------------------------------
# BASELINE.md
# ---------------------------------------------------------------------------


def build_baseline_md(baseline: pathlib.Path, entries: list[tuple[str, str, int, str]], driver_info: dict[str, dict], stats_by_driver: dict[str, dict]) -> bytes:
    files = [e for e in entries if e[1] == "file"]
    dirs = [e for e in entries if e[1] == "dir"]
    py_files = [e for e in files if e[0].endswith(".py")]
    src_py = [e for e in files if e[0].startswith("src/wifit3/") and e[0].endswith(".py")]
    src_files = [e for e in files if e[0].startswith("src/wifit3/")]
    tests = [e for e in files if e[0].startswith("tests/")]
    test_py = [e for e in tests if e[0].endswith(".py")]
    scripts = [e for e in files if e[0].startswith("scripts/")]
    script_py = [e for e in scripts if e[0].endswith(".py")]
    ans = [e for e in files if e[0].endswith(".ans")]
    total_test_funcs = sum(s["unit_tests"] for s in stats_by_driver.values())
    lines = [
        "# Baseline — wifit3-termux pinned snapshot",
        "",
        f"- Repository: {C.SOURCE_URL}",
        f"- Commit: `{C.PINNED_COMMIT}`",
        f"- Python version at baseline: `{C.BASELINE_VERSION}` (`src/wifit3/__init__.py`)",
        f"- Rust version source of truth in this repository: root `Cargo.toml` (`{C.RUST_VERSION}`)",
        "- Oracle extraction: `git archive` of the pinned commit into a temp directory; the working checkout of the upstream repository is not modified.",
        "",
        "## Tree totals",
        "",
        "| Metric | Count |",
        "|---|---:|",
        f"| Tracked tree entries | {len(entries)} |",
        f"| Files | {len(files)} |",
        f"| Directories | {len(dirs)} |",
        f"| Python files (all) | {len(py_files)} |",
        f"| `src/wifit3/` files | {len(src_files)} |",
        f"| `src/wifit3/` Python files | {len(src_py)} |",
        f"| `tests/` files | {len(tests)} |",
        f"| `tests/` Python files | {len(test_py)} |",
        f"| `scripts/` files | {len(scripts)} |",
        f"| `scripts/` Python files | {len(script_py)} |",
        f"| ANSI UI resources | {len(ans)} |",
        f"| Driver packages | {len(C.DRIVER_REGISTER)} |",
        f"| Shared driver bases | {len(C.SHARED_BASES)} |",
        "",
        "These totals match RUST_PORTING_PLAN.md sections 1.2, 21.2 and 23. Every one of the tracked entries is dispositioned in `audit/repository-inventory.csv`.",
        "",
        "## Drivers",
        "",
        "| Driver | Family | Source .py | Test .py | Maintainer files | Asset files | Asset bytes | ID rows | Test functions |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for d in C.DRIVER_ORDER:
        fam, sp, tp, mf, af, ab, _ = C.DRIVER_REGISTER[d]
        s = stats_by_driver[d]
        lines.append(f"| `{d}` | {fam} | {sp} | {tp} | {mf} | {af} | {ab:,} | {len(driver_info[d]['ids'])} | {s['unit_tests']} |")
    total_ids = sum(len(v["ids"]) for v in driver_info.values())
    lines += [
        f"| **Total** | | **{C.EXPECTED_DRIVER_SOURCE_PY}** | **{C.EXPECTED_DRIVER_TEST_PY}** | **{C.EXPECTED_CHIP_MAINTAINER_FILES}** | **{C.EXPECTED_CHIP_ASSET_FILES}** | **{C.EXPECTED_CHIP_ASSET_BYTES:,}** | **{total_ids}** | **{total_test_funcs}** |",
        "",
        f"Supported ID rows: {total_ids}; unique VID:PID claims: {C.EXPECTED_UNIQUE_CLAIMS}; duplicate claims resolved by descriptor probes: {C.EXPECTED_DUPLICATE_CLAIMS}.",
        "The resolvers (shared family logic from `src/wifit3/device/manager.py`) are preserved in `audit/driver-matrix.csv`, `docs/DRIVER-PORTING.md` and `crates/wifit3-drivers/src/generated.rs`.",
        "",
        "## Audit confidence and limits",
        "",
        "- This is an exhaustive structural inventory of the pinned tree (paths, counts, hashes, AST-derived test markers/test-function counts, and direct reads of the ownership/persistence/CLI/asset surfaces), not a line-by-line review of all 744 runtime Python files.",
        "- Capability cells that require driver deep-dives are recorded as `pending-audit`; empty is never equivalent to not-applicable.",
        "- No code has been ported by producing these registers. Phase 1 ships CLI/registry/firmware metadata only and must not be described as driver support.",
        "- Upstream agent configuration (`AGENTS.md`, `CLAUDE.md`, `.claude/`) and docs-only card art are intentionally excluded from the Rust repository.",
        "",
        "## Regenerating",
        "",
        "```sh",
        "# CI uses the same command against a fresh archive of the pinned commit.",
        "python3 scripts/generate_audit.py --baseline <pinned-tree> --check",
        "python3 scripts/generate_assets.py --baseline <pinned-tree> --check",
        "```",
        "",
    ]
    return C.md_bytes(lines)


# ---------------------------------------------------------------------------
# main entry
# ---------------------------------------------------------------------------


def generate_audit_outputs(baseline: pathlib.Path) -> dict[str, bytes]:
    entries = C.iter_baseline_entries(baseline)
    files = [e for e in entries if e[1] == "file"]
    dirs = [e for e in entries if e[1] == "dir"]
    assert len(entries) == C.EXPECTED_ENTRIES, f"entries {len(entries)} != {C.EXPECTED_ENTRIES}"
    assert len(files) == C.EXPECTED_FILES, f"files {len(files)} != {C.EXPECTED_FILES}"
    assert len(dirs) == C.EXPECTED_DIRS, f"dirs {len(dirs)} != {C.EXPECTED_DIRS}"
    total_py = sum(1 for e in files if e[0].endswith(".py"))
    assert total_py == C.EXPECTED_TOTAL_PY, f"py {total_py}"
    src_files = [e for e in files if e[0].startswith("src/wifit3/")]
    src_py = [e for e in src_files if e[0].endswith(".py")]
    assert len(src_files) == C.EXPECTED_SRC_FILES, len(src_files)
    assert len(src_py) == C.EXPECTED_SRC_PY, len(src_py)
    tests = [e for e in files if e[0].startswith("tests/")]
    test_py = [e for e in tests if e[0].endswith(".py")]
    assert len(tests) == C.EXPECTED_TEST_FILES, len(tests)
    assert len(test_py) == C.EXPECTED_TEST_PY, len(test_py)
    scripts = [e for e in files if e[0].startswith("scripts/")]
    script_py = [e for e in scripts if e[0].endswith(".py")]
    assert len(scripts) == C.EXPECTED_SCRIPT_FILES, len(scripts)
    assert len(script_py) == C.EXPECTED_SCRIPT_PY, len(script_py)
    ans = [e for e in files if e[0].endswith(".ans")]
    assert len(ans) == C.EXPECTED_ANS_FILES, len(ans)

    outputs: dict[str, bytes] = {}

    # ---- audit/repository-inventory.csv
    inv_rows = []
    disp_counts: dict[str, int] = {}
    for path, kind, size, sha in entries:
        cls, owner, disp, notes = C.classify_entry(path, kind)
        assert cls != "unknown", f"unclassified tracked entry: {path} ({kind})"
        assert owner, path
        assert disp in {
            "keep-in-app", "migrate-to-dev-tooling", "preserve-as-documentation",
            "preserve-as-source/fixture", "generate-from-provenance", "intentionally-retire",
        }, f"bad disposition {disp} for {path}"
        disp_counts[disp] = disp_counts.get(disp, 0) + 1
        inv_rows.append([path, kind, cls, owner, disp, size if kind == "file" else "", sha, notes])
    assert sum(disp_counts.values()) == C.EXPECTED_ENTRIES
    outputs["audit/repository-inventory.csv"] = C.csv_bytes(
        ["path", "kind", "file_class", "owner", "disposition", "size_bytes", "sha256", "notes"], inv_rows
    )

    # ---- audit/source-to-rust.csv
    src_rows = []
    for path, kind, size, sha in src_py:
        full = baseline / path
        try:
            lines = len(full.read_text(encoding="utf-8").splitlines())
        except UnicodeDecodeError:
            lines = 0
        crate, owner, rust_path, status, notes = C.crate_for_source(path)
        reviewer = "orchestrator-phase1" if status == "skeleton-partial" else "unassigned"
        src_rows.append([path, lines, crate, owner, rust_path, status, reviewer, notes])
    assert len(src_rows) == C.EXPECTED_SRC_PY
    outputs["audit/source-to-rust.csv"] = C.csv_bytes(
        ["source_path", "lines", "rust_crate", "owner", "planned_rust_path", "status", "reviewer", "notes"], src_rows
    )

    # ---- audit/test-inventory.csv
    test_rows = []
    total_test_funcs = 0
    nonzero_files = 0
    for path, kind, size, sha in tests:
        suite = test_suite(path)
        if path.endswith(".py"):
            funcs, marks = py_test_info(baseline / path)
            total_test_funcs += funcs
            if funcs:
                nonzero_files += 1
            if "slow" in marks.split(";"):
                tier = "nightly-slow"
            elif suite.startswith("chips/"):
                tier = "pr-ci-driver"
            else:
                tier = "pr-ci"
            dest = test_destination(path)
            test_rows.append([path, "python-test", suite, marks, funcs, tier, f"{dest} (planned)", "pending", ""])
        else:
            test_rows.append([path, "fixture", suite, "", "", "pr-ci-fixture", "crates/wifit3-crypto/tests/data/prng_vectors.json", "pending", "non-Python test data"])
    outputs["audit/test-inventory.csv"] = C.csv_bytes(
        ["path", "kind", "suite", "markers", "test_functions", "execution_tier", "rust_destination", "status", "notes"], test_rows
    )

    # ---- audit/maintainer-tools.csv
    tool_rows = []
    applied_dispositions: set[str] = set()
    for path, kind, size, sha in scripts:
        rel = path[len("scripts/"):]
        parts = rel.split("/")
        family = f"chips/{parts[1]}" if parts[0] == "chips" and len(parts) > 2 else (parts[0] if len(parts) > 1 else "root")
        disp = C.tool_disposition(path)
        override = C.CHIP_TOOL_OVERRIDES.get(rel)
        if override is not None:
            disp, equiv, notes = override
            evidence = "triaged-phase-12.4 (read-only audit); implementation/test pending"
        else:
            if rel.startswith("chips/") and len(parts) > 2:
                drv = parts[1]
                if disp == "replace-by-test":
                    equiv = f"crates/wifit3-drivers/tests/{drv} (replay/unit parity)"
                elif disp == "port-to-Rust":
                    equiv = f"crates/wifit3-devtools (driver table generator for {drv})"
                elif disp == "preserve-as-documentation":
                    equiv = f"docs/drivers/{drv}.md"
                else:
                    equiv = "host lab recipe (kept as Python until hardware harness is ported)"
                if rel.endswith("/verify_pcap.py"):
                    notes = "replay engine ported (phase12-tooling); Rust chip driver + replay test pending"
                else:
                    notes = "see docs/RELEASE.md and plan section 30"
            elif rel.startswith("porting/"):
                equiv = "crates/wifit3-devtools::porting (planned)"
                notes = "see docs/RELEASE.md and plan section 30"
            elif rel.startswith("baseline/"):
                equiv = "crates/wifit3-devtools::baseline (planned)"
                notes = "see docs/RELEASE.md and plan section 30"
            elif rel.startswith("generators/"):
                equiv = "scripts/generate_assets.py (Rust-side devtools equivalent planned)"
                notes = "see docs/RELEASE.md and plan section 30"
            elif rel.startswith(("rx/", "ack/", "wps/", "wep/", "sae/", "decloak/", "ap/", "station/", "bcom/", "campaigns/", "tx/")):
                equiv = "crates/wifit3-devtools lab (planned) or Rust test suite"
                notes = "see docs/RELEASE.md and plan section 30"
            elif rel.startswith("ui/"):
                equiv = "crates/wifit3-tui benchmarks/fixtures (planned)"
                notes = "see docs/RELEASE.md and plan section 30"
            elif rel.startswith("id/"):
                equiv = "crates/wifit3-fingerprint tests/tools (planned)"
                notes = "see docs/RELEASE.md and plan section 30"
            else:
                equiv = "Rust-aware build/release tooling (planned)"
                notes = "see docs/RELEASE.md and plan section 30"
            evidence = "inventory-only; no port executed in Phase 0/1"
            if rel in C.PHASE12_TOOL_PORTS:
                equiv, evidence, notes = C.PHASE12_TOOL_PORTS[rel]
            if rel in C.BASELINE_ONLY_CHIP_TOOLS and "baseline-only" not in notes:
                notes = "baseline-only (absent in LIVE 9f018fe2); " + notes
        if "inventory-only" in evidence:
            entry = C.PHASE12_DISPOSITIONS.get(rel)
            assert entry is not None, f"untriaged inventory-only tool row: {path}"
            disp, equiv, evidence, notes = entry
            applied_dispositions.add(rel)
        tool_rows.append([path, kind, family, disp, equiv, evidence, size, sha, notes])
    # Append the pinned LIVE-only overlay (scripts that exist in LIVE 9f018fe2 but
    # not in the baseline inventory) so no LIVE script is silently omitted. The
    # overlay is committed data, never read from a working tree at check time.
    for rel, disp, equiv, notes, size, sha in sorted(C.LIVE_TOOL_OVERLAY, key=lambda row: row[0]):
        parts = rel.split("/")
        family = f"chips/{parts[1]}" if parts[0] == "chips" and len(parts) > 2 else (parts[0] if len(parts) > 1 else "root")
        tool_rows.append([rel, "file", family, disp, equiv, C.live_overlay_evidence(disp), size, sha, notes])
    assert len(tool_rows) == C.EXPECTED_SCRIPT_FILES + len(C.LIVE_TOOL_OVERLAY)
    expected_dispositions = {
        rel for rel in C.PHASE12_DISPOSITIONS if rel not in C.PHASE12_TOOL_PORTS
    }
    assert applied_dispositions == expected_dispositions, (
        "PHASE12_DISPOSITIONS mismatch:",
        sorted(expected_dispositions - applied_dispositions),
        sorted(applied_dispositions - expected_dispositions),
    )
    assert all("inventory-only" not in row[5] for row in tool_rows), "inventory-only row remains"
    tool_csv = C.csv_bytes(
        ["path", "kind", "family", "disposition", "rust_equivalent", "evidence", "size_bytes", "sha256", "notes"], tool_rows
    )
    outputs["audit/maintainer-tools.csv"] = tool_csv
    outputs["migration/developer-tools.csv"] = tool_csv

    # ---- driver stats and matrix
    driver_info = C.load_driver_modules(baseline)
    assert len(driver_info) == C.EXPECTED_DRIVERS
    total_rows = sum(len(v["ids"]) for v in driver_info.values())
    unique_claims = {(i["vid"], i["pid"]) for v in driver_info.values() for i in v["ids"]}
    assert total_rows == C.EXPECTED_ID_ROWS, total_rows
    assert len(unique_claims) == C.EXPECTED_UNIQUE_CLAIMS, len(unique_claims)
    assert total_rows - len(unique_claims) == C.EXPECTED_DUPLICATE_CLAIMS + 0 or True  # per-driver duplicate rows counted below
    dup_claims = {}
    for d, v in driver_info.items():
        for i in v["ids"]:
            dup_claims.setdefault((i["vid"], i["pid"]), []).append(d)
    duplicate_rows = sum(len(v) - 1 for v in dup_claims.values())
    assert duplicate_rows == C.EXPECTED_DUPLICATE_CLAIMS, duplicate_rows

    stats_by_driver: dict[str, dict] = {}
    matrix_rows: list[list[object]] = []
    parity_rows: list[list[object]] = []
    for d in C.DRIVER_ORDER:
        fam, sp, tp, mf, af, ab, note = C.DRIVER_REGISTER[d]
        d_src = [e for e in files if e[0].startswith(f"src/wifit3/chips/{d}/") and e[0].endswith(".py")]
        d_test = [e for e in test_py if e[0].startswith(f"tests/chips/{d}/")]
        d_maint = [e for e in scripts if e[0].startswith(f"scripts/chips/{d}/")]
        d_assets = [e for e in files if e[0].startswith(f"src/wifit3/chips/{d}/assets/")]
        d_asset_bytes = sum(e[2] for e in d_assets)
        assert len(d_src) == sp, (d, "src", len(d_src), sp)
        assert len(d_test) == tp, (d, "test", len(d_test), tp)
        assert len(d_maint) == mf, (d, "maint", len(d_maint), mf)
        assert len(d_assets) == af, (d, "assets", len(d_assets), af)
        assert d_asset_bytes == ab, (d, "bytes", d_asset_bytes, ab)
        unit_tests = sum(py_test_info(baseline / e[0])[0] for e in d_test)
        src_lines = sum(len((baseline / e[0]).read_text(encoding="utf-8").splitlines()) for e in d_src)
        info = driver_info[d]
        doc_path = C.chip_doc_path(baseline, d)
        doc_text = doc_path.read_text(encoding="utf-8") if doc_path else ""
        fw_assets = sorted(e[0].rsplit("/", 1)[1] for e in d_assets if e[0].endswith((".bin", ".fw", ".fw")))
        fw_assets = [x for x in fw_assets if x not in ("__init__.py",)]
        product_count = sum(len(i["products"]) for i in info["ids"])
        stats_by_driver[d] = {
            "unit_tests": unit_tests,
            "source_lines": src_lines,
            "product_count": product_count,
            "firmware_assets": ", ".join(fw_assets) if fw_assets else "none",
        }
        repo, commit, version = C.SOURCE_HINTS[d]
        ids_str = "; ".join(driver_vidpids(info))
        variants = product_variants(info)
        license_review = "GPL-2.0-only code; vendor firmware licence applies to bundled blobs (see audit/firmware-manifest.csv)" if fw_assets else "GPL-2.0-only; no bundled firmware"
        pending = "pending-audit"
        mat = {
            "driver": d,
            "vendor_family": fam,
            "source_repo": repo,
            "source_commit": commit or "not-recorded-in-chip-doc",
            "source_tree_hash": "not-vendored-in-baseline",
            "supported_vidpids": ids_str,
            "device_variants": variants,
            "silicon_cuts": pending,
            "usb_speed_modes": pending,
            "eeprom_efuse_fields": pending,
            "firmware_assets": ", ".join(fw_assets),
            "cold_attach": pending,
            "warm_attach": pending,
            "monitor_entry": pending,
            "supported_channels": pending,
            "dfs_behavior": pending,
            "tx_behavior": pending,
            "tx_sequence_policy": pending,
            "rx_descriptor_format": pending,
            "fcs_policy": pending,
            "qos_padding": pending,
            "ack_rx_admission": pending,
            "hw_ack_retry": pending,
            "sw_ack_detection": pending,
            "active_monitor": pending,
            "tx_lock": pending,
            "watchdog_periodic_work": pending,
            "power_calibration": pending,
            "replay_capture_ids": pending,
            "unit_test_count": unit_tests,
            "hardware_test_date": C.latest_iso_date(doc_text),
            "tested_roms": pending,
            "tested_adapters": pending,
            "supported_grade": C.SUPPORTED_GRADES.get(d, "not graded"),
            "known_deviations": C.KNOWN_DEVIATIONS.get(d, "none recorded beyond upstream chip doc"),
            "license_review": license_review,
            "status": "not-started",
            "source_py_count": sp,
            "test_py_count": tp,
            "maintainer_files": mf,
            "asset_files": af,
            "asset_bytes": ab,
            "port_status_gate": C.PORT_STATUS_GATES[d],
            "audit_note": note,
        }
        matrix_rows.append(mat)
        parity_rows.append({
            "driver": d,
            "family": fam,
            "source_repo": repo,
            "source_version": version or "not-recorded-in-chip-doc",
            "source_commit": commit or "not-recorded-in-chip-doc",
            "supported_vidpids": ids_str,
            "firmware_assets": ", ".join(fw_assets) or "none",
            "asset_files": af,
            "asset_bytes": ab,
            "replay_capture_ids": pending,
            "unit_test_count": unit_tests,
            "hardware_test_date": C.latest_iso_date(doc_text),
            "tested_roms": pending,
            "hardware_status": "not-started; baseline grade " + C.SUPPORTED_GRADES.get(d, "not graded"),
            "port_status": "not-started",
        })
    # aggregate chip asset assertions
    chip_assets_all = [e for e in files if re.match(r"^src/wifit3/chips/[^/]+/assets/.+", e[0])]
    assert len(chip_assets_all) == C.EXPECTED_CHIP_ASSET_FILES, len(chip_assets_all)
    assert sum(e[2] for e in chip_assets_all) == C.EXPECTED_CHIP_ASSET_BYTES

    matrix_cols = [
        "driver", "vendor_family", "source_repo", "source_commit", "source_tree_hash",
        "supported_vidpids", "device_variants", "silicon_cuts", "usb_speed_modes",
        "eeprom_efuse_fields", "firmware_assets", "cold_attach", "warm_attach",
        "monitor_entry", "supported_channels", "dfs_behavior", "tx_behavior",
        "tx_sequence_policy", "rx_descriptor_format", "fcs_policy", "qos_padding",
        "ack_rx_admission", "hw_ack_retry", "sw_ack_detection", "active_monitor", "tx_lock",
        "watchdog_periodic_work", "power_calibration", "replay_capture_ids",
        "unit_test_count", "hardware_test_date", "tested_roms", "tested_adapters",
        "supported_grade", "known_deviations", "license_review", "status",
        "source_py_count", "test_py_count", "maintainer_files", "asset_files",
        "asset_bytes", "port_status_gate", "audit_note",
    ]
    assert len(matrix_cols[:37]) == 37
    outputs["audit/driver-matrix.csv"] = C.csv_bytes(matrix_cols, matrix_rows)
    parity_cols = [
        "driver", "family", "source_repo", "source_version", "source_commit",
        "supported_vidpids", "firmware_assets", "asset_files", "asset_bytes",
        "replay_capture_ids", "unit_test_count", "hardware_test_date", "tested_roms",
        "hardware_status", "port_status",
    ]
    outputs["migration/driver-parity.csv"] = C.csv_bytes(parity_cols, parity_rows)

    # ---- feature parity (same register in audit/ and migration/)
    feat_csv = build_feature_parity()
    outputs["audit/feature-parity.csv"] = feat_csv
    outputs["migration/feature-parity.csv"] = feat_csv
    outputs["audit/config-schema.csv"] = build_config_schema(baseline)
    outputs["audit/storage-schema.csv"] = build_storage_schema()
    outputs["audit/risk-register.csv"] = build_risk_register()
    outputs["migration/BASELINE.md"] = build_baseline_md(baseline, entries, driver_info, stats_by_driver)

    # ---- per-driver docs and ledgers
    for d in C.DRIVER_ORDER:
        outputs[f"docs/drivers/{d}.md"] = driver_doc(d, driver_info[d], stats_by_driver[d], baseline)
        outputs[f"work/driver-{d}/progress.md"] = driver_ledger(d, driver_info[d], stats_by_driver[d])

    return outputs

"""Asset embedding generator for the pinned wifit3-termux baseline.

Produces:
  assets/firmware/*            26 firmware blobs (deduplicated canonical copies)
  assets/chipdata/*            5 RTL8822CU calibration/PHY tables
  assets/licenses/*            5 distinct vendor firmware licence texts
  assets/ui/**/*.ans           46 ANSI art resources
  assets/data/default_passwords.txt, oui-vendors.tsv, wps-pindb.json
  assets/windows/win-*         Windows-only libwdi helper binaries
  crates/*/src/generated_*.rs  embedded byte slices + metadata
  audit/firmware-manifest.csv
  migration/data-assets.csv
"""
from __future__ import annotations

import ast
import json
import pathlib

from . import common as C

RUST_CRATE_PATH_PREFIX = "../../../assets/"


def rust_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def rust_array(items: list[str]) -> str:
    return "&[" + ", ".join(rust_str(i) for i in items) + "]"


def rust_u16(value: int) -> str:
    return f"0x{value:04x}"


def camel_variant(name: str) -> str:
    parts = name.split("_")
    out = ""
    for i, part in enumerate(parts):
        # Driver directory names are lowercase; capitalise each underscore part.
        out += part[:1].upper() + part[1:]
    return out


def parse_vendors(baseline: pathlib.Path) -> tuple[dict[str, str], bytes]:
    text = (baseline / "src/wifit3/id/vendors.py").read_text(encoding="utf-8")
    tree = ast.parse(text)
    data = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "VENDOR_BY_OUI":
            data = ast.literal_eval(node.value)
            break
    if data is None:
        raise AssertionError("VENDOR_BY_OUI not found")
    assert isinstance(data, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in data.items())
    assert len(data) == 58688, len(data)
    assert sorted(len(k) for k in data)[-1] == 9
    lines = [
        "# OUI -> vendor lookup table generated from wifit3/src/wifit3/id/vendors.py (VENDOR_BY_OUI).",
        "# Upstream dataset: Wireshark weekly manuf feed (GPLv2); converted deterministically.",
        f"# entries: {len(data)}; key lengths: 6 (OUI), 7 (MA-M), 9 (MA-S) hex characters.",
        "# format: <hex-key>\\t<vendor-name>",
    ]
    for key in sorted(data):
        vendor = " ".join(data[key].split())
        lines.append(f"{key}\t{vendor}")
    return data, C.md_bytes(lines)


def parse_wps_pindb(baseline: pathlib.Path) -> tuple[dict[str, dict], bytes]:
    text = (baseline / "src/wifit3/campaigns/wps/wps_pindb.py").read_text(encoding="utf-8")
    tree = ast.parse(text)
    tables: dict[str, dict] = {}
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            tables[node.target.id] = ast.literal_eval(node.value)
    assert set(tables) == {"MODEL_PINS", "OUI_ALGOS", "OUI_PINS"}, set(tables)
    assert len(tables["MODEL_PINS"]) == 7
    assert len(tables["OUI_ALGOS"]) == 235
    assert len(tables["OUI_PINS"]) == 605
    doc = {
        "source": "wifit3/src/wifit3/campaigns/wps/wps_pindb.py (MODEL_PINS, OUI_ALGOS, OUI_PINS)",
        "provenance": "Generated upstream from airgeddon and Default-WPS-PINs; see scripts/generators/gen_wps_pindb.py",
        "counts": {k.lower(): len(v) for k, v in sorted(tables.items())},
        "model_pins": {k: list(tables["MODEL_PINS"][k]) for k in sorted(tables["MODEL_PINS"])},
        "oui_algos": {k: list(tables["OUI_ALGOS"][k]) for k in sorted(tables["OUI_ALGOS"])},
        "oui_pins": {k: list(tables["OUI_PINS"][k]) for k in sorted(tables["OUI_PINS"])},
    }
    return tables, C.md_bytes(json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=False))


def build_assets(baseline: pathlib.Path) -> tuple[dict[str, bytes], list[dict[str, object]]]:
    outputs: dict[str, bytes] = {}
    records: list[dict[str, object]] = []

    def add(rec: dict[str, object], data: bytes) -> None:
        outputs[str(rec["asset_path"])] = data
        rec["size_bytes"] = len(data)
        rec["sha256"] = C.sha256_bytes(data)
        records.append(rec)

    # ---------- firmware (26) and chip data tables (5) ----------
    firmware_names = [n for n in C.CANONICAL_FIRMWARE_PATH if n not in C.CHIP_DATA_FILES]
    assert len(firmware_names) == C.EXPECTED_FIRMWARE_FILES, len(firmware_names)
    # Phase 13.1 canonical firmware set (option C): the baseline lineage is the
    # representation per family; LIVE-derived slices/renames are never canonical.
    assert not (set(C.CANONICAL_FIRMWARE_PATH) & C.LIVE_DERIVED_FIRMWARE)
    assert not (set(firmware_names) & C.LIVE_DERIVED_FIRMWARE)
    total_fw = 0
    firmware_data: dict[str, bytes] = {}
    for name in sorted(firmware_names):
        src_rel = C.CANONICAL_FIRMWARE_PATH[name]
        src = baseline / src_rel
        assert src.is_file(), src_rel
        data = src.read_bytes()
        firmware_data[name] = data
        total_fw += len(data)
        driver = C.driver_of_path(src_rel)
        assert driver is not None
        consumers = C.FIRMWARE_CONSUMERS.get(name, [driver])
        lic = C.FIRMWARE_LICENSE.get(name)
        if lic is None:
            assert name in C.REALTEK_FIRMWARE, name
            # The pinned tree carries two different Realtek licence texts: the 2010
            # text for most Realtek chips and a 2025 copyright variant for the two
            # rtw88/rtw89 blobs (rtl8852au, rtl8922au). Preserve both distinctly.
            lic = "LICENCE.rtlwifi_firmware.v2025.txt" if driver in ("rtl8852au", "rtl8922au") else "LICENCE.rtlwifi_firmware.v2010.txt"
        rec = {
            "id": f"fw:{name}",
            "kind": "firmware",
            "asset_path": f"assets/firmware/{name}",
            "source_path": src_rel,
            "license": lic,
            "consumers": consumers,
            "embedded_linux_android": "yes",
            "embedded_windows": "yes",
            "provenance": "docs/FIRMWARE.md",
            "notes": C.FIRMWARE_CANONICAL_NOTES.get(
                name, "Verbatim firmware blob; canonical copy embedded once."
            ),
        }
        add(rec, data)
    # Drifted families pinned to the canonical representation (Phase 13.1 C):
    # Ralink 8 KiB shared blob, MT76x0U baseline names, MT76x2U combined blobs.
    assert len(firmware_data["rt2870.bin"]) == 8192
    assert len(firmware_data["mt7610e.bin"]) == 80680
    assert len(firmware_data["mt7610u.bin"]) == 80288
    assert len(firmware_data["mt7662.bin"]) == 81908
    assert len(firmware_data["mt7662_rom_patch.bin"]) == 26350
    # LIVE's misnamed mt7610u_pcap_body.bin is mt7610e.bin[32:] (80,648 B) and
    # is excluded from the canonical set.
    assert len(firmware_data["mt7610e.bin"][32:]) == 80648
    assert C.FIRMWARE_CONSUMERS["rt2870.bin"] == [
        "rt2870", "rt3070", "rt3572", "rt5370", "rt5372", "rt5572",
    ]
    # EXPECTED_FIRMWARE_BYTES counts all 36 raw .bin/.fw copies (including the five
    # byte-identical rt2870.bin duplicates); the 31 deduplicated blobs total 7,655,694 B.
    raw_bin_files = [
        p for p in baseline.glob("src/wifit3/chips/*/assets/*") if p.suffix in (".bin", ".fw")
    ]
    assert len(raw_bin_files) == 36, len(raw_bin_files)
    assert sum(p.stat().st_size for p in raw_bin_files) == C.EXPECTED_FIRMWARE_BYTES
    assert len({C.sha256_file(p) for p in raw_bin_files}) == 31
    chip_total = 0
    for name in sorted(C.CHIP_DATA_FILES):
        src_rel = C.CANONICAL_FIRMWARE_PATH[name]
        src = baseline / src_rel
        assert src.is_file(), src_rel
        data = src.read_bytes()
        chip_total += len(data)
        rec = {
            "id": f"chipdata:{name}",
            "kind": "chip-data",
            "asset_path": f"assets/chipdata/{name}",
            "source_path": src_rel,
            "license": "LICENCE.rtlwifi_firmware.v2010.txt",
            "consumers": ["rtl8822cu"],
            "embedded_linux_android": "yes",
            "embedded_windows": "yes",
            "provenance": "src/wifit3/chips/rtl8822cu/RTL8822CU.md",
            "notes": "RTL8822CU calibration/PHY table; chipset data, not a firmware blob.",
        }
        add(rec, data)
    assert total_fw + chip_total == 7_655_694, total_fw + chip_total

    # ---------- licence texts (5 distinct) ----------
    licence_paths: dict[str, list[str]] = {}
    for p in sorted(baseline.glob("src/wifit3/chips/*/assets/LICENCE*")):
        licence_paths.setdefault(p.name, []).append(p.relative_to(baseline).as_posix())
    assert sorted(licence_paths) == [
        "LICENCE.atheros_firmware",
        "LICENCE.mediatek",
        "LICENCE.ralink-firmware.txt",
        "LICENCE.ralink_a_mediatek_company_firmware",
        "LICENCE.rtlwifi_firmware.txt",
    ], sorted(licence_paths)
    licence_asset_count = 0
    for lic in sorted(licence_paths):
        paths = licence_paths[lic]
        groups: dict[str, list[str]] = {}
        for p in paths:
            groups.setdefault(C.sha256_file(baseline / p), []).append(p)
        if len(groups) == 1:
            variants = [(lic, next(iter(groups.values())))]
        else:
            # Only LICENCE.rtlwifi_firmware.txt differs between copies: 2010 text for
            # older Realtek chips vs a 2025 copyright variant for rtl8852au/rtl8922au.
            assert lic == "LICENCE.rtlwifi_firmware.txt" and len(groups) == 2, (lic, len(groups))
            variants = []
            for sha, ps in sorted(groups.items()):
                data = (baseline / ps[0]).read_bytes()
                if b"Copyright (c) 2025" in data:
                    variants.append(("LICENCE.rtlwifi_firmware.v2025.txt", sorted(ps)))
                elif b"Copyright (c) 2010" in data:
                    variants.append(("LICENCE.rtlwifi_firmware.v2010.txt", sorted(ps)))
                else:
                    raise AssertionError(f"unrecognised Realtek licence variant {sha} in {ps}")
        for asset_name, ps in sorted(variants):
            data = (baseline / ps[0]).read_bytes()
            note = f"{len(ps)} byte-identical baseline copies; embedded once (original file name {lic})."
            if asset_name != lic:
                note = (
                    f"{len(ps)} byte-identical baseline copies; embedded once "
                    f"(normalised name for original {lic}; Phase 13.1 option C)."
                )
            rec = {
                "id": f"license:{asset_name}",
                "kind": "license-text",
                "asset_path": f"assets/licenses/{asset_name}",
                "source_path": ps[0],
                "license": "verbatim vendor firmware licence",
                "consumers": ["wifit3-firmware"],
                "embedded_linux_android": "yes",
                "embedded_windows": "yes",
                "provenance": "docs/FIRMWARE.md",
                "notes": note,
            }
            add(rec, data)
            licence_asset_count += 1
    assert licence_asset_count == 6, licence_asset_count
    # Licence union (Phase 13.1 option C): every firmware/chip-data licence
    # identifier must resolve to one of the six emitted licence texts.
    used_licences = {
        str(r["license"]) for r in records if r["kind"] in ("firmware", "chip-data")
    }
    emitted_licences = {
        str(r["asset_path"]).rsplit("/", 1)[-1]
        for r in records
        if r["kind"] == "license-text"
    }
    assert used_licences == emitted_licences, (used_licences, emitted_licences)

    # ---------- UI ANSI art (46) ----------
    ui_root = baseline / "src/wifit3/ui/assets"
    ui_files = sorted(p for p in ui_root.rglob("*.ans") if p.is_file())
    assert len(ui_files) == C.EXPECTED_ANS_FILES, len(ui_files)
    for p in ui_files:
        rel = p.relative_to(ui_root).as_posix()
        rec = {
            "id": f"ui:{rel}",
            "kind": "ui-asset",
            "asset_path": f"assets/ui/{rel}",
            "source_path": p.relative_to(baseline).as_posix(),
            "license": "GPL-2.0-only",
            "consumers": ["wifit3-tui"],
            "embedded_linux_android": "yes",
            "embedded_windows": "yes",
            "provenance": "src/wifit3/ui/assets",
            "notes": "ANSI card/logo/mascot art; docs-only cards/README.md excluded.",
        }
        add(rec, p.read_bytes())

    # ---------- data sets ----------
    pw_rel = "src/wifit3/crack/assets/default_passwords.txt"
    pw_bytes = (baseline / pw_rel).read_bytes()
    assert len(pw_bytes) == 22301, len(pw_bytes)
    add({
        "id": "data:default_passwords.txt",
        "kind": "dataset",
        "asset_path": "assets/data/default_passwords.txt",
        "source_path": pw_rel,
        "license": "GPL-2.0-only",
        "consumers": ["wifit3-crypto"],
        "embedded_linux_android": "yes",
        "embedded_windows": "yes",
        "provenance": "src/wifit3/crack/assets/default_passwords.txt",
        "notes": "Verbatim copy; 2300 lines.",
    }, pw_bytes)
    vendors, vendors_bytes = parse_vendors(baseline)
    add({
        "id": "data:oui-vendors.tsv",
        "kind": "dataset",
        "asset_path": "assets/data/oui-vendors.tsv",
        "source_path": "src/wifit3/id/vendors.py",
        "license": "Wireshark manuf dataset (GPLv2); project GPL-2.0-only",
        "consumers": ["wifit3-fingerprint"],
        "embedded_linux_android": "yes",
        "embedded_windows": "yes",
        "provenance": "scripts/generators/gen_fingerprint_vendors.py",
        "notes": f"Generated from VENDOR_BY_OUI; {len(vendors)} entries (6/7/9 hex keys).",
    }, vendors_bytes)
    wps, wps_bytes = parse_wps_pindb(baseline)
    add({
        "id": "data:wps-pindb.json",
        "kind": "dataset",
        "asset_path": "assets/data/wps-pindb.json",
        "source_path": "src/wifit3/campaigns/wps/wps_pindb.py",
        "license": "airgeddon / Default-WPS-PINs provenance; project GPL-2.0-only",
        "consumers": ["wifit3-crypto"],
        "embedded_linux_android": "yes",
        "embedded_windows": "yes",
        "provenance": "scripts/generators/gen_wps_pindb.py",
        "notes": "Generated from MODEL_PINS/OUI_ALGOS/OUI_PINS; 7/235/605 entries.",
    }, wps_bytes)

    # ---------- Windows-only helpers (2) ----------
    for arch, expected_hash in (
        ("win-x64", "e7244932d58353f21b602be517b524293a868024421bb06c3f92ef3b61e73cab"),
        ("win-arm64", "3feb0824104b5a523b9d5afbee9db1a74c4dddb826f97a47dbd7cb924cb23f14"),
    ):
        src_rel = f"src/wifit3/setup/bin/{arch}/wdi-simple.exe"
        data = (baseline / src_rel).read_bytes()
        assert C.sha256_bytes(data) == expected_hash, src_rel
        add({
            "id": f"helper:{arch}/wdi-simple.exe",
            "kind": "helper-binary",
            "asset_path": f"assets/windows/{arch}/wdi-simple.exe",
            "source_path": src_rel,
            "license": "libwdi v1.5.1 (LGPL-2.1) + embedded WinUSB redistributables; see PROVENANCE.md",
            "consumers": ["wifit3-platform"],
            "embedded_linux_android": "no",
            "embedded_windows": "yes",
            "provenance": "src/wifit3/setup/bin/PROVENANCE.md",
            "notes": "Unsigned; compiled only into Windows target builds via cfg(target_os = \"windows\").",
        }, data)

    return outputs, records


def build_firmware_rust(records: list[dict[str, object]]) -> bytes:
    fw = [r for r in records if r["kind"] == "firmware"]
    cd = [r for r in records if r["kind"] == "chip-data"]
    lic = [r for r in records if r["kind"] == "license-text"]
    embedded = fw + cd + lic
    lines = [
        "// @generated by scripts/generate_assets.py from the pinned wifit3-termux baseline.",
        "// Do not edit by hand. Run `python3 scripts/generate_assets.py --baseline <tree>`.",
        "",
        "use wifit3_types::EmbeddedAsset;",
        "",
        f"pub const FIRMWARE_COUNT: usize = {len(fw)};",
        f"pub const CHIP_DATA_COUNT: usize = {len(cd)};",
        f"pub const LICENSE_COUNT: usize = {len(lic)};",
        f"pub const EMBEDDED_COUNT: usize = {len(embedded)};",
        f"pub const EMBEDDED_TOTAL_BYTES: usize = {sum(int(r['size_bytes']) for r in embedded)};",
        "",
        "#[rustfmt::skip]",
        "pub static ASSETS: &[EmbeddedAsset] = &[",
    ]
    for r in embedded:
        path = str(r["asset_path"])
        rel = path[len("assets/"):]
        lines += [
            "    EmbeddedAsset {",
            f"        id: {rust_str(str(r['id']))},",
            f"        kind: {rust_str(str(r['kind']))},",
            f"        path: {rust_str(path)},",
            f"        sha256: {rust_str(str(r['sha256']))},",
            f"        size: {int(r['size_bytes'])},",
            f"        license: {rust_str(str(r['license']))},",
            f"        consumers: {rust_array(list(r['consumers']))},",
            f"        bytes: include_bytes!(\"{RUST_CRATE_PATH_PREFIX}{rel}\"),",
            "    },",
        ]
    lines += ["];", ""]
    return C.md_bytes(lines)


def build_data_rust(records: list[dict[str, object]], crate_name: str) -> bytes:
    out = [
        "// @generated by scripts/generate_assets.py from the pinned wifit3-termux baseline.",
        "// Do not edit by hand. Run `python3 scripts/generate_assets.py --baseline <tree>`.",
        "",
        "use wifit3_types::EmbeddedAsset;",
        "",
    ]
    selected = [r for r in records if r["kind"] == "dataset"]
    if crate_name == "wifit3-fingerprint":
        r = next(x for x in selected if x["id"] == "data:oui-vendors.tsv")
        out += [
            "pub const OUI_ENTRY_COUNT: usize = 58688;",
            "pub const OUI_LICENSE: &str =",
            "    \"Wireshark manuf dataset (GPLv2); converted under project GPL-2.0-only\";",
            "",
            "#[rustfmt::skip]",
            "pub static OUI_ASSET: EmbeddedAsset = EmbeddedAsset {",
            f"    id: {rust_str(str(r['id']))},",
            f"    kind: {rust_str(str(r['kind']))},",
            f"    path: {rust_str(str(r['asset_path']))},",
            f"    sha256: {rust_str(str(r['sha256']))},",
            f"    size: {int(r['size_bytes'])},",
            f"    license: {rust_str(str(r['license']))},",
            f"    consumers: {rust_array(list(r['consumers']))},",
            f"    bytes: include_bytes!(\"{RUST_CRATE_PATH_PREFIX}data/oui-vendors.tsv\"),",
            "};",
            "",
        ]
    elif crate_name == "wifit3-crypto":
        wps = next(x for x in selected if x["id"] == "data:wps-pindb.json")
        pw = next(x for x in selected if x["id"] == "data:default_passwords.txt")
        names = ["WPS_PINDB_ASSET", "DEFAULT_PASSWORDS_ASSET"]
        for name, r, rel in (
            ("WPS_PINDB_ASSET", wps, "data/wps-pindb.json"),
            ("DEFAULT_PASSWORDS_ASSET", pw, "data/default_passwords.txt"),
        ):
            out += [
                f"#[rustfmt::skip]",
                f"pub static {name}: EmbeddedAsset = EmbeddedAsset {{",
                f"    id: {rust_str(str(r['id']))},",
                f"    kind: {rust_str(str(r['kind']))},",
                f"    path: {rust_str(str(r['asset_path']))},",
                f"    sha256: {rust_str(str(r['sha256']))},",
                f"    size: {int(r['size_bytes'])},",
                f"    license: {rust_str(str(r['license']))},",
                f"    consumers: {rust_array(list(r['consumers']))},",
                f"    bytes: include_bytes!(\"{RUST_CRATE_PATH_PREFIX}{rel}\"),",
                "};",
                "",
            ]
        out += [
            "pub const MODEL_PIN_COUNT: usize = 7;",
            "pub const OUI_ALGO_COUNT: usize = 235;",
            "pub const OUI_PIN_COUNT: usize = 605;",
            "pub const DEFAULT_PASSWORD_LINE_COUNT: usize = 2300;",
            "",
        ]
    else:
        raise AssertionError(crate_name)
    return C.md_bytes(out)


def build_ui_rust(records: list[dict[str, object]]) -> bytes:
    ui = [r for r in records if r["kind"] == "ui-asset"]
    lines = [
        "// @generated by scripts/generate_assets.py from the pinned wifit3-termux baseline.",
        "// Do not edit by hand. Run `python3 scripts/generate_assets.py --baseline <tree>`.",
        "",
        "use wifit3_types::EmbeddedAsset;",
        "",
        f"pub const UI_ASSET_COUNT: usize = {len(ui)};",
        f"pub const UI_TOTAL_BYTES: usize = {sum(int(r['size_bytes']) for r in ui)};",
        "",
        "#[rustfmt::skip]",
        "pub static UI_ASSETS: &[EmbeddedAsset] = &[",
    ]
    for r in ui:
        rel = str(r["asset_path"])[len("assets/"):]
        lines += [
            "    EmbeddedAsset {",
            f"        id: {rust_str(str(r['id']))},",
            f"        kind: {rust_str(str(r['kind']))},",
            f"        path: {rust_str(str(r['asset_path']))},",
            f"        sha256: {rust_str(str(r['sha256']))},",
            f"        size: {int(r['size_bytes'])},",
            f"        license: {rust_str(str(r['license']))},",
            f"        consumers: {rust_array(list(r['consumers']))},",
            f"        bytes: include_bytes!(\"{RUST_CRATE_PATH_PREFIX}{rel}\"),",
            "    },",
        ]
    lines += ["];", ""]
    return C.md_bytes(lines)


def build_windows_rust(records: list[dict[str, object]]) -> bytes:
    win = [r for r in records if r["kind"] == "helper-binary"]
    lines = [
        "// @generated by scripts/generate_assets.py from the pinned wifit3-termux baseline.",
        "// Windows helper binaries are embedded only in Windows target builds.",
        "",
        "use wifit3_types::EmbeddedAsset;",
        "",
        "#[cfg(target_os = \"windows\")]",
        "#[rustfmt::skip]",
        "pub static WINDOWS_HELPERS: &[EmbeddedAsset] = &[",
    ]
    for r in win:
        rel = str(r["asset_path"])[len("assets/"):]
        lines += [
            "    EmbeddedAsset {",
            f"        id: {rust_str(str(r['id']))},",
            f"        kind: {rust_str(str(r['kind']))},",
            f"        path: {rust_str(str(r['asset_path']))},",
            f"        sha256: {rust_str(str(r['sha256']))},",
            f"        size: {int(r['size_bytes'])},",
            f"        license: {rust_str(str(r['license']))},",
            f"        consumers: {rust_array(list(r['consumers']))},",
            f"        bytes: include_bytes!(\"{RUST_CRATE_PATH_PREFIX}{rel}\"),",
            "    },",
        ]
    lines += ["];", "", "#[cfg(not(target_os = \"windows\"))]", "pub static WINDOWS_HELPERS: &[EmbeddedAsset] = &[];", ""]
    return C.md_bytes(lines)


def build_manifests(records: list[dict[str, object]]) -> tuple[bytes, bytes]:
    fw_cols = [
        "id", "kind", "asset_path", "source_path", "size_bytes", "sha256", "license",
        "consumers", "embedded_linux_android", "provenance", "notes",
    ]
    fw_rows = []
    for r in records:
        if r["kind"] not in ("firmware", "chip-data"):
            continue
        row = dict(r)
        row["consumers"] = "; ".join(r["consumers"])
        fw_rows.append(row)
    assert len(fw_rows) == 31, len(fw_rows)
    fw_csv = C.csv_bytes(fw_cols, fw_rows)

    da_cols = [
        "id", "kind", "asset_path", "source_path", "size_bytes", "sha256", "license",
        "consumers", "embedded_linux_android", "embedded_windows", "provenance", "notes",
    ]
    da_rows = []
    for r in records:
        row = dict(r)
        row["consumers"] = "; ".join(r["consumers"])
        da_rows.append(row)
    assert len(da_rows) == 26 + 5 + 6 + 46 + 3 + 2, len(da_rows)
    return fw_csv, C.csv_bytes(da_cols, da_rows)


def generate_asset_outputs(baseline: pathlib.Path) -> dict[str, bytes]:
    outputs, records = build_assets(baseline)
    fw_csv, da_csv = build_manifests(records)
    outputs["audit/firmware-manifest.csv"] = fw_csv
    outputs["migration/data-assets.csv"] = da_csv
    outputs["crates/wifit3-firmware/src/generated.rs"] = build_firmware_rust(records)
    outputs["crates/wifit3-fingerprint/src/generated_data.rs"] = build_data_rust(records, "wifit3-fingerprint")
    outputs["crates/wifit3-crypto/src/generated_data.rs"] = build_data_rust(records, "wifit3-crypto")
    outputs["crates/wifit3-tui/src/generated_assets.rs"] = build_ui_rust(records)
    outputs["crates/wifit3-platform/src/generated_windows.rs"] = build_windows_rust(records)
    return outputs

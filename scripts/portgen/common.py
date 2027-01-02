"""Shared constants, baseline scanning and routing rules for the Phase 0/1 generators.

Everything in this module is deterministic and stdlib-only so CI can regenerate the
audit registers from the pinned upstream commit without installing Rust or Python
project dependencies.
"""
from __future__ import annotations

import hashlib
import importlib
import io
import csv
import os
import pathlib
import re
import sys
import types

from .phase12_dispositions import PHASE12_DISPOSITIONS

PINNED_COMMIT = "64be4a3eb8762434f60c7aa3d65e4a51cb464a80"
SOURCE_URL = "https://github.com/OliverRhyme/wifit3-termux"
BASELINE_VERSION = "0.9.0+termux.1"
RUST_VERSION = "0.9.0+termux.1"
RUST_TOOLCHAIN = "1.101.0"

EXPECTED_ENTRIES = 1910
EXPECTED_FILES = 1708
EXPECTED_DIRS = 202
EXPECTED_TOTAL_PY = 1454
EXPECTED_SRC_PY = 744
EXPECTED_SRC_FILES = 888
EXPECTED_TEST_FILES = 518
EXPECTED_TEST_PY = 517
EXPECTED_SCRIPT_FILES = 205
EXPECTED_SCRIPT_PY = 192
EXPECTED_DRIVERS = 27
EXPECTED_SHARED_BASES = 2
EXPECTED_ID_ROWS = 416
EXPECTED_UNIQUE_CLAIMS = 413
EXPECTED_DUPLICATE_CLAIMS = 3
EXPECTED_DRIVER_SOURCE_PY = 506
EXPECTED_DRIVER_TEST_PY = 322
EXPECTED_CHIP_MAINTAINER_FILES = 127
EXPECTED_CHIP_ASSET_FILES = 64
EXPECTED_CHIP_ASSET_BYTES = 7755139
EXPECTED_ANS_FILES = 46
EXPECTED_FIRMWARE_FILES = 26
EXPECTED_FIRMWARE_BYTES = 7696654

# Order follows the per-driver register in RUST_PORTING_PLAN.md section 23.
# (family, source_py, test_py, maintainer_files, asset_files, asset_bytes, audit_note)
DRIVER_REGISTER = {
    "ar9271_v2": ("Atheros", 25, 36, 5, 2, 52954, "supported hardware section; verify per-card matrix"),
    "mt7601u": ("MediaTek", 18, 12, 9, 2, 47512, "supported hardware section; verify burst-drop known issue"),
    "mt76x0u": ("MediaTek", 17, 20, 7, 3, 161529, "supported hardware section"),
    "mt76x2u": ("MediaTek", 15, 19, 5, 3, 110358, "supported hardware section; intermittent LOAD_CR known issue"),
    "mt7921au": ("MediaTek", 16, 5, 8, 6, 894884, "supported hardware section"),
    "mt7925au": ("MediaTek", 11, 4, 2, 3, 1445321, "supported hardware section"),
    "rt2500usb": ("Ralink", 10, 5, 2, 0, 0, "supported hardware section"),
    "rt2870": ("Ralink", 14, 5, 3, 2, 10295, "supported hardware section"),
    "rt3070": ("Ralink", 15, 7, 3, 2, 10295, "supported hardware section"),
    "rt3572": ("Ralink", 14, 8, 1, 2, 10295, "unsupported/untested in SUPPORTED-HARDWARE.md"),
    "rt5370": ("Ralink", 14, 6, 1, 2, 10295, "supported hardware section"),
    "rt5372": ("Ralink", 14, 7, 2, 2, 10295, "supported hardware section"),
    "rt5572": ("Ralink", 16, 7, 3, 2, 10295, "supported hardware section"),
    "rtl8187": ("Realtek", 12, 6, 2, 0, 0, "supported hardware section; TX lock known issue"),
    "rtl8188eus_dkms": ("Realtek", 26, 20, 5, 2, 17377, "supported hardware section"),
    "rtl8188ftv_dkms": ("Realtek", 37, 24, 4, 2, 23135, "supported hardware section"),
    "rtl8192cu": ("Realtek", 22, 7, 1, 4, 50463, "supported hardware section"),
    "rtl8192eu": ("Realtek", 10, 7, 6, 2, 34401, "supported hardware section"),
    "rtl8192fu": ("Realtek", 10, 7, 4, 2, 33251, "supported hardware section"),
    "rtl8812au_dkms": ("Realtek", 20, 6, 7, 2, 29145, "supported hardware section"),
    "rtl8814au_dkms": ("Realtek", 28, 17, 14, 2, 70435, "supported hardware section"),
    "rtl8821au_dkms": ("Realtek", 23, 14, 7, 2, 32995, "documented Android tested adapter family; test matrix still narrow"),
    "rtl8821cu_dkms": ("Realtek", 28, 13, 3, 2, 141099, "supported hardware section; silicon MAC known issue"),
    "rtl8822bu_dkms": ("Realtek", 30, 13, 2, 2, 163355, "supported hardware section; product identity ambiguity"),
    "rtl8822cu": ("Realtek", 23, 18, 5, 7, 573051, "supported hardware section"),
    "rtl8852au": ("Realtek", 24, 21, 5, 2, 1960763, "supported hardware section"),
    "rtl8922au": ("Realtek", 14, 8, 11, 2, 1851341, "supported hardware section"),
}
DRIVER_ORDER = list(DRIVER_REGISTER)

SHARED_BASES = {
    "rtl88xxau_base": ("Realtek vendor-DKMS 88xxA shared infrastructure", 10),
    "rtw88_base": ("RTL88xx/RTW88 shared base", 6),
}

PORT_STATUS_GATES = {
    "ar9271_v2": "source/C path audit + replay + hardware",
    "mt7601u": "source/C path audit + replay + hardware",
    "mt76x0u": "source/C path audit + replay + hardware",
    "mt76x2u": "source/C path audit + replay + hardware",
    "mt7921au": "source/C path audit + replay + hardware",
    "mt7925au": "source/C path audit + replay + hardware",
    "rt2500usb": "source/C path audit + replay + hardware",
    "rt2870": "source/C path audit + replay + hardware",
    "rt3070": "source/C path audit + replay + hardware",
    "rt3572": "source/C path audit + replay + hardware; status currently unsupported/untested in docs",
    "rt5370": "source/C path audit + replay + hardware",
    "rt5372": "source/C path audit + replay + hardware",
    "rt5572": "source/C path audit + replay + hardware",
    "rtl8187": "source/C path audit + replay + hardware",
    "rtl8188eus_dkms": "source/C path audit + replay + hardware",
    "rtl8188ftv_dkms": "source/C path audit + replay + hardware",
    "rtl8192cu": "source/C path audit + replay + hardware",
    "rtl8192eu": "source/C path audit + replay + hardware",
    "rtl8192fu": "source/C path audit + replay + hardware",
    "rtl8812au_dkms": "source/C path audit + replay + hardware",
    "rtl8814au_dkms": "source/C path audit + replay + hardware",
    "rtl8821au_dkms": "only presently documented Android-tested chipset; other ROMs still require proof",
    "rtl8821cu_dkms": "source/C path audit + replay + hardware",
    "rtl8822bu_dkms": "source/C path audit + replay + hardware",
    "rtl8822cu": "source/C path audit + replay + hardware",
    "rtl8852au": "source/C path audit + replay + hardware",
    "rtl8922au": "source/C path audit + replay + hardware",
}

DISPLAY_NAMES = {
    "ar9271_v2": "AR9271 v2 (ath9k_htc)",
    "mt7601u": "MT7601U",
    "mt76x0u": "MT76x0U / MT7610U",
    "mt76x2u": "MT76x2U / MT7612U",
    "mt7921au": "MT7921AU",
    "mt7925au": "MT7925AU",
    "rt2500usb": "RT2500USB",
    "rt2870": "RT2870 / RT2800USB",
    "rt3070": "RT3070",
    "rt3572": "RT3572",
    "rt5370": "RT5370",
    "rt5372": "RT5372",
    "rt5572": "RT5572",
    "rtl8187": "RTL8187",
    "rtl8188eus_dkms": "RTL8188EUS (DKMS)",
    "rtl8188ftv_dkms": "RTL8188FTV (DKMS)",
    "rtl8192cu": "RTL8192CU",
    "rtl8192eu": "RTL8192EU",
    "rtl8192fu": "RTL8192FU",
    "rtl8812au_dkms": "RTL8812AU (DKMS)",
    "rtl8814au_dkms": "RTL8814AU (DKMS)",
    "rtl8821au_dkms": "RTL8821AU (DKMS)",
    "rtl8821cu_dkms": "RTL8821CU (DKMS)",
    "rtl8822bu_dkms": "RTL8822BU (DKMS)",
    "rtl8822cu": "RTL8822CU",
    "rtl8852au": "RTL8852AU",
    "rtl8922au": "RTL8922AU",
}

# Source provenance transcribed from each chip's own Markdown document in the pinned tree.
# Blank commit/version means the upstream document does not record it verbatim; the
# generated per-driver doc records the pointer instead of inventing a value.
SOURCE_HINTS = {
    "ar9271_v2": ("linux-stable ath9k_htc", "", "v6.18.12"),
    "mt7601u": ("torvalds/linux mediatek/mt7601u", "237a1c39e8dfd3e1c6f1f023eea37a48ec04cc63", "v7.2"),
    "mt76x0u": ("linux mt76 (mt76x0u)", "", "v6.18"),
    "mt76x2u": ("linux mt76 (mt76x2u)", "", "v6.18"),
    "mt7921au": ("linux mt76 (mt7921)", "", "v6.18.12"),
    "mt7925au": ("linux-stable mt76 (mt7925)", "b9dbb4576bc8c69e87b4ca4caa2fb1c0db47d722", "v6.19.14"),
    "rt2500usb": ("linux rt2x00 (rt2500usb)", "", "v6.18"),
    "rt2870": ("linux rt2x00 (rt2800usb)", "028ef9c96e96197026887c0f092424679298aae8", "v7.0"),
    "rt3070": ("linux rt2x00 (rt2800usb)", "", "v6.19.14"),
    "rt3572": ("linux rt2x00 (rt2800usb)", "", "v6.19.14"),
    "rt5370": ("linux rt2x00 (rt2800usb)", "", "v6.19.14"),
    "rt5372": ("linux rt2x00 (rt2800usb)", "", "v6.19.14"),
    "rt5572": ("linux rt2x00 (rt2800usb)", "", "v6.19.14"),
    "rtl8187": ("linux rtl818x (rtl8187)", "", "v6.18"),
    "rtl8188eus_dkms": ("aircrack-ng/rtl8188eus (DKMS)", "af3bf004458f76b7aec33e9ba552cd382ed1f5c3", ""),
    "rtl8188ftv_dkms": ("vendor RTL8188FTV DKMS", "799fa0beacadce84bef6514d5948b454a8037c96", "v4.3.23.6_20964.20170110"),
    "rtl8192cu": ("linux-stable rtlwifi (rtl8192cu)", "f717995cb7dcd8998ab15516b8006aea09cfde0d", "v6.12.107"),
    "rtl8192eu": ("mainline rtl8xxxu (8192e)", "", "v6.19.14"),
    "rtl8192fu": ("mainline rtl8xxxu (8192f)", "b9dbb4576bc8c69e87b4ca4caa2fb1c0db47d722", "v6.19.14"),
    "rtl8812au_dkms": ("vendor RTL8812AU DKMS", "", ""),
    "rtl8814au_dkms": ("vendor RTL8814AU DKMS", "b1866ce2b857a8dfe2e147e19eb8eca0a842ce18", "v5.8.5.1"),
    "rtl8821au_dkms": ("vendor RTL8821AU DKMS", "", ""),
    "rtl8821cu_dkms": ("vendor RTL8821CU DKMS", "", ""),
    "rtl8822bu_dkms": ("vendor RTL8822BU DKMS", "", ""),
    "rtl8822cu": ("libc0607/rtl88x2cu-20230728", "132c1e32b93c", "branch head 2026-04-13"),
    "rtl8852au": ("vendor RTL8852AU DKMS", "f2ce66eda6277e5505d5914a8a08454440518702", ""),
    "rtl8922au": ("rtw89 RTL8922AU", "", ""),
}

SUPPORTED_GRADES = {
    "ar9271_v2": "A",
    "mt76x2u": "A",
    "mt76x0u": "A",
    "mt7921au": "A",
    "mt7925au": "A",
    "mt7601u": "A",
    "rtl8188eus_dkms": "A",
    "rtl8192fu": "A",
    "rtl8812au_dkms": "A",
    "rtl8821au_dkms": "A",
    "rtl8821cu_dkms": "A",
    "rtl8852au": "A",
    "rtl8922au": "A",
    "rtl8822bu_dkms": "A",
    "rtl8822cu": "A",
    "rt3070": "A",
    "rt5372": "A",
    "rt2870": "A",
    "rtl8188ftv_dkms": "B",
    "rt5370": "B",
    "rt5572": "B",
    "rtl8192eu": "B",
    "rtl8187": "C",
    "rt2500usb": "C",
    "rtl8814au_dkms": "D",
    "rtl8192cu": "not graded (matrix row has no rollup grade)",
    "rt3572": "not listed in SUPPORTED-HARDWARE.md matrix (unsupported/untested)",
}

KNOWN_DEVIATIONS = {
    "mt7601u": "Measured burst TX drops (docs/planning/BUGS.md).",
    "mt76x2u": "Intermittent LOAD_CR timeout during bring-up (docs/planning/BUGS.md).",
    "rt3572": "Unsupported/untested in docs/SUPPORTED-HARDWARE.md.",
    "rtl8187": "Missing TX lock (docs/planning/BUGS.md).",
    "rtl8821au_dkms": "Only presently documented Android-tested adapter family (2357:0120); do not generalise to all ROMs.",
    "rtl8821cu_dkms": "Silicon MAC not reported (docs/planning/BUGS.md).",
    "rtl8822bu_dkms": "Product identity ambiguity for 2357:0115 (docs/planning/BUGS.md).",
    "rtl8814au_dkms": "Baseline grade D: RX fails on tested card per docs/SUPPORTED-HARDWARE.md.",
    "rtl8192cu": "Most capabilities ungraded in docs/SUPPORTED-HARDWARE.md.",
}

# Shared VID:PID resolver families from src/wifit3/device/manager.py.
FAMILY_RESOLVERS = {
    "148f:760a": {
        "candidates": ["mt7601u", "mt76x0u"],
        "default": "mt7601u",
        "method": "vendor control read MT_ASIC_VERSION (bmRequestType 0xC0, bRequest 0x07, 4 bytes); (rev >> 16) == 0x7601 selects mt7601u, otherwise mt76x0u; default mt7601u on error",
    },
    "7392:b711": {
        "candidates": ["mt76x0u", "mt76x2u"],
        "default": "mt76x2u",
        "method": "vendor/revision probe; (rev >> 16) in {0x7610, 0x7630, 0x7650} selects mt76x0u, otherwise mt76x2u; default mt76x2u on error",
    },
    "2357:0137": {
        "candidates": ["mt76x2u", "rtl8822cu"],
        "default": "mt76x2u",
        "method": "active configuration endpoint scan; bulk-IN endpoint 0x85 selects mt76x2u, otherwise rtl8822cu; default mt76x2u on error",
    },
}

FIRMWARE_LICENSE = {
    "htc_9271-1.4.0.fw": "LICENCE.atheros_firmware",
    "mt7601u.bin": "LICENCE.ralink_a_mediatek_company_firmware",
    "mt7662.bin": "LICENCE.ralink_a_mediatek_company_firmware",
    "mt7662_rom_patch.bin": "LICENCE.ralink_a_mediatek_company_firmware",
    "WIFI_MT7961_patch_mcu_1_2_hdr.bin": "LICENCE.mediatek",
    "WIFI_RAM_CODE_MT7961_1.bin": "LICENCE.mediatek",
    "WIFI_MT7925_PATCH_MCU_1_1_hdr.bin": "LICENCE.mediatek",
    "WIFI_RAM_CODE_MT7925_1_1.bin": "LICENCE.mediatek",
    "mt7610e.bin": "LICENCE.mediatek",
    "mt7610u.bin": "LICENCE.mediatek",
    "rt2870.bin": "LICENCE.ralink-firmware.txt",
}
REALTEK_FIRMWARE = {
    "rtl8188fufw.bin",
    "rtl8188eufw.bin",
    "rtl8192fufw.bin",
    "rtl8192eu_nic.bin",
    "rtl8192cufw_A.bin",
    "rtl8192cufw_B.bin",
    "rtl8192cufw_TMSC.bin",
    "rtl8812au_fw.bin",
    "rtl8814au_fw.bin",
    "rtl8821au_fw.bin",
    "rtl8821cu_fw_nic.bin",
    "rtl8822bu_fw.bin",
    "rtl8822c_fw_nic.bin",
    "rtl8822c_agc.bin",
    "rtl8822c_bb.bin",
    "rtl8822c_cal_init.bin",
    "rtl8822c_rf_a.bin",
    "rtl8822c_rf_b.bin",
    "rtw8852a_fw-1.bin",
    "rtw8922a_fw-4.bin",
}

# RTL8822CU calibration/PHY tables shipped alongside the firmware. They are embedded
# chipset data, not firmware blobs; this distinction is what yields 26 logical firmware
# entries out of the 31 unique .bin payloads in the pinned tree.
CHIP_DATA_FILES = {
    "rtl8822c_agc.bin",
    "rtl8822c_bb.bin",
    "rtl8822c_cal_init.bin",
    "rtl8822c_rf_a.bin",
    "rtl8822c_rf_b.bin",
}

# Duplicate rt2870.bin copies deduplicated to the canonical rt2870 package copy.
CANONICAL_FIRMWARE_PATH = {
    name: f"src/wifit3/chips/{d}/assets/{name}"
    for d, names in {
        "ar9271_v2": ["htc_9271-1.4.0.fw"],
        "mt7601u": ["mt7601u.bin"],
        "mt76x0u": ["mt7610e.bin", "mt7610u.bin"],
        "mt76x2u": ["mt7662.bin", "mt7662_rom_patch.bin"],
        "mt7921au": ["WIFI_MT7961_patch_mcu_1_2_hdr.bin", "WIFI_RAM_CODE_MT7961_1.bin"],
        "mt7925au": ["WIFI_MT7925_PATCH_MCU_1_1_hdr.bin", "WIFI_RAM_CODE_MT7925_1_1.bin"],
        "rt2870": ["rt2870.bin"],
        "rtl8188eus_dkms": ["rtl8188eufw.bin"],
        "rtl8188ftv_dkms": ["rtl8188fufw.bin"],
        "rtl8192cu": ["rtl8192cufw_A.bin", "rtl8192cufw_B.bin", "rtl8192cufw_TMSC.bin"],
        "rtl8192eu": ["rtl8192eu_nic.bin"],
        "rtl8192fu": ["rtl8192fufw.bin"],
        "rtl8812au_dkms": ["rtl8812au_fw.bin"],
        "rtl8814au_dkms": ["rtl8814au_fw.bin"],
        "rtl8821au_dkms": ["rtl8821au_fw.bin"],
        "rtl8821cu_dkms": ["rtl8821cu_fw_nic.bin"],
        "rtl8822bu_dkms": ["rtl8822bu_fw.bin"],
        "rtl8822cu": [
            "rtl8822c_agc.bin",
            "rtl8822c_bb.bin",
            "rtl8822c_cal_init.bin",
            "rtl8822c_fw_nic.bin",
            "rtl8822c_rf_a.bin",
            "rtl8822c_rf_b.bin",
        ],
        "rtl8852au": ["rtw8852a_fw-1.bin"],
        "rtl8922au": ["rtw8922a_fw-4.bin"],
    }.items()
    for name in names
}

# Which drivers consume each firmware/chip-data file (from each chip's package layout,
# cross-checked against docs/FIRMWARE.md for the shared rt2870.bin).
FIRMWARE_CONSUMERS = {
    "rt2870.bin": ["rt2870", "rt3070", "rt3572", "rt5370", "rt5372", "rt5572"],
}

# Phase 13.1 canonical firmware set — option (C), hybrid per driver family
# (RUST_PORTING_PLAN.md §42.4, decided 2027-01-03). Each family keeps the
# representation the Rust loader is ported against (baseline sources,
# audit/source-to-rust.csv); LIVE-derived slices and renames stay out of the
# embedded set. Licences are the union of every baseline text (including the
# Realtek files LIVE omits) with Realtek names normalised to one name per
# content variant.
LIVE_DERIVED_FIRMWARE = {
    "rt3070_fw.bin",
    "rt3072_fw.bin",
    "rt5370_fw.bin",
    "rt5372_fw.bin",
    "rt5572.bin",
    "mt7610e_linux-firmware.bin",
    "mt7610u_linux-firmware.bin",
    "mt7610u_pcap_body.bin",
    "mt7662_ilm.bin",
    "mt7662_dlm.bin",
    "mt7662_rom_patch_body.bin",
}

FIRMWARE_CANONICAL_NOTES = {
    "rt2870.bin": "Canonical baseline 8 KiB combined blob (Phase 13.1 option C); LIVE 4 KiB per-chip splits are derived and excluded.",
    "mt7610e.bin": "Canonical baseline name (Phase 13.1 option C); equals LIVE mt7610e_linux-firmware.bin; LIVE mt7610u_pcap_body.bin (= this file [32:]) excluded.",
    "mt7610u.bin": "Canonical baseline name (Phase 13.1 option C); equals LIVE mt7610u_linux-firmware.bin.",
    "mt7662.bin": "Canonical baseline combined blob (Phase 13.1 option C); LIVE mt7662_ilm.bin + mt7662_dlm.bin are derived slices and excluded.",
    "mt7662_rom_patch.bin": "Canonical baseline combined blob (Phase 13.1 option C); LIVE mt7662_rom_patch_body.bin is a derived slice and excluded.",
    "mt7601u.bin": "Canonical baseline blob and licence (Phase 13.1 option C); LIVE lists LICENCE.mediatek instead of LICENCE.ralink_a_mediatek_company_firmware.",
    "rtw8852a_fw-1.bin": "Baseline-only driver asset (rtl8852au is absent from LIVE); retained in the canonical set (Phase 13.1 option C).",
    "rtl8192eu_nic.bin": "Licence union (Phase 13.1 option C): LIVE omits the Realtek licence file; baseline LICENCE.rtlwifi_firmware.v2010.txt retained.",
    "rtl8821cu_fw_nic.bin": "Licence union (Phase 13.1 option C): LIVE omits the Realtek licence file; baseline LICENCE.rtlwifi_firmware.v2010.txt retained.",
    "rtw8922a_fw-4.bin": "Licence union (Phase 13.1 option C): LIVE omits the Realtek licence file; baseline LICENCE.rtlwifi_firmware.v2025.txt retained.",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_bytes(path: pathlib.Path) -> bytes:
    return path.read_bytes()


def csv_bytes(header: list[str], rows: list[list[object] | dict[str, object]]) -> bytes:
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(header)
    for row in rows:
        if isinstance(row, dict):
            writer.writerow([row.get(col, "") for col in header])
        else:
            writer.writerow(["" if v is None else v for v in row])
    return buf.getvalue().encode("utf-8")


def md_bytes(lines: list[str] | str) -> bytes:
    text = lines if isinstance(lines, str) else "\n".join(lines)
    if not text.endswith("\n"):
        text += "\n"
    return text.encode("utf-8")


def iter_baseline_entries(baseline: pathlib.Path) -> list[tuple[str, str, int, str]]:
    """Return sorted (relpath, kind, size, sha256) for every tracked tree entry.

    Directories use size 0 and an empty hash. The pinned archive has no .git directory;
    a .git directory in a developer checkout is ignored.
    """
    entries: list[tuple[str, str, int, str]] = []
    for root, dirs, files in os.walk(baseline):
        dirs[:] = sorted(d for d in dirs if d != ".git" and d != "__pycache__")
        files = sorted(f for f in files if f != ".git")
        rel_root = pathlib.Path(root).relative_to(baseline).as_posix()
        for d in dirs:
            rel = d if rel_root == "." else f"{rel_root}/{d}"
            entries.append((rel, "dir", 0, ""))
        for f in files:
            rel = f if rel_root == "." else f"{rel_root}/{f}"
            p = pathlib.Path(root) / f
            entries.append((rel, "file", p.stat().st_size, sha256_file(p)))
    entries.sort(key=lambda e: e[0])
    return entries


def is_driver(name: str) -> bool:
    return name in DRIVER_REGISTER


def driver_of_path(path: str) -> str | None:
    prefix = "src/wifit3/chips/"
    if path.startswith(prefix):
        rest = path[len(prefix):].split("/")
        if rest and rest[0] in DRIVER_REGISTER:
            return rest[0]
    return None


def driver_test_dir(path: str) -> str | None:
    prefix = "tests/chips/"
    if path.startswith(prefix):
        parts = path[len(prefix):].split("/")
        if len(parts) > 1 and parts[0] in DRIVER_REGISTER:
            return parts[0]
    return None


def classify_entry(path: str, kind: str) -> tuple[str, str, str, str]:
    """Return (file_class, owner, disposition, notes) for one pinned tree entry."""
    parts = path.split("/")
    name = parts[-1]
    top = parts[0]
    is_dir = kind == "dir"

    if top == ".github" or top == ".claude":
        cls = "ci-metadata" if top == ".github" else "agent-config"
        return cls, "none", "intentionally-retire", "Upstream CI/agent metadata; base repository uses its own Rust CI."
    if path in ("AGENTS.md", "CLAUDE.md"):
        return "agent-config", "none", "intentionally-retire", "Upstream-only agent instructions; excluded per plan section 32."
    if top == "docs":
        return "documentation", "docs", "preserve-as-documentation", "Reference documentation in the pinned baseline."
    if top == "assets":
        return "documentation-art", "docs", "intentionally-retire", "Docs-only card artwork/screenshots; excluded from the runtime binary per plan section 29.2."
    if path == "LICENSE":
        return "license-text", "wifit3", "keep-in-app", "GPL-2.0-only application licence copied to the Rust repository."
    if path in ("README.md", "CONTRIBUTING.md"):
        return "documentation", "docs", "preserve-as-documentation", "Upstream project documentation kept as reference; the Rust repository has its own README/CONTRIBUTING."
    if top in ("pyproject.toml", "uv.lock", "hatch_build.py", "wifit3.spec", ".gitignore"):
        return "python-packaging", "release", "intentionally-retire", "Replaced by the Cargo workspace and Rust CI/release pipeline."
    if top == "tests":
        return classify_tests(path, is_dir)
    if top == "scripts":
        if is_dir:
            return "maintainer-tool", "wifit3-devtools", "migrate-to-dev-tooling", "Developer tooling stays outside the production binary."
        disp = tool_disposition(path)
        return "maintainer-tool", "wifit3-devtools", "migrate-to-dev-tooling", f"developer-tools.csv disposition: {disp}"
    if top == "src":
        return classify_src(path, is_dir)
    return "unknown", "unassigned", "intentionally-retire", "Unclassified entry; generator invariant should have caught this."


def classify_tests(path: str, is_dir: bool) -> tuple[str, str, str, str]:
    if path == "tests":
        return "test-tree", "tests", "keep-in-app", "Test tree root."
    # directory entries
    if is_dir:
        return "test-directory", test_owner(path), "keep-in-app", "Destination test tree."
    if path.endswith(".py"):
        return "test-python", test_owner(path), "keep-in-app", "Port to Rust test suite with equivalent assertions."
    if path == "tests/crack/data/prng_vectors.json":
        return "test-fixture", "wifit3-crypto", "keep-in-app", "PRNG known-answer vectors migrated verbatim as Rust test fixture."
    if path.startswith("tests/fixtures/"):
        return "test-fixture", "tests", "preserve-as-source/fixture", "Binary/text fixture preserved for parity tests."
    return "test-fixture", "tests", "preserve-as-source/fixture", "Other test data preserved for parity tests."


def test_owner(path: str) -> str:
    parts = path.split("/")
    if len(parts) >= 3 and parts[1] == "chips":
        if parts[2] in DRIVER_REGISTER:
            return f"wifit3-drivers::{parts[2]}"
        if parts[2] in SHARED_BASES:
            return f"wifit3-drivers::{parts[2]}"
        return "wifit3-drivers"
    if len(parts) >= 2:
        return {
            "campaigns": "wifit3-audit",
            "crack": "wifit3-crypto",
            "device": "wifit3-usb",
            "dot11": "wifit3-protocol",
            "id": "wifit3-fingerprint",
            "models": "wifit3-types",
            "persist": "wifit3-storage",
            "scripts": "wifit3-devtools",
            "setup": "wifit3-platform",
            "ui": "wifit3-tui",
            "vault": "wifit3-vault",
            "watchers": "wifit3-wireless",
            "wlan": "wifit3-wireless",
        }.get(parts[1], "tests")
    return "tests"


def classify_src(path: str, is_dir: bool) -> tuple[str, str, str, str]:
    if path == "src":
        return "source-tree", "wifit3", "keep-in-app", "Runtime source tree root."
    if path == "src/wifit3":
        return "source-package", "wifit3", "keep-in-app", "Python runtime package root."
    rel = path[len("src/wifit3/"):] if path.startswith("src/wifit3/") else ""
    parts = rel.split("/") if rel else []

    if rel.startswith("scripts/") or rel == "scripts":
        return "runtime-tool", "wifit3-devtools", "migrate-to-dev-tooling", "USB capture recorder; plan section 30.1 decides dev-only tool, not production binary."

    # ui/assets
    if rel.startswith("ui/assets/") or rel == "ui/assets":
        if is_dir:
            return "ui-asset-directory", "wifit3-tui", "keep-in-app", "Embedded UI art resources."
        if path.endswith(".ans"):
            return "ui-asset", "wifit3-tui", "keep-in-app", "ANSI card/logo/mascot art copied under assets/ui and embedded in the binary."
        if path == "src/wifit3/ui/assets/cards/README.md":
            return "documentation", "wifit3-tui", "preserve-as-documentation", "Card-art mapping documentation; not embedded."
        return "ui-asset", "wifit3-tui", "keep-in-app", "UI resource."

    # chips
    if rel.startswith("chips/"):
        return classify_chips(path, rel, is_dir)

    # setup helper binaries and provenance
    if rel.startswith("setup/bin/"):
        if path.endswith(".exe"):
            return "helper-binary", "wifit3-platform", "keep-in-app", "Windows-only WDI helper; embedded only in Windows target builds."
        if path.endswith(".md"):
            return "documentation", "wifit3-platform", "preserve-as-documentation", "WDI helper build provenance."
        return "helper-resource", "wifit3-platform", "keep-in-app", "Platform helper resource."

    if rel in ("id/vendors.py",):
        return "generated-dataset-source", "wifit3-fingerprint", "generate-from-provenance", "Converted to embedded TSV assets/data/oui-vendors.tsv."
    if rel in ("campaigns/wps/wps_pindb.py",):
        return "generated-dataset-source", "wifit3-crypto", "generate-from-provenance", "Converted to embedded JSON assets/data/wps-pindb.json."
    if rel == "crack/assets/default_passwords.txt":
        return "dataset", "wifit3-crypto", "keep-in-app", "Copied verbatim to assets/data/default_passwords.txt."

    if is_dir:
        owner = crate_for_source(path + "/placeholder.py")[1] if rel else "wifit3"
        return "source-directory", owner, "keep-in-app", "Runtime source directory mapped to the Rust workspace."
    if path.endswith(".py"):
        crate, owner, rust_path, status, notes = crate_for_source(path)
        return "runtime-python", owner, "keep-in-app", notes
    if path.endswith(".md"):
        return "documentation", crate_for_source(path)[1], "preserve-as-documentation", "Chip/package documentation retained as the source audit reference."
    if path.endswith((".txt", ".json", ".pcap", ".cap", ".pcapng", ".bin", ".dat", ".csv")):
        return "source-fixture", crate_for_source(path)[1], "preserve-as-source/fixture", "Data or capture fixture used by upstream tests/tools; not embedded unless listed in firmware-manifest.csv."
    return "source-resource", crate_for_source(path)[1], "preserve-as-source/fixture", "Auxiliary resource retained as reference."


def classify_chips(path: str, rel: str, is_dir: bool) -> tuple[str, str, str, str]:
    parts = rel.split("/")
    if len(parts) == 1:
        return "source-directory", "wifit3-drivers", "keep-in-app", "Driver tree root."
    drv = parts[1]
    if drv in SHARED_BASES:
        owner = f"wifit3-drivers::{drv}"
        if is_dir:
            return "source-directory", owner, "keep-in-app", "Shared base preserved semantically; not expanded into a new abstraction (plan section 23)."
        if path.endswith(".py"):
            return "runtime-python", owner, "keep-in-app", "Shared base preserved semantically; not expanded into a new abstraction (plan section 23)."
        if path.endswith(".md"):
            return "documentation", owner, "preserve-as-documentation", "Shared base source audit reference."
        return "chip-resource", owner, "preserve-as-source/fixture", "Auxiliary shared-base resource."
    if drv in DRIVER_REGISTER:
        owner = f"wifit3-drivers::{drv}"
        if is_dir:
            if rel.endswith("/assets"):
                return "chip-asset-directory", owner, "keep-in-app", "Per-chip asset directory."
            return "source-directory", owner, "keep-in-app", "Per-driver package directory."
        if "/assets/" in rel:
            name = parts[-1]
            src_p = [f"src/wifit3/chips/{drv}/assets"]
            if name.endswith((".bin", ".fw")):
                canonical = CANONICAL_FIRMWARE_PATH.get(name)
                if name in CHIP_DATA_FILES:
                    if path == canonical:
                        return "chip-data-table", owner, "keep-in-app", "RTL8822CU calibration/PHY table embedded as chipset data (not a firmware blob)."
                    return "chip-data-table", owner, "intentionally-retire", "Duplicate copy deduplicated; canonical copy embedded."
                if name in FIRMWARE_LICENSE or name in REALTEK_FIRMWARE:
                    if path == canonical:
                        return "firmware-asset", owner, "keep-in-app", f"Embedded firmware blob under {FIRMWARE_LICENSE.get(name, 'LICENCE.rtlwifi_firmware.txt')}; see audit/firmware-manifest.csv."
                    if name == "rt2870.bin":
                        return "firmware-asset", owner, "intentionally-retire", f"Byte-identical copy of {canonical}; deduplicated to one embedded entry serving all six Ralink drivers."
                    return "firmware-asset", owner, "intentionally-retire", f"Duplicate/unrecognised payload; canonical {canonical} embedded."
                return "chip-asset", owner, "preserve-as-source/fixture", "Unclassified chip asset."
            if name.startswith("LICENCE"):
                return "license-text", "wifit3-drivers", "preserve-as-source/fixture", "Vendor firmware licence text; distinct licence texts are copied to assets/firmware/licenses/ by the asset generator."
            if name.endswith(".py"):
                crate, owner2, rust_path, status, notes = crate_for_source(path)
                return "chip-data-module", owner2, "keep-in-app", "Python tuning/init tables migrated to the Rust driver in the driver phase."
            return "chip-asset", owner, "preserve-as-source/fixture", "Non-firmware chip asset."
        if path.endswith(".py"):
            return "runtime-python", owner, "keep-in-app", "Per-driver Python implementation; Phase 1 records metadata only, logic is pending."
        if path.endswith(".md"):
            return "documentation", owner, "preserve-as-documentation", "Per-chip ground-truth documentation retained as source audit reference."
        return "chip-resource", owner, "preserve-as-source/fixture", "Auxiliary chip resource."
    return "chip-root-file", "wifit3-drivers", "keep-in-app", "Shared chips/ root module."


# Phase 12.4 chips triage (read-only audit, 2026-12-31). Keyed by rel path under
# scripts/. Each entry is (disposition, rust_equivalent, notes). Applied before
# the prefix regex rules; evidence stays "triaged-phase-12.4 ... pending" until a
# real implementation/test lands.
BASELINE_ONLY_CHIP_TOOLS = {
    "chips/rt2870/gen_regs.py",
    "chips/rt2870/test_hw.py",
    "chips/rt2870/verify_pcap.py",
    "chips/rtl8821au_dkms/extract_txpowertrack_usb_tbl.py",
    "chips/rtl8852au/gen_constants.py",
    "chips/rtl8852au/gen_rfk_tables.py",
    "chips/rtl8852au/gen_tables.py",
    "chips/rtl8852au/test_hw.py",
    "chips/rtl8852au/verify_pcap.py",
}

CHIP_TOOL_OVERRIDES = {
    # --- pure offline table extractors (port-to-Rust, implemented in devtools::tables)
    "chips/ar9271_v2/gen_initvals.py": (
        "port-to-Rust",
        "crates/wifit3-devtools::tables::ar9271 (planned)",
        "hex initvals arrays from ar9002_initvals.h (58L, no regex); vendor header fixture needed",
    ),
    "chips/mt7601u/gen_initvals.py": (
        "port-to-Rust",
        "crates/wifit3-devtools::tables::mt7601u (planned)",
        "RF/MAC initvals rows from v7.2 headers (235L); medium effort; vendor header fixture needed",
    ),
    "chips/rtl8188eus_dkms/extract_powertrack_tables.py": (
        "port-to-Rust",
        "crates/wifit3-devtools::tables::rtl8188eus (planned)",
        "powertrack u32/u8 tables from halrf_powertracking_ce + halhwimg8188e_rf (201L)",
    ),
    "chips/rtl8188eus_dkms/extract_tables.py": (
        "port-to-Rust",
        "crates/wifit3-devtools::tables::rtl8188eus (planned)",
        "5 flat u32 tables from halhwimg8188e_{mac,bb,rf}.c (69L)",
    ),
    "chips/rtl8188ftv_dkms/extract_tables.py": (
        "port-to-Rust",
        "crates/wifit3-devtools::tables::rtl8188ftv (planned)",
        "7 tables from phydm rtl8188f C sources (141L); swing/track structs",
    ),
    "chips/rtl8192eu/extract_tables.py": (
        "port-to-Rust",
        "crates/wifit3-devtools::tables::rtl8192eu (planned)",
        "6 init arrays from rtl8xxxu_8192e.c (94L); explicit EXT_PA_8192EU branch; sha2 source digest",
    ),
    "chips/rtl8812au_dkms/extract_tables.py": (
        "port-to-Rust",
        "crates/wifit3-devtools::tables::rtl8812au (planned)",
        "5 hex table arrays from rtl8812a C; fw blob already embedded and tested by manifest",
    ),
    "chips/rtl8814au_dkms/extract_bb_tables.py": (
        "port-to-Rust",
        "crates/wifit3-devtools::tables::rtl8814au (planned)",
        "2 hex table arrays from halhwimg8814a_bb.c (64L)",
    ),
    "chips/rtl8814au_dkms/extract_rf_tables.py": (
        "port-to-Rust",
        "crates/wifit3-devtools::tables::rtl8814au (planned)",
        "4 radio A-D hex tables from halhwimg8814a_rf.c (63L)",
    ),
    "chips/rtl8821au_dkms/extract_bb_rf_tables.py": (
        "port-to-Rust",
        "crates/wifit3-devtools::tables::rtl8821au (planned)",
        "3 hex tables from halhwimg8821a_{bb,rf}.c (55L)",
    ),
    "chips/rtl8821au_dkms/extract_mac_tbl.py": (
        "port-to-Rust",
        "crates/wifit3-devtools::tables::rtl8821au (planned)",
        "mac_reg_tbl (addr,val8) pairs from halhwimg8821a_mac.c (51L)",
    ),
    # --- parity vectors / embedded blob SHA tests (replace-by-test)
    "chips/mt7601u/gen_constants.py": (
        "replace-by-test",
        "crates/wifit3-drivers/tests/mt7601u (constants parity, planned)",
        "parity vector of Rust constants vs constants.py + golden HAND_WRITTEN; C macro parser not ported",
    ),
    "chips/mt76x2u/extract_mt7662_fw.py": (
        "replace-by-test",
        "crates/wifit3-firmware tests (slice offsets, planned)",
        "LIVE split blobs are byte slices of embedded mt7662.bin/mt7662_rom_patch.bin "
        "(ilm 0x20..0xfbe0, dlm 0xfbe0.., rom_patch_body 0x1e..); no extra embed",
    ),
    "chips/rtl8188eus_dkms/extract_fw.py": (
        "replace-by-test",
        "crates/wifit3-firmware tests (rtl8188eufw.bin sha, planned)",
        "blob already embedded (sha256 2ff74315...); golden array-C fixture test only",
    ),
    "chips/rtl8188ftv_dkms/extract_regdomain.py": (
        "replace-by-test",
        "crates/wifit3-drivers/tests/rtl8188ftv (parity vector, planned)",
        "country/chplan parity vector + hash of C source; brittle #ifdef assumptions not ported",
    ),
    "chips/rtl8192eu/extract_constants.py": (
        "replace-by-test",
        "crates/wifit3-drivers/tests/rtl8192eu (constants parity, planned)",
        "parity set/values vs constants.py + header fixture; no Python package scan in Rust",
    ),
    "chips/rtl8192fu/extract_source.py": (
        "replace-by-test",
        "crates/wifit3-drivers/tests/rtl8192fu (tables/constants parity, planned)",
        "parity vector for 6 init tables + constants + hash of 3 C files; no .py scan",
    ),
    "chips/rtl8814au_dkms/extract_fw.py": (
        "replace-by-test",
        "crates/wifit3-firmware tests (rtl8814au_fw.bin sha, planned)",
        "blob already embedded (sha256 aa6bf9d6...); golden array-C fixture test only",
    ),
    "chips/rtl8821au_dkms/extract_fw.py": (
        "replace-by-test",
        "crates/wifit3-firmware tests (rtl8821au_fw.bin sha, planned)",
        "blob already embedded (sha256 9fe1dc33...); golden array-C fixture test only",
    ),
    "chips/rtl8822cu/extract_phy_reg_pg.py": (
        "replace-by-test",
        "crates/wifit3-drivers/tests/rtl8822cu (PHY_REG_PG parity, planned)",
        "46 rows x 6 cols + hex sum parity vs small committed array fixture (28L script)",
    ),
    # --- hardware / live-lab host tools (keep-as-host-script)
    "chips/mt7921au/analyze_usb_traffic.py": (
        "keep-as-host-script",
        "host lab recipe (no Rust replacement planned)",
        "parameterized usbmon capture analysis referenced by MT7921AU.md; stays host tool",
    ),
    "chips/mt7921au/probe_pau0f.py": (
        "keep-as-host-script",
        "host lab recipe (no Rust replacement planned)",
        "physical USB probe via libusb (0x0E8D:0x7961); hardware-bound",
    ),
    "chips/mt7921au/warm_c_attach.py": (
        "keep-as-host-script",
        "host lab recipe (no Rust replacement planned)",
        "warm-boot attach against physical card; hardware-bound",
    ),
    "chips/rtl8814au_dkms/dump_tune_regs.py": (
        "keep-as-host-script",
        "host lab recipe (no Rust replacement planned)",
        "reads back tune registers from physical RTL8814AU; hardware-bound",
    ),
    "chips/rtl8822cu/warm_connect_rx.py": (
        "keep-as-host-script",
        "host lab recipe (no Rust replacement planned)",
        "two-card lab connect/RX test against authorized AP; hardware-bound",
    ),
    # --- one-off capture forensics and retired baseline-only generators
    "chips/ar9271_v2/dump_tx.py": (
        "preserve-as-documentation",
        "docs/driver-recipes/ar9271_v2.md (planned)",
        "forensic decode of a named capture (capture-1); recipe only",
    ),
    "chips/mt7601u/find_tunes.py": (
        "preserve-as-documentation",
        "docs/driver-recipes/mt7601u.md (planned)",
        "one-off TX_ALC_CFG_0 tuning analysis over a capture; recipe only",
    ),
    "chips/mt76x0u/dump_bringup.py": (
        "preserve-as-documentation",
        "docs/driver-recipes/mt76x0u.md (planned)",
        "hardcoded capture-2 bring-up transcript; recipe only",
    ),
    "chips/mt76x0u/find_fw_window.py": (
        "preserve-as-documentation",
        "docs/driver-recipes/mt76x0u.md (planned)",
        "one-off FW reset window scan over capture-*.pcap; recipe only",
    ),
    "chips/mt76x2u/find_mcu_cmds.py": (
        "preserve-as-documentation",
        "docs/driver-recipes/mt76x2u.md (planned)",
        "one-off TXINFO/MCU command scan over a capture; recipe only",
    ),
    "chips/mt7921au/decode_fw_handoff.py": (
        "preserve-as-documentation",
        "docs/driver-recipes/mt7921au.md (planned)",
        "forensic FW handoff timeline over a capture; recipe only",
    ),
    "chips/rt2870/gen_regs.py": (
        "preserve-as-documentation",
        "docs/driver-recipes/rt2870.md (planned)",
        "baseline-only; rt2870 removed in LIVE 9f018fe2; provenance record only",
    ),
    "chips/rtl8821au_dkms/extract_txpowertrack_usb_tbl.py": (
        "preserve-as-documentation",
        "docs/driver-recipes/rtl8821au.md (planned)",
        "baseline-only; script and output retired in LIVE (TXPWR_BY_RATE_EN=0); provenance only",
    ),
    "chips/rtl8852au/gen_constants.py": (
        "preserve-as-documentation",
        "docs/driver-recipes/rtl8852au.md (planned)",
        "baseline-only; chip retired in LIVE 9f018fe2; provenance record only",
    ),
    "chips/rtl8852au/gen_rfk_tables.py": (
        "preserve-as-documentation",
        "docs/driver-recipes/rtl8852au.md (planned)",
        "baseline-only; chip retired in LIVE 9f018fe2; provenance record only",
    ),
    "chips/rtl8852au/gen_tables.py": (
        "preserve-as-documentation",
        "docs/driver-recipes/rtl8852au.md (planned)",
        "baseline-only; chip retired in LIVE 9f018fe2; provenance record only",
    ),
    # --- verify_pcap.py chips: retarget only those that need a new replay decoder
    "chips/ar9271_v2/verify_pcap.py": (
        "keep-as-host-script",
        "host recipe until porting::ath9k engine exists",
        "blocked: needs new replay decoder (ath9k_htc, 5-pipe) + Rust chip driver",
    ),
    "chips/mt7921au/verify_pcap.py": (
        "keep-as-host-script",
        "host recipe until porting::connac engine exists",
        "blocked: needs new replay decoder (connac2 unified bus) + Rust chip driver",
    ),
    "chips/rtl8192eu/verify_pcap.py": (
        "keep-as-host-script",
        "host recipe until porting::rtl8xxxu engine exists",
        "blocked: needs new replay decoder (rtl8xxxu) + Rust chip driver",
    ),
    "chips/rtl8922au/verify_pcap.py": (
        "keep-as-host-script",
        "host recipe until porting::rtw89 engine exists",
        "blocked: needs new replay decoder (rtw89/8922au) + Rust chip driver",
    ),
    "chips/rt2870/verify_pcap.py": (
        "replace-by-test",
        "crates/wifit3-drivers/tests/rt2870 (retired)",
        "baseline-only; rt2870 removed in LIVE 9f018fe2; also needs RxReaderStub shim",
    ),
    "chips/rtl8852au/verify_pcap.py": (
        "replace-by-test",
        "crates/wifit3-drivers/tests/rtl8852au (retired)",
        "baseline-only; rtl8852au removed in LIVE 9f018fe2; needs usb_capture/replay patch port",
    ),
}


# LIVE-only chips scripts pinned to LIVE commit 9f018fe2 (read-only triage audit,
# 2027-01-01). These exist in LIVE but not in the baseline-pinned inventory; they
# are appended to the tool ledger as an additive overlay so no LIVE script is
# silently omitted. Entries are (rel_path, disposition, rust_equivalent, notes,
# size_bytes, sha256); sizes/hashes come from `git show HEAD:<path>` at the pinned
# commit, never from a dirty working tree.
LIVE_TOOL_OVERLAY = [
    ("scripts/chips/mt7601u/capture_mt7601u.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live USB cold-boot capture via tshark/airmon-ng/sudo; interactive hardware bring-up", 7433, "62ac4cf6dfb501754c889167e2c73da30acf26f1d3f228c45b08625328db8bee"),
    ("scripts/chips/mt76x0u/capture_our_hops.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live driver connect + tshark side-by-side capture; requires hardware dongle", 8154, "3077760b2a443f12b10ecf29019ab87a9e88628e7016d5af0db6668901fd7359"),
    ("scripts/chips/mt76x0u/extract_mt7610u_fw.py", "port-to-Rust", "crates/wifit3-devtools::extract::mt7610u (planned)", "Offline pcap parser: extracts ILM/DLM/IVB chunks to deterministic FW body .bin", 10712, "af4f2e3b2f201c1aed096ac90c4665bb472dfefaab038d4f01e732c444b78d3b"),
    ("scripts/chips/mt76x0u/mt76x0u_wire_dump.py", "port-to-Rust", "crates/wifit3-devtools::wire::mt76x0u (planned)", "Offline USB transaction extractor/formatter from pcap (vendor ctrl + bulk MCU)", 9074, "8f220db938e195d91db21ad638098a25175e6d48e08209f979f9a2428109c6e6"),
    ("scripts/chips/mt76x0u/pair_mcu_io.py", "port-to-Rust", "crates/wifit3-devtools::wire::mt76x0u (planned)", "Offline MCU OUT/IN sequence pairing by seqnum from pcap; anomaly reporter", 4945, "ce8d43f3a23fa5262f1c3385f59682f881842b1493e983551e1f3b6462d5609c"),
    ("scripts/chips/rt3572/efuse_delta.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live EFUSE read (byte vs word address) via libusb; hardware diagnostic probe", 7871, "4c535a3fdf6d5b8f29c0121c316951609105993888a84305e6dbfa3b6f5a8b4f"),
    ("scripts/chips/rt3572/rt2800_ctrl_diff.py", "port-to-Rust", "crates/wifit3-devtools::verify::rt3572 (planned)", "Offline pcap vendor ctrl diff (kernel vs our bring-up); register write comparator", 12319, "6603cb40294f425f17453777845663cce909b50d0f62cde8b2c1ff200c147895"),
    ("scripts/chips/rt3572/test_hw_rt3572.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Phased live hardware test (open/fw/usbinit/macinit/bbpinit/rfinit/rx)", 39535, "ceafdc741d2214f760e3757b19951f703da82e1bfed7dd9dd7681246297baa8e"),
    ("scripts/chips/rt5572/extract_init_seq.py", "port-to-Rust", "crates/wifit3-devtools::tables::rt5572 (planned)", "Offline tshark extractor to INIT_SEQ table (register write sequence)", 1379, "bad0a79d09c7d53e876e0b9538623032b2269377818ee9f930ea0640e8dd4836"),
    ("scripts/chips/rt5572/extract_rt5572_direct.py", "port-to-Rust", "crates/wifit3-devtools::extract::rt5572 (planned)", "Offline FW reassembler from vendor pcap (addr-sorted bulk chunks) to rt5572.bin", 1374, "d0aa7b721c1bc83ca547a84e444f35331b8408abaeeaad037fde5c66335b5edf"),
    ("scripts/chips/rt5572/extract_rt5572_fw.py", "port-to-Rust", "crates/wifit3-devtools::extract::rt5572 (planned)", "Offline pyshark FW extractor (alt implementation) to firmware .bin", 1586, "f4a4fdeb2021bae07ea901a7bd3fc4f051245267211ff3cc4bf43300a3bfb6cf"),
    ("scripts/chips/rt5572/extract_rt5572_seq.py", "port-to-Rust", "crates/wifit3-devtools::verify::rt5572 (planned)", "Offline vendor ctrl sequence extractor to trace text", 1855, "fd3366b6c2306b9c7042000e8552d64673e51e7e002f503cfc25cf41a934a909"),
    ("scripts/chips/rt5572/fw_chunks.txt", "preserve-as-documentation", "docs/driver-recipes/rt5572.md (planned)", "Forensic register-chunk dump (addr hex); one-off analysis artifact", 8640, "2b01ee38fa832d04883203874a24d05833c5ae7c69283209e25aff1444810342"),
    ("scripts/chips/rt5572/generate_tuning.py", "port-to-Rust", "crates/wifit3-devtools::tables::rt5572 (planned)", "Offline tuning sequence compactor (BASE_2G/BASE_5G + per-channel deltas)", 4164, "75df59fd27e27d49014fb491a8dda0f6a63827752f153815a3b521d9133cef0d"),
    ("scripts/chips/rtl8187/analyze_native.py", "preserve-as-documentation", "docs/driver-recipes/rtl8187.md (planned)", "Hardcoded Windows-path capture state machine analysis; one-off diagnostic", 4692, "ec083641349bb5f58eda3895a855b11ed59a37ec60eaa35da66eec20c9079879"),
    ("scripts/chips/rtl8187/diff_caps.py", "preserve-as-documentation", "docs/driver-recipes/rtl8187.md (planned)", "One-off 3-pcap vendor write diff (fixed trigger 0xff40 ea98); hardcoded paths", 3265, "31ce98c8a9fda301029377459befc54fd4b0205fd26777e9ca8792665eb134e8"),
    ("scripts/chips/rtl8187/diff_everything.py", "preserve-as-documentation", "docs/driver-recipes/rtl8187.md (planned)", "One-off unfiltered diff across all host-to-device ctrl transfers; hardcoded paths", 3313, "4bf1ba6141207358190b279726236bc5d625f051dbc70f42832f2ce19df1b991"),
    ("scripts/chips/rtl8188ftv_dkms/verify_rx.py", "replace-by-test", "crates/wifit3-drivers/tests/rtl8188ftv_dkms (planned)", "Offline RX decode verification (iter_rx + WlanFrameParser vs tshark 802.11 dissector)", 6660, "563f764faf79d48dc6533088346f2ee4f26a8d44f7fb368268bf0696cbfdced0"),
    ("scripts/chips/rtl8821au_dkms/verify_channels.py", "replace-by-test", "crates/wifit3-drivers/tests/rtl8821au_dkms (planned)", "Offline per-channel RF retune byte-diff (iw.log to pcap slice to replay set_channel_bw)", 4541, "a4de7b64ea247175c876eb87206989b4efda1bc0d3489e160c9e848f4171fb7e"),
    ("scripts/chips/rtl8821au_dkms/verify_efuse_pcap.py", "replace-by-test", "crates/wifit3-drivers/tests/rtl8821au_dkms (planned)", "Offline EFUSE probe replay (chip-version + autoload + byte loop)", 2110, "0477b8840650c853ec70889e47d4869d7a8a68c429f8a674653338b035137bc2"),
    ("scripts/chips/rtl8821cu_dkms/dc_ab.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live A/B: N interleaved boots with DC cancellation RUN vs NO-OP (monkeypatched)", 4178, "a6ed61cd6987710b82fc2c4ca1f7b3f54e66ea1667fbfcfb1b27912d30764648"),
    ("scripts/chips/rtl8821cu_dkms/dc_steps.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live subtractive A/B: which analog step (LNA/3-wire/ck320) destabilizes RX", 3950, "4a4938b9839fb4d0f041cb59263630b9369093fe8e6cd004acc6c8306f2307a7"),
    ("scripts/chips/rtl8821cu_dkms/prime_ablation.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live cold-boot ablation: prime off / reband / stock modes in separate processes", 5241, "12773172da13262285b411d96e5381cf8d4728c5486a00912e8a1608e6965bad"),
    ("scripts/chips/rtl8821cu_dkms/warm_reattach_repro.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live reconnect deafness repro: runtime 5G-to-2.4G hops + warm-reattach park/measure", 10975, "35f1f57d440c8189c81356c31fdba6c7a5ee7043c8f5ae508c1edf042695ab2d"),
    ("scripts/chips/rtl8822bu_dkms/cck_capref.py", "port-to-Rust", "crates/wifit3-devtools::verify::rtl8822bu (planned)", "Offline vendor CCK capture reference: tshark bulk-IN to Tally walk to per-AP CCK%", 2956, "6f3c60b389f6ac6f40c26a331a77b16e12f53018d9d5dcd63be2a1e953d352ea"),
    ("scripts/chips/rtl8822bu_dkms/cck_diag.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live CCK vs OFDM diagnostic: connect + monitor + RX rate split (CCK<4) + register overrides", 16774, "a0993d474bc838d634a3f287bffa7130ad9906f000fb4f51c6d81ddea5e36ecc"),
    ("scripts/chips/rtl8822bu_dkms/driver_rx_probe.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live passive driver RX path probe (connect + reader thread + watchdog; no TX)", 3530, "a37a3f7578706dced26d1ef9ed6012785312ba24e3c6c822556a3c4d3abe7b7c"),
    ("scripts/chips/rtl8822bu_dkms/hop_timing.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live hop timing + per-channel beacon attribution under real scanner cadence", 5846, "d56cca1019ade1131d3a3eb57e63bdabfc2989adb80235f8f343edec8ad2c6ca"),
    ("scripts/chips/rtl8822bu_dkms/soak_2g.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live cold-boot soak: repeated connect-ch1 listen-close; quantifies intermittent deaf rate", 3025, "b06c8bccf9e7679ee052fb2955a15fac32ba68568b6d7bf1219e758e37ecbfbf"),
    ("scripts/chips/rtl8822bu_dkms/synth_lock_probe.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live synth lock recovery probe: cold boots + sequential recovery attempts (RF18 bit15)", 4261, "b102422268a7fdba2759545b19d175a42e808148ab67a80450c9e7d76982a1df"),
    ("scripts/chips/rtl8822bu_dkms/test_hw.py", "keep-as-host-script", "host lab recipe (kept as Python until hardware harness is ported)", "Live hardware smoke test: phases open/init/beacon with beacon counting per channel", 18262, "6c796a9a87b2b145425d5d1c11aaa81dfa24e13ed84d185adf500b7c3f9d3cf1"),
    ("scripts/chips/rtl8822bu_dkms/verify_abg_hop.py", "replace-by-test", "crates/wifit3-drivers/tests/rtl8822bu_dkms (planned)", "Offline airodump abg scan replay: channel seq from RF18 reads to set_channel_bw diff", 5820, "3b9acf595f3b7f8f6fb8eacbdabe31bf46c46433e7b0e3396b269f65095d3c8f"),
    ("scripts/chips/rtl8822bu_dkms/verify_channels.py", "replace-by-test", "crates/wifit3-drivers/tests/rtl8822bu_dkms (planned)", "Offline per-channel RF retune byte-diff (iw.log to pcap slice to chan.switch_channel)", 6376, "1f2115c187a20f18a809cff8d4c1283a9cd8f8de1d8626da072b2c29a1bd1bcb"),
    ("scripts/chips/rtl8822bu_dkms/verify_full_audit.py", "replace-by-test", "crates/wifit3-drivers/tests/rtl8822bu_dkms (planned)", "Offline severe audit: single-cursor whole cap-1 wire (MATCHED/DARK/DIVERGENT census)", 7850, "b6a2bbc406e36e3df753e4b89fbe29713cbd6d3670fe3c4a3928a929e2c0bbaf"),
    ("scripts/chips/rtl8822bu_dkms/verify_initial_tune.py", "replace-by-test", "crates/wifit3-drivers/tests/rtl8822bu_dkms (planned)", "Offline initial 2.4 GHz tune (band switch + CCK-enable + RFE mux) byte-diff", 4151, "3d90bf267b2fc6a5e826db2d0fd03c60f96870d9a95ea5728dbea2cb4467b88e"),
    ("scripts/chips/rtl8822bu_dkms/verify_strict_audit.py", "replace-by-test", "crates/wifit3-drivers/tests/rtl8822bu_dkms (planned)", "Offline strict per-phase audit: keeps strict replay + enumerates DARK tail registers", 8135, "2cf66fba400a4f8924d8dcb0452db841bad5381953554fe4a5e841d53b0c3458"),
]


def live_overlay_evidence(disp: str) -> str:
    if disp in ("port-to-Rust", "replace-by-test"):
        return "triaged-live-overlay (read-only audit, pinned LIVE 9f018fe2); implementation/test pending"
    if disp == "keep-as-host-script":
        return "triaged-live-overlay (read-only audit, pinned LIVE 9f018fe2); kept as host recipe"
    return "triaged-live-overlay (read-only audit, pinned LIVE 9f018fe2); documentation artifact"


def tool_disposition(path: str) -> str:
    rel = path[len("scripts/"):]
    if rel in PHASE12_DISPOSITIONS:
        return PHASE12_DISPOSITIONS[rel][0]
    if rel in CHIP_TOOL_OVERRIDES:
        return CHIP_TOOL_OVERRIDES[rel][0]
    fn = rel.rsplit("/", 1)[-1]
    if rel.startswith("chips/"):
        if fn == "verify_pcap.py":
            return "replace-by-test"
        if fn.endswith(".py") and re.match(r"(gen_|extract_|dump_|find_|decode_|analyze_|probe_pau|warm_|regs)", fn):
            return "port-to-Rust"
        if fn.endswith((".md", ".txt")):
            return "preserve-as-documentation"
        return "keep-as-host-script"
    if rel.startswith(("porting/", "baseline/", "generators/")):
        return "port-to-Rust" if fn.endswith(".py") else "preserve-as-documentation"
    if rel.startswith("id/"):
        if fn.startswith("test_"):
            return "replace-by-test"
        return "port-to-Rust"
    if rel.startswith("ui/"):
        if fn.startswith("bench_") or fn == "vault_bench.py":
            return "replace-by-test"
        if fn == "make_vault_fixture.py":
            return "port-to-Rust"
        return "keep-as-host-script"
    if rel.startswith("termux/"):
        return "keep-as-host-script" if fn == "install.sh" else "port-to-Rust"
    if rel in ("dev.py", "bringup.py", "release.py"):
        return "port-to-Rust"
    if fn.endswith((".md", ".txt")):
        return "preserve-as-documentation"
    if fn.endswith((".pcap", ".cap", ".pcapng", ".gitignore")):
        return "keep-as-host-script"
    return "keep-as-host-script"


PHASE3_PORTED = {
    "crack/handshake.py": ("wifit3-types", "crates/wifit3-types/src/models/handshake_crack.rs", "Ported handshake crackability, pairing and hc22000 line building; tests/crack/test_wpa_handshake.py ported with the Phase 8 batch (59 tests in wifit3-types, hashline-binding halves in wifit3-crypto)."),
    "text.py": ("wifit3-types", "crates/wifit3-types/src/text.rs", "Ported with SSID sanitization/display helpers and golden tests."),
    "dot11/__init__.py": ("wifit3-protocol", "crates/wifit3-protocol/src/lib.rs", "Ported protocol module surface and re-exports."),
    "dot11/aes_cmac.py": ("wifit3-crypto", "crates/wifit3-crypto/src/aes.rs", "Ported AES-128/CBC/CMAC primitives with RFC 4493 vectors."),
    "dot11/ap.py": ("wifit3-protocol", "crates/wifit3-protocol/src/ap.rs", "Ported AP-side frame builders and BSS config parser."),
    "dot11/auth_assoc.py": ("wifit3-protocol", "crates/wifit3-protocol/src/auth_assoc.rs", "Ported Open-System auth/association builders and status text."),
    "dot11/btm.py": ("wifit3-protocol", "crates/wifit3-protocol/src/btm.rs", "Ported BTM request builder and parser."),
    "dot11/chan.py": ("wifit3-protocol", "crates/wifit3-protocol/src/chan.rs", "Ported channel/operating-class helpers."),
    "dot11/csa.py": ("wifit3-protocol", "crates/wifit3-protocol/src/csa.rs", "Ported CSA beacon/action builders."),
    "dot11/deauth.py": ("wifit3-protocol", "crates/wifit3-protocol/src/deauth.rs", "Ported deauth/disassoc builders and reason text."),
    "dot11/eap.py": ("wifit3-protocol", "crates/wifit3-protocol/src/eap.rs", "Ported EAP packet parsing/classification."),
    "dot11/eapol.py": ("wifit3-protocol", "crates/wifit3-protocol/src/eapol.rs", "Ported EAPOL-Key framing and MIC helpers."),
    "dot11/ie.py": ("wifit3-protocol", "crates/wifit3-protocol/src/ie.rs", "Ported IE walkers/builders; Elements parser in elements.rs, SSID text in wifit3-types/src/text.rs."),
    "dot11/mac.py": ("wifit3-protocol", "crates/wifit3-protocol/src/mac.rs", "Ported MAC conversion and header helpers."),
    "dot11/packet.py": ("wifit3-protocol", "crates/wifit3-protocol/src/packet.rs", "Ported packet model and EAPOL view."),
    "dot11/parser.py": ("wifit3-protocol", "crates/wifit3-protocol/src/parser.rs", "Ported 802.11 frame parser."),
    "dot11/pmf.py": ("wifit3-types", "crates/wifit3-types/src/dot11.rs", "Ported PMF posture classification; exposed on AccessPoint."),
    "dot11/probe.py": ("wifit3-protocol", "crates/wifit3-protocol/src/probe.rs", "Ported probe request/response builders."),
    "dot11/rsn.py": ("wifit3-protocol", "crates/wifit3-protocol/src/rsn.rs", "Ported RSN/WPA element parsers."),
    "dot11/sae.py": ("wifit3-protocol", "crates/wifit3-protocol/src/sae.rs", "Ported SAE Commit/Confirm framing and status handling."),
    "dot11/wep/__init__.py": ("wifit3-protocol", "crates/wifit3-protocol/src/wep.rs", "Ported WEP module surface."),
    "dot11/wep/crypto.py": ("wifit3-protocol", "crates/wifit3-protocol/src/wep.rs", "Ported WEP ICV/ChopChop/ARP forge logic."),
    "dot11/wpa.py": ("wifit3-protocol", "crates/wifit3-protocol/src/wpa.rs", "Ported WPA handshake/key-info classification."),
    "dot11/wsc/__init__.py": ("wifit3-protocol", "crates/wifit3-protocol/src/wsc/mod.rs", "Ported WSC module surface and re-exports."),
    "dot11/wsc/assoc_ie.py": ("wifit3-protocol", "crates/wifit3-protocol/src/wsc/assoc_ie.rs", "Ported WPS association vendor IE builder."),
    "dot11/wsc/crypto.py": ("wifit3-crypto", "crates/wifit3-crypto/src/wsc.rs", "Ported WSC KDF, PIN and authenticator primitives."),
    "dot11/wsc/element.py": ("wifit3-protocol", "crates/wifit3-protocol/src/wsc/element.rs", "Ported WPS vendor element parser."),
    "dot11/wsc/identity.py": ("wifit3-protocol", "crates/wifit3-protocol/src/wsc/identity.rs", "Ported WSC text/device-type/identity extraction."),
    "dot11/wsc/messages.py": ("wifit3-protocol", "crates/wifit3-protocol/src/wsc/build.rs", "Ported message builders; TLV/EAP framing in wsc/{tlv,eap,attrs}.rs."),
    "models/__init__.py": ("wifit3-types", "crates/wifit3-types/src/models/mod.rs", "Ported model module surface and re-exports."),
    "models/access_point.py": ("wifit3-types", "crates/wifit3-types/src/models/access_point.rs", "Ported AccessPoint model and capture helpers."),
    "models/client.py": ("wifit3-types", "crates/wifit3-types/src/models/client.rs", "Ported Client model."),
    "models/device_id.py": ("wifit3-types", "crates/wifit3-types/src/models/device_id.rs", "Ported device identity/product models."),
    "models/handshake.py": ("wifit3-types", "crates/wifit3-types/src/models/handshake.rs", "Ported handshake capture model and EAPOL packet view."),
    "models/identity.py": ("wifit3-types", "crates/wifit3-types/src/models/identity.rs", "Ported AP/client identity evidence resolution."),
    "models/jobs.py": ("wifit3-types", "crates/wifit3-types/src/models/jobs.rs", "Ported job/tool result models."),
    "id/__init__.py": ("wifit3-fingerprint", "crates/wifit3-fingerprint/src/lib.rs", "Ported fingerprint module surface and re-exports."),
    "id/client.py": ("wifit3-fingerprint", "crates/wifit3-fingerprint/src/client.rs", "Ported client category fingerprint rules."),
    "id/common.py": ("wifit3-fingerprint", "crates/wifit3-fingerprint/src/lib.rs", "Ported OUI lookup and canonical vendor helpers."),
    "id/product.py": ("wifit3-fingerprint", "crates/wifit3-fingerprint/src/product.rs", "Ported product/router fingerprint resolution."),
    "id/ssid.py": ("wifit3-fingerprint", "crates/wifit3-fingerprint/src/ssid.rs", "Ported SSID suffix stripping."),
    "id/vendors.py": ("wifit3-fingerprint", "crates/wifit3-fingerprint/src/generated_data.rs", "Generated embedded OUI dataset; lookup parity tests in wifit3-fingerprint."),
}


PHASE7_PORTED = {
    "crack/hc22000_format.py": (
        "wifit3-crypto",
        "crates/wifit3-crypto/src/hc22000_format.rs",
        "ported",
        "Ported Hashcat 22000 line format: parse/read, hashline ids, PMKID/EAPOL builders.",
    ),
    "crack/passwords.py": (
        "wifit3-crypto",
        "crates/wifit3-crypto/src/passwords.rs",
        "ported",
        "Ported expand_wordlists, SSID variants (cases, suffixes, leetspeak, numbers), all_ssid_variants with $HEX encoding for non-UTF-8 SSIDs, ssid_passwords cap and text-mode wordlist reading; the embedded list is generated_data::DEFAULT_PASSWORDS_ASSET.",
    ),
    "crack/prng.py": (
        "wifit3-crypto",
        "crates/wifit3-crypto/src/prng.rs",
        "ported",
        "Ported glibc, Ralink/MediaTek LFSR and eCos PRNG models plus nonce/seed recovery.",
    ),
    "crack/sae.py": (
        "wifit3-crypto",
        "crates/wifit3-crypto/src/sae.rs",
        "ported",
        "Ported SAE P-256 arithmetic, SSWU/HKDF derive_pt and H2E/hunting-and-pecking PWE helpers with fixed-width U256.",
    ),
    "crack/sae_recovery.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/sae_recovery.rs",
        "skeleton-partial",
        "Ported SaeTarget, store_recovered_state, sae_target and passphrase_matches; recover_sae_capture deferred to Phase 8/9 campaign callers.",
    ),
    "crack/state_search.py": (
        "wifit3-crypto",
        "crates/wifit3-crypto/src/state_search.rs",
        "ported",
        "Ported rand/mask extraction, GF(2) equation solving and scalar-to-PRNG-state recovery.",
    ),
    "crack/wpa_psk.py": (
        "wifit3-protocol",
        "crates/wifit3-protocol/src/wpa_psk.rs",
        "ported",
        "Ported PMK/PMKID/MIC matching, hashcat plain decoding and psk_verdict across KDV 1/2/3 and FT.",
    ),
    "persist/ap_state.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/ap_state.rs",
        "ported",
        "Ported .meta AP state: hashlines, keys, CURRENT/STALE/NOT VERIFIED status, live verifications and capture records.",
    ),
    "persist/capture_history.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/capture_history.rs",
        "ported",
        "Ported legacy/aggregate capture index, payload readers and summary counts.",
    ),
    "persist/common.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/common.rs",
        "ported",
        "Ported filename/regex helpers; safe_ssid and BSSID conversion re-exported from wifit3-types/src/text.rs.",
    ),
    "persist/config.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/config.rs",
        "ported",
        "Ported TOML config model: typed load/save, legacy migration, unknown-key retention (plan 29.1), atomic writes.",
    ),
    "persist/exhaustion.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/exhaustion.rs",
        "ported",
        "Ported wordlist exhaustion records in .meta with merge/latest semantics.",
    ),
    "persist/hc22000.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/hc22000.rs",
        "ported",
        "Ported Hashcat 22000 import/dedupe into per-AP aggregate files and .meta dates.",
    ),
    "persist/meta.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/meta.rs",
        "ported",
        "Ported .meta JSON store: sorted-key atomic writes, BSSID scan cache, field updates.",
    ),
    "persist/pcap.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/pcap.rs",
        "ported",
        "Ported classic pcap/pcapng read/write, link-layer stripping and radiotap/FCS handling; the analysis half (FourWayHandshake, HandshakePcaps, read_handshakes, read_access_points) lives in crates/wifit3-storage/src/pcap_analysis.rs.",
    ),
    "persist/probed_ssids.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/probed_ssids.rs",
        "ported",
        "Ported append-only probed-SSID wordlist with report-once errors.",
    ),
    "persist/sae_capture.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/sae_capture.rs",
        "ported",
        "Ported SAE capture JSON/hc49800/hc51200 writers and scalar-dedupe reader.",
    ),
    "persist/save.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/save.rs",
        "ported",
        "Ported capture save layer: fresh paths, hc22000 dedupe/consolidate, credential writers.",
    ),
    "persist/capture_import.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/capture_import.rs",
        "ported",
        "Ported directory/zip/pcap/hc22000/potfile/.meta import through the hand-written ZIP reader in crates/wifit3-storage/src/zip.rs (stored+deflate, CRC verification, entry/byte caps, traversal and symlink rejection, plan 25.4), plus save_psks/_save_psk over the Vault.",
    ),
    "persist/vault.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/vault.rs",
        "ported",
        "Ported the Vault: capture index cache, ap_state/pcap_handshakes caches with revisions and change listeners, reads/summary, SSID-family/sibling propagation (synchronous), the key and hashline/PMKID/SAE-commit saves, delete/recover/legacy-consolidation/zip-export/nickname-maintenance paths, add_probed_ssids/probed_ssids, and the _auto_crack/_auto_crack_sae triggers. Typed difference (plan 8.2/22.3): the manager owns the Vault, so auto-crack submissions cross the crate boundary as data over an mpsc channel (AutoCrackRequest) drained by wifit3-vault's JobManager at the top of poll_jobs, instead of the baseline's synchronous in-save submit_job call.",
    ),
    "wlan/sink.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/sink.rs",
        "skeleton-partial",
        "OfflineSink ports the pure model-folding half (AP/client registry, signal smoothing, decloak, siblings, handshake/PMKID, WPS identity, SAE commits, WEP IV tally, own-MAC registry) where persist/pcap.rs analysis needs it; packet_stats, async waiters, TX/injection helpers, remove_access_point, delayed own-MAC release and the WEP ARP/ChopChop rings land with the live PacketSink in wifit3-wireless (plan 22.3).",
    ),
}

PHASE8_PORTED = {
    "crack/default_psks.py": (
        "wifit3-crypto",
        "crates/wifit3-crypto/src/default_psks.rs",
        "ported",
        "Ported the BSSID-derived default-passphrase algorithms (bssid_as_psk) with the WPA-passphrase validity filter and dedup; tests/crack/test_default_psks.py ported.",
    ),
    "crack/wep.py": (
        "wifit3-crypto",
        "crates/wifit3-crypto/src/wep.rs",
        "ported",
        "Ported RC4 keystream, ARP known-plaintext keystream recovery and the native PTW cracker (additive per-IV votes, bounded best-first search, tolerant verification); tests/crack/test_wep_crack.py ported (the pickle round-trip becomes a Clone round-trip).",
    ),
    "vault/tools/base.py": (
        "wifit3-vault",
        "crates/wifit3-vault/src/tools/base.rs",
        "ported",
        "Ported the VaultTool trait (name/label/capabilities/capture_types/can_crack/launch/poll_status/auto_crack_config/apply), the jobs-dir layout and require_hashlines; tests/vault/test_cracker.py's queue-label case ported in tools/cracker.rs.",
    ),
    "vault/tools/cracker.py": (
        "wifit3-vault",
        "crates/wifit3-vault/src/tools/cracker.rs",
        "ported",
        "Ported the shared wordlist queue (CrackQueue: tool_state persistence, SSID-passwords slot, labels) and the CrackerTool state machine (apply/wordlist_ended/exhaustion recording/progress strings) as the Cracker trait plus result helpers.",
    ),
    "vault/tools/cpu_crack.py": (
        "wifit3-vault",
        "crates/wifit3-vault/src/tools/cpu_crack.rs",
        "ported",
        "Ported the built-in CPU cracker (wordlist expansion, default-passwords sentinel entry, SSID-variant ordering, per-ESSID PMK derivation with injectable derive_pmk hook, stop/pause/skip, adoption and exhaustion); tests/vault/test_cpu_crack.py ported 1:1 (18 tests).",
    ),
    "vault/tools/sae_crack.py": (
        "wifit3-vault",
        "crates/wifit3-vault/src/tools/sae_crack.rs",
        "ported",
        "Ported the built-in SAE cracker (stored-PWE targets via wifit3-storage sae_recovery, capture re-read per run, Commit-keyed exhaustion, SSID-variant fallback); tests/vault/test_sae_crack.py ported (10 tests; the Vault().manager registration test uses JobManager::new).",
    ),
    "vault/manager.py": (
        "wifit3-vault",
        "crates/wifit3-vault/src/manager.rs",
        "ported",
        "Ported JobManager over the VaultAccess trait (jobs.json load/save with legacy fields, reconcile_on_startup, submit/poll/stop/skip/pause/resume/clear/kill_all, cracked-key persistence with propagation logging, synthetic captures) plus the auto-crack channel drain (tool-side gates: auto_crack_config, can_crack, probed-SSID injection); tests/vault/test_manager.py ported (45 tests incl. the hashcat reconcile case and the auto-crack drain; the async-propagation log case becomes a synchronous Err assertion).",
    ),
    "vault/tools/hashcat.py": (
        "wifit3-vault",
        "crates/wifit3-vault/src/tools/hashcat.rs",
        "ported",
        "Ported the Hashcat adapter: per-wordlist external process (explicit argument vector, never a shell), --status-json log parsing, potfile key recovery, pidfile stale-pid cleanup, quit/pause/resume keypresses with kill escalation, process tracking with /proc image identity; tests/vault/test_hashcat.py ported (the Windows console-input path is a separate parity target, plan 26.4).",
    ),
    "vault/tools/hashcat_keypress.py": (
        "wifit3-vault",
        "crates/wifit3-vault/src/tools/hashcat_keypress.rs",
        "ported",
        "Ported the POSIX keypress channel: hashcat's stdin is a named pipe beside its log (libc::mkfifo + O_RDWR), send() writes a keypress and detects a dead reader via ENXIO; tests/vault/test_hashcat_keypress.py posix cases ported. The Windows CONIN$ console-input path is deferred (plan 26.4).",
    ),
    "vault/tools/hashcat_console.py": (
        "wifit3-vault",
        "crates/wifit3-vault/src/tools/hashcat_keypress.rs",
        "skeleton-partial",
        "Windows-only console-input helper (launch/keypress via CONIN$), never imported by the baseline; the linux/arm64/android build uses the POSIX named-pipe channel in hashcat_keypress.rs instead. Windows is a separate parity target (plan 26.4).",
    ),
    "vault/tools/hashtopolis.py": (
        "wifit3-vault",
        "crates/wifit3-vault/src/tools/hashtopolis.rs",
        "ported",
        "Ported the Hashtopolis tool: a background worker uploads the WPA*01/02 hashlines, creates the task and polls progress/cracked keys; poll_status reads the cached result, stop archives the task, and an ADOPTABLE relaunched app re-attaches from job.api_id; tests/vault/test_hashtopolis.py tool cases ported (14 tests via a scripted fake API).",
    ),
    "vault/tools/hashtopolis_api.py": (
        "wifit3-vault",
        "crates/wifit3-vault/src/tools/hashtopolis_api.rs",
        "ported",
        "Ported the Hashtopolis client: User API (POST /api/user.php) and JSON:API v2 (JWT) with pagination, the server-error/unreachable/invalid-url taxonomy, and an injectable Transport; HttpTransport is a hand-rolled HTTP/1.1 client over TcpStream (no external HTTP dep), HTTPS documented as a gap (plan 8.2/26.4); tests/vault/test_hashtopolis.py API cases ported (29 tests via a mock transport).",
    ),
}

PHASE9_PORTED = {
    "campaigns/campaign.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/campaign.rs",
        "ported",
        "Ported the Campaign base lifecycle: the CampaignSlot radio mutex (baseline class-level active slot as an owned object), worker-thread driver with cooperative stop, exit-driven teardown on completion/stop/crash, lazy reaping, and the injectable IfaceSelector channel gate; typed differences recorded (std threads per ADR-0002, in-loop check_auto_stop, Result+panic containment, status rendering left to the TUI); tests/campaigns/test_campaign_base.py mirrored 8/8 + 4 additions.",
    ),
    "campaigns/treelog.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/treelog.rs",
        "ported",
        "Ported the tree-connector log markup (header/branch/leaf family + on_* badges + rich.markup.escape) with the baseline's exact strings.",
    ),
    "campaigns/deauth.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/deauth.rs",
        "ported",
        "Ported the Deauth campaign (round-robin client bursts, broadcast deauth, CSA-only PMF path, new-capture stop condition) plus the DeauthClientOnce/DeauthBroadcastOnce menu actions, over the wifit3-wireless radio boundary traits (RadioArray/RadioLease/RadioInterface, the campaign-facing slice of wlan/array.py + wlan/interface.py whose real implementation is Phase 6); csa_target_channel (eviltwin/campaign.py) landed in audit/src/csa.rs; tests/campaigns/test_deauth.py mirrored 14/14 via the recording fake radio.",
    ),
    "campaigns/decloak.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/decloak.rs",
        "ported",
        "Ported the decloak campaign (sibling-SSID candidate generation, directed/broadcast probe sweeps, association claim sweep) plus KnownDecloakCampaign; the auth/assoc exchange is the injectable wifit3-wireless::station Association boundary (real exchange = Phase 6, the baseline's tests inject a fake the same way); the remembered-SSID gate moves from the baseline's process-global Config read in visible() to construction (new returns None); tests/campaigns/test_decloak.py mirrored 11/11.",
    ),
    "campaigns/pbc.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/pbc.rs",
        "ported",
        "Ported WpsPbcCampaign from the live project HEAD (9f018fe2): opportunistic PBC capture — stopped/no-card guards ('stopped before start'; the lease error stands in for the baseline's elected-card check as 'no card can reach channel'), the channel+BSSID+RX-ACK+active-monitor lease with the SETTLE_S wait and active-monitor MAC adoption, the WPS enrollee assoc trailer IE (WSC 2.0 version ext when ap.wps_version == '2.0'), the active-monitor warning log + 'Continuing anyway' line, associate(5) with 'assoc failed (<reason>); running EAPOL anyway', the enrollee attempt over WlanTransport/LiveTransport (msg 8s / eapol-start 6s / overall 40s, tx_ack resends 4) behind the injectable EnrolleeAttempt seam (the baseline monkeypatches WpsEnrollee), the CampaignContext LogWriter/stop_signal handles for sub-collaborator logging + cooperative stop, and the non-SUCCESS client-leaving deauth while the lease is still open; tx_observer (UI dashboard hook, no campaign caller) not ported; tests/campaigns/test_wps_pbc.py mirrored 2/2 + 6 additions, test_wps_pbc_recovery.py's leaving-frame cases mirrored in protocol deauth.rs and the patient-enrollee default in wps/enrollee.rs.",
    ),
    "campaigns/pin.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/pin.rs",
        "ported",
        "Ported WpsCampaign from the live project HEAD (9f018fe2): the full WPS PIN sweep — BSSID-seeded known/OUI PINs ahead of COMMON_PINS, common-list phase then first_half/second_half sweeps with dead-prefix skipping, single-attempt half testing via the injectable PinAttemptFn (live _try_pin seamed onto WpsRegistrar), PixieDust half/full results verified by a pin attempt, the detached worker thread with polled mpsc result channel (std threads per ADR-0002, no subprocess pool), lossy-reply retry bounded to MAX_TIMEOUT_RETRIES on known-NACKing APs, refusal bail (REFUSAL_BAIL) with relentless mode (MAC rotation/cycle wrap/no bail, permanent-lock escape), LockTracker-driven lock handling with measured backoff and zero-progress bail (MAX_LOCKS_NO_PROGRESS), .run state load/save (save-every-16, resume verify with PIN rotation and changed-PIN reset, bssid default on load), progress/ETA helpers, lease+association+transport setup and idempotent teardown; tests/campaigns/test_wps_campaign.py mirrored 45 cases adapted to the std-thread model (process-pool-specific cases replaced by worker-handle/abandon and teardown-idempotence tests); UI-only status markup cases left to the TUI.",
    ),
    "campaigns/eviltwin/__init__.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eviltwin/mod.rs",
        "ported",
        "Ported the EvilTwin module surface: re-exports (EvilTwinCampaign, EvilTwinInput, PuntMode, Punter, FakeAP, ClientPhase, default_punt_modes, csa_target_channel) plus the shared timing/cancellation seam (Cancel token, Clock trait with SystemClock/ManualClock) and SharedIface (Arc<Mutex<Box<dyn RadioInterface>>> for the baseline's aliased interface object); tests/campaigns/test_eviltwin_*.py mirrored via lane test-campaign.",
    ),
    "campaigns/eviltwin/punter.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eviltwin/punter.rs",
        "ported",
        "Ported the Punter eviction-frame injector: PuntMode (Deauth/Csa/Btm), Punter (burst 16 frames, 2ms gap), broadcast deauth + CSA beacon + per-client unicast BTM; tests/campaigns/test_punter.py mirrored 4/4 (mode frames, unicast BTM, no-client BTM, CSA decoupled).",
    ),
    "campaigns/eviltwin/fake_ap.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eviltwin/fake_ap.rs",
        "ported",
        "Ported the FakeAP twin responder: beacon thread (100 TU cadence), M1 resend thread (hostapd 0.1s/1.0s/1.0s), Cancel/Clock seam for deterministic tests (ManualClock), ClientPhase (AUTHED/ASSOCED/GotM2), ClientProgress, FakeApStats; probe/auth/assoc/M2 handling with byte-equal SSID matching and SAE refusal (status 13/53); tests via lane test-campaign (mirror test_eviltwin_fake_ap.py).",
    ),
    "campaigns/eviltwin/campaign.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eviltwin/campaign.rs",
        "ported",
        "Ported EvilTwinCampaign: twin beacon clone (beacon_clone), punt/punt_once logic, crackable-capture stop condition (twin BSSID + target BSSID), teardown (CSA return + channel restore + stray-beacon cleanup); EvilTwinInput (twin/punt iface, modes, period), default_punt_modes (PMF-required CSA-only), csa_target_channel re-export; tests via lane test-campaign (mirror test_eviltwin_campaign.py 15 cases).",
    ),
    "eap/__init__.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/mod.rs",
        "ported",
        "Ported the EAP module surface: re-exports (EapMessage, EapolType0, Strategy, InnerMethod, Engine, PeapHandler, TlsBridge, Cert) + the RFC 3748 message layer (packet.rs); tests/eap mirrored 87 across the family.",
    ),
    "eap/packet.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/packet.rs",
        "ported",
        "Ported the RFC 3748 EAP message build/parse layer: Code/Identifier/Type/Len/Data fields, EapMessage enum (Request/Response/Success/Failure), method-type constants; tests mirrored.",
    ),
    "eap/eapol0.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/eapol0.rs",
        "ported",
        "Ported the EAPOL Type-0 (EAP-over-LAN) carriage: LLC/SNAP encapsulation, EAPOL header build/parse; tests mirrored.",
    ),
    "eap/strategy.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/strategy.rs",
        "ported",
        "Ported the EAP negotiation order tables (PEAP/TTLS/PWD precedence, method selection); tests mirrored.",
    ),
    "eap/inner.rs": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/inner.rs",
        "ported",
        "Ported the inner-method handler seam core types: MethodHandler trait, IdAllocator, InnerMethod enum (MSCHAPv2/PAP/CHAP/GTC/MD5); tests mirrored.",
    ),
    "eap/gtc_handler.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/gtc_handler.rs",
        "ported",
        "Ported the EAP-GTC (Generic Token Card) handler: cleartext password capture path; tests mirrored.",
    ),
    "eap/md5_handler.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/md5_handler.rs",
        "ported",
        "Ported the EAP-MD5 challenge handler: challenge generation, response verification; tests mirrored.",
    ),
    "eap/mschapv2.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/mschapv2.rs",
        "ported",
        "Ported the MSCHAPv2 challenge/response protocol: NT response computation, authenticator response generation, peer challenge; tests mirrored.",
    ),
    "eap/mschapv2_handler.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/mschapv2_handler.rs",
        "ported",
        "Ported the MSCHAPv2 MethodHandler: state machine (SendChallenge/ValidateResponse/Success/Failure), NT password hashing, canonical shutdown; tests mirrored.",
    ),
    "eap/tls_bridge.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/tls_bridge.rs",
        "ported",
        "Ported the TLS seam: TlsBridge trait (injectable), FakeTlsBridge (identity cipher, no real crypto), fragmenter; real TLS = typed gap (NoTlsStack — workspace has no TLS crate, CI gate rejects openssl CLI/dlopen); tests mirrored with scripted bridge.",
    ),
    "eap/peap.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/peap.rs",
        "ported",
        "Ported the PEAP outer method: Start/version check, one-fragment-per-request + ack, inner negotiation + NAK pruning, canonical MSCHAPv2 shutdown with random S=; tests mirrored (mechanism tested end-to-end via ScriptedTlsBridge, crypto not).",
    ),
    "eap/engine.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/engine.rs",
        "ported",
        "Ported the rogue-AP EAP server state machine: EapEngine (Request/Response loop, method dispatch, timeout handling); tests mirrored.",
    ),
    "eap/cert.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/eap/cert.rs",
        "ported",
        "Ported the DER certificate primitives: writer/reader byte-faithful, CN/SAN validator, cert_names_for; generate/load_or_create = typed gap (CertError::NoTlsStack — no bigint stack, no TLS consumer); tests mirrored.",
    ),
    "campaigns/enterprise/__init__.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/enterprise/mod.rs",
        "ported",
        "Ported the enterprise campaign module surface: re-exports (EnterpriseCampaign, EnterpriseInput, EnterpriseResponder); tests mirrored 21.",
    ),
    "campaigns/enterprise/responder.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/enterprise/responder.rs",
        "ported",
        "Ported the enterprise responder: beacon_clone (PSK-forced quirk preserved), asyncio task (beacon loop, retransmit, watchdog, grace, M1 resend) → deadline state advanced by tick(); 100ms campaign poll cadence; tests mirrored.",
    ),
    "campaigns/enterprise/campaign.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/enterprise/campaign.rs",
        "ported",
        "Ported EnterpriseCampaign: visible/ineligible gates, loop_body (responder + capture stop), teardown; tests mirrored.",
    ),
    "campaigns/portal/__init__.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/portal/mod.rs",
        "ported",
        "Ported the portal campaign module surface: re-exports (PortalCampaign, PortalInput, PortalAp, PortalNet, SteerCard, PortalHarvest, verify_psk, save_portal_psk); tests mirrored 63.",
    ),
    "campaigns/portal/netstack.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/portal/netstack/mod.rs",
        "ported",
        "Ported the captive-portal netstack: ARP/IP/UDP/TCP/DHCP/DNS/HTTP/Captive modules (9 leaf files), LLC/SNAP → PortalNet path, bounded RX queue (64 packets, WlanTransport pattern); tests mirrored 19.",
    ),
    "campaigns/portal/templates.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/portal/templates.rs",
        "ported",
        "Ported the portal HTML templates (captive portal pages, verdict/result rendering, seed/escape); tests mirrored 7.",
    ),
    "campaigns/portal/steering.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/portal/steering.rs",
        "ported",
        "Ported the portal steering: cap kick (9), PMF-required CSA-only (12), 3s cadence; tests mirrored 3.",
    ),
    "campaigns/portal/responder.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/portal/responder.rs",
        "ported",
        "Ported the portal responder: open_beacon_clone, open_assoc_resp, PortalAp (100 TU cadence, mgmt responder probe/auth/assoc, data path LLC/SNAP → PortalNet, bounded RX queue, client_psk booking); tests mirrored 18.",
    ),
    "campaigns/portal/campaign.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/portal/campaign.rs",
        "ported",
        "Ported PortalCampaign: verify_psk (hashcat-identical: crackable_pairs→hc22000_line→psk_matches), save_portal_psk (fresh_path + verdict line), PortalInput/SteerCard/PortalHarvest, Campaign impl (visible/ineligible/loop_body/teardown/check_auto_stop, steering pass, target_clients with twin-lease exclusion); tests mirrored 17.",
    ),
    "wlan/wep_store.py": (
        "wifit3-storage",
        "crates/wifit3-storage/src/wep_store.rs",
        "ported",
        "Ported the passive WEP capture store: unique-IV dedup + rate tracking, the ARP-replay ring (ARP_REQUEST_LENGTHS size heuristic, both DS directions, capped), the broader ChopChop chop-seed ring, and the PTW crack-sample buckets with the separate sample-rate ETA (samples gate cracking, not unique IVs); injectable now becomes Option<f64> epoch seconds; tests/wlan/test_wep_store.py mirrored 19/19.",
    ),
    "campaigns/wep/fake_auth.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wep/fake_auth.rs",
        "ported",
        "Ported the WEP fake-auth gate (aireplay-ng -1): the lazy start/ensure_associated state machine (3 silent auth rounds, 5s post-failure backoff, log-once-per-episode, recovery log) and the RX watcher for auth/assoc-resp/deauth replies addressed to our STA MAC, over the new RadioInterface RX boundary (register/unregister_rx_callback + set_channel); shared state behind Arc<Mutex> for the Phase 6 RX thread; tests/campaigns/test_wep_fake_auth.py mirrored 11/11 (the 3 frame-builder tests are already covered by the protocol auth_assoc port).",
    ),
    "campaigns/wep/arp_replay.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wep/arp_replay.rs",
        "ported",
        "Ported the WEP ARP replay engine (aireplay-ng -3): the IV workhorse — patient candidate trials (multi-second windows before blacklisting), the AP-echo correlation verdict (FromDS + broadcast DA + SA==our STA, never the global IV count), the ToDS re-addressing of captured seeds, winner stall handling (re-auth then demote), and the climb-with-peak-memory rate controller (2s windows, EWMA echo rate, re-probe); the asyncio task becomes the blocking run()/run_once() on the campaign thread with the echo counter behind Arc<Mutex> for the Phase 6 RX thread; tests/campaigns/test_wep_arp_replay.py mirrored 12/12.",
    ),
    "campaigns/wep/chopchop.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wep/chopchop.rs",
        "ported",
        "Ported the WEP ChopChop daemon (aireplay-ng -4): the identity-by-construction byte-walk (guess stamped into the DA tag, read back from the AP's relay Addr1[5], sentinel = bad-ICV probe), the drop-short wall handling, the offline head reconstruction (ARP known-16 + AP brute boundary byte; IP version/IHL+TOS+total-length brute, CRC-confirmed), and the forged broadcast ARP handoff; the live-AP probe is the injectable ChopProbe (the baseline's probe kwarg — its tests inject a simulated AP the same way); tests/campaigns/test_wep_chopchop.py mirrored 13/13 (the baseline's stale @slow log-shape assertions replaced with the source's actual strings, noted in-test).",
    ),
    "campaigns/wep/campaign.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wep/campaign.rs",
        "ported",
        "Ported the WEP Generate IVs campaign orchestrator: the campaign-lifetime lease (STA MAC + channel shared by fake-auth/replay/chopchop), the fake-auth + ARP-replay lifecycle, the ~3s PTW crack cadence feeding PtwCracker from the capture store (inline on the worker thread instead of the baseline's ProcessPoolExecutor, ADR-0002), the win path (key badge + ap.wep_key + stop transmitting), the ChopChop sub-mode as a foreground slice (replay paused; StopChop via a shared flag read between guesses so it stays prompt mid-walk), and the WepControls UI handle (command sender + stop flag + shared state snapshot); tests/campaigns/test_wep_campaign.py mirrored 4/4 + 2 gate/markup additions.",
    ),
    "campaigns/pmkid.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/pmkid.rs",
        "ported",
        "Ported the PMKID harvest attack (hcxdumptool-style): the auth+assoc attempt loop over the injectable Association boundary (forced single-PSK RSN IE via protocol force_psk_akm), the M1 registry poll, the deauth-on-M1 burst (M1 is terminal: NO_KDE never retries), MAC rotation only on silence (RadioLease::set_random_mac), the pmkid_akm=PSK registry label (RadioArray::set_handshake_pmkid_akm), and the PSK-AKM/hidden/PMF gates; tests/campaigns/test_pmkid_harvest.py mirrored 10/10 + 2 additions (the 4 force_psk_akm unit cases went to the protocol ie tests).",
    ),
    "campaigns/verify/campaign.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/verify.rs",
        "ported",
        "Ported the shared live credential-verification lifecycle: beacon freshness wait (AccessPoint::last_seen within 2s, polled via RadioArray::wait_until), channel/BSSID lease with RX acks + active monitor, the exchange under catch_unwind so a panic becomes VerifyOutcome::Error with its message, and the always-sent client-leaving deauth plus settle wait; the PSK trailer IEs reach the injectable Association via set_assoc_trailer_ies (baseline assoc_trailer_ies kwarg), the leaving-echo knob is with_leaving_echo; tests/campaigns/test_verify.py base/PSK/WEP cases mirrored (VerifyPinCampaign is registered with verify/pin.py).",
    ),
    "campaigns/verify/psk.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/verify.rs",
        "ported",
        "Ported the PSK verify exchange: forced-PSK RSN trailer, associate(2), M1/M2/M3 four-way replay (M2 MIC from derive_pmk over ssid_bytes + derive_ptk, key descriptor version copied from M1, replay counter big-endian recount), resend handling and the reason-15 timeout-after-resend rejection; exchange waits use RadioArray::next_frame and send_until_ack(3); scripts mirror the baseline's exact step log strings.",
    ),
    "campaigns/verify/wep.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/verify.rs",
        "ported",
        "Ported the WEP verify exchange: key parse as hex (whitespace-tolerant, falls back to raw bytes), LLC/SNAP decrypt check on passively heard WepData, then association plus encrypted broadcast ARP requests (rc4_keystream + wep_encrypt, fresh IV) to provoke a relayed reply; typed difference: the 2.5s relay listen runs after the sends rather than as a concurrent task (the Phase 6 array buffers relayed replies until next_frame waits), arp gap is with_arp_gap.",
    ),
    "campaigns/verify/pin.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/verify.rs",
        "ported",
        "Ported VerifyPinCampaign from the live project HEAD (9f018fe2): WPS registrar association trailer IE (WSC 2.0 version ext when ap.wps_version == '2.0'), PIN attempt through the injectable PinAttempt seam (default live_pin_attempt drives WpsRegistrar over WlanTransport/LiveTransport), outcome mapping (M7 -> Verified with 'M7 received', wrong halves -> Rejected, timeout/proto error/abort/locked -> Error with detail), '<empty>' label with 'trying PIN <label>' log, hidden-SSID ineligible reason and the always-sent leaving deauth; tests/campaigns/test_verify.py PIN cases mirrored (success, wrong halves, empty PIN, session failure) + hidden-SSID eligibility.",
    ),
    "campaigns/saenguine.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/saenguine.rs",
        "ported",
        "Ported the SAEnguine SAE-Commit elicitation campaign (MediaTek weak-PRNG PWE recovery): the hunt loop sends a fresh random group-19 Commit (hunting-and-pecking, or hash-to-element from the registry's sae_pwe posture) and keeps the AP's first Commit-sequence reply through the RX watcher slot; anti-clogging-token resend, refusal statuses, MAC rotation-free silence retries, and the 3x leaving-deauth teardown; recover_pwe composes the registry commit + the state_search recovery + store_recovered_state into the SaeCapture; crypto::sae grew the public random_commit_point generator (uniform scalar in [2, N-1], QR y-square x). tests/campaigns/test_saenguine.py mirrored 12/12 + 2 recover_pwe additions.",
    ),
    "campaigns/probe/__init__.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/probe/mod.rs",
        "ported",
        "Ported the probe package re-exports (BaseApProbe, ProbeResult, WpsM1Probe, probe_ap, DEFAULT_PROBES, plus the broadcom_wps classification helpers and ProbePeer boundary).",
    ),
    "campaigns/probe/base.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/probe/base.rs",
        "ported",
        "Ported ProbeResult and BaseApProbe; the baseline async probe becomes a blocking call taking the injectable AssociationBuilder boundary and a mutable AccessPoint (the baseline mutates the live object's identity in place).",
    ),
    "campaigns/probe/ap_probe.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/probe/ap_probe.rs",
        "ported",
        "Ported probe_ap and DEFAULT_PROBES: filters can_probe, returns the first ok result, joins failures as '{name}: {detail}', and reports 'no suitable probes for network type' when none apply; tests/campaigns/test_router_probe.py orchestration cases mirrored (plus failure-join addition).",
    ),
    "campaigns/probe/wps_m1.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/probe/wps_m1.rs",
        "ported",
        "Ported WpsM1Probe and _trigger_m1 (trigger_m1/trigger_m1_with): lease channel+BSSID, 0.1s settle, WPS registrar assoc trailer IE (WSC 2.0 version ext when ap.wps_version=='2.0'), associate(2), EAPOL-Start resend loop (0.35s, max 8, 3.5s total), EAP-Identity response, NACK-on-M1 carrying the AP's enrollee nonce and a fresh 16-byte registrar nonce, 0.5s NACK reply wait handling EAP-Failure or repeated M1, WSC M1 identity application and always-sent leaving deauth; tests/campaigns/test_router_probe.py M1 cases mirrored + full probe wiring tests.",
    ),
    "campaigns/probe/broadcom_wps.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/probe/broadcom_wps.rs",
        "ported",
        "Ported the Broadcom wps_monitor vs hostapd first-fragment differential: zero-length WSC_MSG first fragment (Length+More Fragments, declared total 0), EAP/deauth descriptions, next_event, enter_wps (EAPOL-Start/Identity response loop to WSC_START), send_fragment classification (EAP-Failure or reason-0 deauth -> BROADCOM_WPS_MONITOR, WSC_FRAG_ACK -> HOSTAPD, other -> INCONCLUSIVE; retransmitted Identity/WSC_START skipped), probe_wps_implementation (enrollee association, leased transport, always-sent leaving deauth); protocol grew eap_wsc_response_with_flags and wireless grew the callback-fed WlanTransport/WpsTransport/LiveTransport; tests/campaigns/test_broadcom_wps.py mirrored 7/7 + full probe wiring test.",
    ),
    "campaigns/wps/__init__.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wps/mod.rs",
        "ported",
        "Ported the WPS package re-exports (pins helpers, known-pin wrapper, LockTracker, Pixie modes/bundle/config/recovery, wps_algos generators and pins_for entry points); the embedded factory-PIN database stays a generated asset in wifit3-crypto.",
    ),
    "campaigns/wps/pins.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wps/pins.rs",
        "ported",
        "Ported the WPS PIN keyspace helpers: COMMON_PINS (8 entries), full_pin (7 digits + pin_checksum), join_halves (no checksum enforcement) and split_pin; tests/campaigns/test_wps_pins.py mirrored 3/3.",
    ),
    "campaigns/wps/known_pins.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wps/known_pins.rs",
        "ported",
        "Ported the backwards-compatibility wrapper known_pins_for over wps_algos::pins_for_str (BSSID-only ranked candidates, deduplicated).",
    ),
    "campaigns/wps/lock.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wps/lock.rs",
        "ported",
        "Ported LockTracker: strike threshold (3), progress/reject/setup-locked notes, beacon-locked OR strike heuristic, lock duration observation via Instant and backoff = clamp(max(observed)*1.1 or initial_wait, min_wait, max_wait); tests/campaigns/test_wps_campaign.py lock cases mirrored plus defaults/bounds cases.",
    ),
    "campaigns/wps/wps_algos.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wps/wps_algos.rs",
        "ported",
        "Ported the prioritized default-PIN engine: the nine generators (pin24/zhao, computepin_28, computepin_32, dlink, dlink1, asus, airocon, trendnet, invnic), the six ordered tiers (model, OUI exact, OUI algorithm, SSID patterns, vendor gate + 14 fallback rules, broad chipset) with order-preserving dedupe; regex rules become manual boundary/prefix helpers (no regex crate); OUI vendor lookup uses wifit3-fingerprint::lookup_oui and the embedded wifit3-crypto wps_pindb; tests/campaigns/test_wps_algos.py mirrored 13/13 + regex-semantics/empty-vendor additions.",
    ),
    "campaigns/wps/pixie.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wps/pixie.rs",
        "ported",
        "Ported native PixieDust offline recovery: PixieMode (null, static/nonce-reuse, Ralink, RTL819x, eCos simple/simplest/Knuth), PixieBundle/PixieResult/PixieConfig (baseline keyword args), lazy HalfOracle PSK cache, first-half sweep with empty-password check, second-half valid-tails then invalid-checksum tails, Ralink before/after pairs, RTL819x glibc seed search with +/-600s E-S1 span and 10s E-S2 span (partial first_half result), and bounded eCos sweeps; tests/campaigns/test_wps_pixie.py mirrored 20/20.",
    ),
    "campaigns/wps/registrar.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wps/registrar.rs",
        "ported",
        "Ported WpsRegistrar from the live project HEAD (9f018fe2): one PIN attempt as an external Registrar over the blocking WpsTransport boundary — EAPOL-Start/Identity open, M1/M3/M5/M7 exchange with M2/M4/M6/M8 builders, PinResult (success/first_half_wrong/second_half_wrong/timeout/proto_error/aborted), AttemptOutcome (reached_m1/refused/retries/config_error/detail/pixie bundle), config_error_name/describe_frame/disassoc_reason/eapol_start_wait helpers, M2D refusal, deauth/EAP-Failure active refusal, NACK carrying the AP's config error, retransmission handling, message/EAPOL-Start/overall timeouts, max resends, cooperative should_stop and injectable logger; tests/campaigns/test_wps_registrar.py mirrored 11/11 (includes the upstream-dropped M5/M7-before-M1 guard as a documented extra).",
    ),
    "campaigns/wps/enrollee.py": (
        "wifit3-audit",
        "crates/wifit3-audit/src/wps/enrollee.rs",
        "ported",
        "Ported WpsEnrollee from the live project HEAD (9f018fe2): PBC enrollee side of WSC — process-global UUID_E (OnceLock) + uuid_e(), EAPOL-Start/Identity response to WSC_Start, M1/M3/M5/M7 from the AP's M2/M4/M6/M8 (DH key derivation, E-hash proofs, M8 credential decryption with binary-safe SSID/PSK handling), M2D refusal + NACK, M1 retransmission variant, teardown NACK then wait for EAP-Failure, message/overall/max-resend timeout and cooperative stop; plain `[WPS] ...` live trace strings; tests/campaigns/test_wps_enrollee.py mirrored 8/8 (includes the upstream-dropped M6/M8-before-M2 guard as a documented extra).",
    ),
}

# Phase 12 maintainer-tool ports keyed by script path under scripts/.
# Each entry is (rust_equivalent, evidence, notes).
PHASE12_TOOL_PORTS = {
    "porting/peek_frame.py": (
        "crates/wifit3-devtools::porting::peek",
        "ported-phase-12 batch 12.1 (commit 2e03752): cargo test -p wifit3-devtools --offline (22 passed); synthetic pcapng LE/BE parity vs peek_frame.py",
        "port-to-Rust executed; typed errors for malformed input (baseline assert/IndexError).",
    ),
    "porting/pcap_slicer.py": (
        "crates/wifit3-devtools::porting::slicer",
        "ported-phase-12 batch 12.1 (commit 2e03752): cargo test -p wifit3-devtools --offline (22 passed); native pcap/pcapng reader replaces tshark subprocess",
        "port-to-Rust executed from LIVE HEAD 9f018fe2 (script differs from this baseline row).",
    ),
    "porting/rtw88_pcap_replay.py": (
        "crates/wifit3-devtools::porting::rtw88",
        "ported-phase-12 batch 12.2 (commit 057c96e): cargo test -p wifit3-devtools --offline (63 passed); native usbmon parser + extraction + ReplayDevice (no tshark)",
        "port-to-Rust executed from LIVE HEAD 9f018fe2 (script differs from this baseline row).",
    ),
    "porting/rt2x00_pcap_replay.py": (
        "crates/wifit3-devtools::porting::rt2x00",
        "ported-phase-12 batch 12.3 (commit d5d6cc5): cargo test -p wifit3-devtools --offline (80 passed); shared native usbmon module + rt2x00 extraction/ReplayDevice (no tshark)",
        "port-to-Rust executed from LIVE HEAD 9f018fe2 (script differs from this baseline row).",
    ),
    "porting/mt76usb_pcap_replay.py": (
        "crates/wifit3-devtools::porting::mt76::mt76usb",
        "ported-phase-12 batch 12.4 (commit 564fa63): cargo test -p wifit3-devtools --offline (135 passed); extract/fmt_op/ReplayDevice (no tshark); LIVE size 11021 sha256 501369f9…",
        "port-to-Rust executed; shares native usbmon capture reader.",
    ),
    "porting/mt76_verify_replay.py": (
        "crates/wifit3-devtools::porting::mt76::verify",
        "ported-phase-12 batch 12.4 (commit 564fa63): cargo test -p wifit3-devtools --offline (135 passed); Op/Capture/extract/Waiver/Ledger/Walk/ReplayDevice/report; LIVE size 24289 sha256 47da3111…",
        "port-to-Rust executed from LIVE HEAD 9f018fe2 (script differs from this baseline row).",
    ),
    "generators/gen_fingerprint_vendors.py": (
        "crates/wifit3-devtools::generators::fingerprint_vendors",
        "ported-phase-12 batch 12.5 (commit 7e02965): cargo test -p wifit3-devtools --offline (143 passed); full-feed parity vs Python: 59037 vendor entries diff 0 (re-verified after suffix_strip split)",
        "port-to-Rust executed; library API takes feed text and returns sorted entries; network download + Python source emit intentionally not ported.",
    ),
    "generators/gen_wps_pindb.py": (
        "crates/wifit3-devtools::generators::wps_pindb",
        "ported-phase-12 batch 12.5 (commit 7e02965): cargo test -p wifit3-devtools --offline (143 passed); full-feed parity: 605 OUI pins + 235 OUI algos diff 0; pin checksum parity via wifit3-crypto",
        "port-to-Rust executed; library API takes feed text; network download + Python source emit intentionally not ported.",
    ),
    "generators/scan_fingerprint_rules.py": (
        "crates/wifit3-devtools::generators::scan_rules",
        "ported-phase-12 batch 12.5 (commits 17036b4 + 7e02965): cargo test -p wifit3-devtools (143) + -p wifit3-fingerprint (40) passed; 167 scan lines identical structure vs Python reference",
        "port-to-Rust executed; scan semantics use the exposed Rust fingerprint matcher (word-boundary) instead of Python regex; rules exposure is additive in wifit3-fingerprint.",
    ),
    "id/frame.py": (
        "crates/wifit3-fingerprint::frame",
        "ported-phase-12 batch 12.6 (commit c1922ad): cargo test -p wifit3-fingerprint --offline (44 lib + 8 frame_contract + 35 phase3_id passed); 39/39 LIVE test_frame.py cases mirrored name-exact (test_ prefix stripped); parity oracle 62 crafted frames render diff 0 vs LIVE frame.py",
        "port-to-Rust executed; reuses wifit3-protocol wsc::tlv::parse_tlvs + iter_information_elements and oui_index (no protocol code added); typed deltas: TooShortFrame Err vs Python None, deterministic walk-order diff, u64 int bound, rate :g exact-half emulation.",
    ),
    "id/test_frame.py": (
        "crates/wifit3-fingerprint::frame::tests + tests/frame_contract.rs",
        "replace-by-test executed phase 12.6 (commit c1922ad): 39/39 LIVE cases mirrored in frame/tests.rs + 8 contract tests; LIVE file == baseline sha 9a052ada",
        "LIVE test_frame.py identical to baseline; extra contract tests cover TooShortFrame, silent truncation, ExtIE 255, non-mgmt/action sections, OUI lookup, duplicate IE order, render order.",
    ),
    "id/scan.py": (
        "crates/wifit3-fingerprint::scan",
        "ported-phase-12 batch 12.7 (commit 0afae89): cargo test -p wifit3-fingerprint --offline (64 lib + 8 frame_contract + 35 phase3_id + 9 scan_contract passed); 20/20 LIVE test_scan.py cases mirrored name-exact (test_ prefix stripped); parity oracle 30 fixture lines diff 0 vs LIVE scan.py (11 frames + stats + 4 ssid_for + 6 wsc_val + 2 format_wps_m1 + 6 harvest_m1 incl. sent frames)",
        "port-to-Rust executed from LIVE HEAD 9f018fe2 (scan.py differs from baseline sha 2c073230; LIVE sha 71e77d04); live hardware pieces stay host-only in scripts/id/scan.py (Scanner wiring, Association, WlanTransport, wps_probe_m1, main); typed deltas: Record enum New/Diff replaces kind+default dicts, ordered Vec diff entries preserve Python dict order, Option<&Frame> observe, sync blocking WscRxTx + Duration replaces async transport.",
    ),
    "id/test_scan.py": (
        "crates/wifit3-fingerprint::scan::tests + tests/scan_contract.rs",
        "replace-by-test executed phase 12.7 (commit 0afae89): 20/20 LIVE cases mirrored in scan/tests.rs + 9 contract tests; LIVE file == baseline sha 9f121b97",
        "LIVE test_scan.py identical to baseline; extra contract tests cover Python defaults, no-trim MAC filter lowering, record/diff accessors and frame ordering, accumulated-state retention, wsc_val boundaries, M1 field order, harvest resends/identity response/tries=0, ssid_for beacon-over-probe_resp.",
    ),
}

def crate_for_source(path: str) -> tuple[str, str, str, str, str]:
    """Map a runtime Python path to (crate, owner, planned rust path, status, note)."""
    rel = path[len("src/wifit3/"):] if path.startswith("src/wifit3/") else path
    parts = rel.split("/")
    if rel in ("__init__.py", "__main__.py"):
        return "wifit3", "app-cli", "src/main.rs", "skeleton-partial", "Version constant moved to root Cargo.toml; CLI parser implemented in src/main.rs."
    if rel == "host.py":
        return "wifit3-platform", "wifit3-platform", "crates/wifit3-platform/src/lib.rs", "skeleton-partial", "Termux detection mirrored in wifit3-platform."
    if rel == "errors.py":
        return "wifit3-types", "wifit3-types", "crates/wifit3-types/src/error.rs", "skeleton-partial", "Typed error skeleton exists; taxonomy port pending."
    if rel in PHASE3_PORTED:
        crate, rust_path, note = PHASE3_PORTED[rel]
        return crate, crate, rust_path, "ported", note
    if rel in PHASE7_PORTED:
        crate, rust_path, status, note = PHASE7_PORTED[rel]
        return crate, crate, rust_path, status, note
    if rel in PHASE8_PORTED:
        crate, rust_path, status, note = PHASE8_PORTED[rel]
        return crate, crate, rust_path, status, note
    if rel in PHASE9_PORTED:
        crate, rust_path, status, note = PHASE9_PORTED[rel]
        return crate, crate, rust_path, status, note

    top = parts[0]
    rest = "/".join(parts[1:]) if len(parts) > 1 else parts[0]

    if top == "chips":
        if len(parts) > 1 and parts[1] in DRIVER_REGISTER:
            drv = parts[1]
            sub = "/".join(parts[2:])
            return "wifit3-drivers", f"wifit3-drivers::{drv}", planned_rust_path("wifit3-drivers", drv + "/" + sub), "metadata-only", "Static IDs/registry metadata generated; driver logic not yet ported."
        if len(parts) > 1 and parts[1] in SHARED_BASES:
            base = parts[1]
            sub = "/".join(parts[2:])
            return "wifit3-drivers", f"wifit3-drivers::{base}", planned_rust_path("wifit3-drivers", base + "/" + sub), "pending", "Shared base semantics preserved; port scheduled with family migration."
        return "wifit3-drivers", "wifit3-drivers", planned_rust_path("wifit3-drivers", rest), "skeleton", "Driver contract/registry skeleton exists in Phase 1; implementation pending."

    if top == "device":
        return "wifit3-usb", "wifit3-usb", planned_rust_path("wifit3-usb", rest), "pending", "Backend abstraction stub exists; USB/protocol logic pending (ADR-0001)."
    mapping = {
        "dot11": ("wifit3-protocol", "wifit3-protocol"),
        "models": ("wifit3-types", "wifit3-types"),
        "wlan": ("wifit3-wireless", "wifit3-wireless"),
        "watchers": ("wifit3-wireless", "wifit3-wireless"),
        "campaigns": ("wifit3-audit", "wifit3-audit"),
        "crack": ("wifit3-crypto", "wifit3-crypto"),
        "vault": ("wifit3-vault", "wifit3-vault"),
        "persist": ("wifit3-storage", "wifit3-storage"),
        "id": ("wifit3-fingerprint", "wifit3-fingerprint"),
        "setup": ("wifit3-platform", "wifit3-platform"),
        "ui": ("wifit3-tui", "wifit3-tui"),
        "scripts": ("wifit3-devtools", "wifit3-devtools"),
    }
    crate, owner = mapping.get(top, ("wifit3-types", "unassigned"))
    return crate, owner, planned_rust_path(crate, rest), "pending", "Planned Rust destination from the ownership map (plan section 22)."


def planned_rust_path(crate: str, rel_py: str) -> str:
    stem = rel_py[:-3] if rel_py.endswith(".py") else rel_py
    if stem == "__init__":
        stem = "lib"
    elif stem.endswith("/__init__"):
        stem = stem[: -len("/__init__")] + "/mod"
    stem = stem.replace("-", "_")
    return f"crates/{crate}/src/{stem}.rs"


def load_driver_modules(baseline: pathlib.Path) -> dict[str, dict]:
    """Import pinned chip modules with a tiny pyusb stub and collect ID metadata.

    The pinned source tree is read-only; bytecode writing is disabled. This yields the
    exact SUPPORTED_IDS/ZEROCD_IDS data used by the static Rust registry.
    """
    sys.dont_write_bytecode = True
    src = str(baseline / "src")
    inserted = src not in sys.path
    if inserted:
        sys.path.insert(0, src)
    _install_usb_stub()
    # Drop any previously imported wifit3 modules so a second baseline cannot leak state.
    for key in [k for k in list(sys.modules) if k == "wifit3" or k.startswith("wifit3.")]:
        del sys.modules[key]
    out: dict[str, dict] = {}
    for d in DRIVER_ORDER:
        mod = importlib.import_module(f"wifit3.chips.{d}")
        ids = list(getattr(mod, "SUPPORTED_IDS", []))
        zerocd = [list(x) for x in getattr(mod, "ZEROCD_IDS", []) or []]
        rows = []
        for item in ids:
            vid = int(item.vid)
            pid = int(item.pid)
            chipset = str(getattr(item, "chipset", "") or d)
            products = []
            for p in getattr(item, "products", ()) or ():
                model = getattr(p, "value", None) or getattr(p, "name", None) or str(p)
                cls = type(p).__name__
                member = getattr(p, "name", "")
                brand = _brand_of(p, cls, model)
                oui_re = getattr(type(p), "oui_vendor", None)
                oui_vendor = oui_re.pattern if oui_re is not None else None
                products.append(
                    {
                        "brand": brand,
                        "model": str(model),
                        "class": cls,
                        "member": str(member),
                        "oui_vendor": oui_vendor,
                    }
                )
            rows.append({"vid": vid, "pid": pid, "chipset": chipset, "products": products})
        out[d] = {"ids": rows, "zerocd": zerocd}
    if inserted:
        sys.path.remove(src)
    for key in [k for k in list(sys.modules) if k == "wifit3" or k.startswith("wifit3.")]:
        del sys.modules[key]
    return out


def _brand_of(p: object, cls: str, model: str) -> str:
    # ProductName subclasses carry the display brand from `__init_subclass__`.
    brand = getattr(p, "brand", None)
    if brand:
        return str(brand)
    return cls or "Unknown"


def _install_usb_stub() -> None:
    if "usb" in sys.modules:
        return
    usb = types.ModuleType("usb")
    core = types.ModuleType("usb.core")
    util = types.ModuleType("usb.util")

    class USBError(Exception):
        pass

    for n in ("Device", "Configuration", "Interface", "Endpoint"):
        setattr(core, n, type(n, (), {}))
    core.USBError = USBError
    core.find = lambda *a, **k: []
    for n in (
        "ENDPOINT_IN", "ENDPOINT_OUT", "CTRL_TYPE_VENDOR", "CTRL_RECIPIENT_DEVICE",
        "CTRL_RECIPIENT_INTERFACE", "CTRL_TYPE_STANDARD", "CTRL_RECIPIENT_OTHER",
        "ENDPOINT_TYPE_BULK", "ENDPOINT_TYPE_INTERRUPT", "ENDPOINT_TYPE_CONTROL",
    ):
        setattr(util, n, 0)
    util.find_descriptor = lambda *a, **k: None
    util.dispose_resources = lambda *a, **k: None
    util.endpoint_direction = lambda a: a & 0x80
    util.claim_interface = lambda *a, **k: None
    util.release_interface = lambda *a, **k: None
    usb.core = core
    usb.util = util
    sys.modules["usb"] = usb
    sys.modules["usb.core"] = core
    sys.modules["usb.util"] = util


def latest_iso_date(text: str) -> str:
    dates = re.findall(r"\b20\d{2}-\d{2}-\d{2}\b", text)
    return max(dates) if dates else "not-recorded"


def chip_doc_path(baseline: pathlib.Path, driver: str) -> pathlib.Path | None:
    d = baseline / "src" / "wifit3" / "chips" / driver
    candidates = sorted(p for p in d.glob("*.md") if "firmware" not in p.name.lower())
    if candidates:
        return candidates[0]
    any_md = sorted(d.glob("*.md"))
    return any_md[0] if any_md else None

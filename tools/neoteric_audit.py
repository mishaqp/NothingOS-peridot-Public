"""Audit a pinned, independent peridot OTA. No installer, device I/O or image publication."""
import argparse
from datetime import date
import json
from pathlib import Path
import shutil
import tempfile
from typing import NamedTuple
import zipfile

from tools.compare_ota import digest
from tools.interface_research import Reader
from tools.payload_extract import extract_partition, manifest
from tools.recovery_preflight import inspect_ota
from tools.recovery_storage import (DYNAMIC, inspect_fstab, inspect_logical_image, ramdisk_fstabs,
                                    vendor_fstab)
from tools.trust_audit import ERRORS, inspect_signatures
from tools.candidate_trust import blockers
from tools.vintf_inputs import api_properties, xml_files
from tools.vintf_preflight import kernel_metadata

class Release(NamedTuple):
    size: int
    sha256: str
    timestamp: int


DEFAULT_RELEASE = "120951"
RELEASES = {
    # SourceForge file ID 69818990, payload timestamp from verified run 50551447064.
    "120951": Release(3965528226, "2166c75da5b1d970b278cdfb2c1b043ce78ccc62f5291bb0871dc8c3d79ea444", 1796558933),
    # Inventor365/evolution-peridot@5887edb1d70364d94c3e92872b27b48d5696d03d/peridot.json.
    "082438": Release(3966479781, "4ea52571b9ee7bfa5374b86e40ce839bff4627e6bd43f6f829093aa4f8580236", 1796545338),
}
SPL = "2026-11-05"
# Start of release day and published time in the SourceForge RSS feed, UTC.
RELEASE_START, PUBLISHED = 1796515200, 1796559246
# Pinned crDroid and Nothing OS references, see docs/PERIDOT_STORAGE.md and docs/STAGE_9.md.
CRDROID_SPL = "2026-11-01"
DONOR_SPL = "2026-09-01"
CRDROID_KERNEL = "6.1.174-g0edbd843260b"
REQUIRED = DYNAMIC | {"boot", "vendor_boot", "recovery", "vbmeta", "vbmeta_system", "init_boot", "dtbo"}


def notice(title, data):
    print("::notice title=Neoteric " + title + "::" +
          json.dumps(data, separators=(",", ":")).replace("%", "%25"), flush=True)


def inspect_reference(path, release=DEFAULT_RELEASE):
    pin = RELEASES[release]
    if path.is_symlink() or not path.is_file() or path.stat().st_size != pin.size:
        raise ValueError("unexpected external OTA size")
    # inspect_ota checks the complete archive digest before touching any ZIP metadata.
    ota = inspect_ota(path, pin.sha256)
    storage = ota["storage"]
    if (ota["device"] != "peridot" or ota["sdk"] != "37" or ota["ota_type"] != "AB"
            or ota["security_patch"] != SPL or storage["payload_spl"] != SPL
            or not storage["protobuf_checked"] or not storage["max_timestamp"]):
        raise ValueError("external OTA metadata mismatch")
    if storage["max_timestamp"] != pin.timestamp:
        raise ValueError("external OTA release timestamp mismatch")
    layout = ota["layout"]
    parts = layout["partitions"]
    if not REQUIRED <= parts.keys() or not all(
            item["sha256"] and isinstance(item["size"], int) and item["size"] > 0
            for item in parts.values()):
        raise ValueError("missing external OTA partition information")
    groups = layout["groups"]
    if (len(groups) != 1 or groups[0]["name"] != "qti_dynamic_partitions"
            or groups[0]["max_size"] != 9122611200 or sorted(groups[0]["partitions"]) != sorted(DYNAMIC)):
        raise ValueError("unexpected external OTA dynamic partitions")
    headroom = groups[0]["max_size"] - sum(parts[p]["size"] for p in DYNAMIC)
    if headroom < 0:
        raise ValueError("external OTA dynamic partition overflow")
    return ota, {"release": release, "sdk": ota["sdk"], "spl": SPL, "payload_timestamp": storage["max_timestamp"],
                 "timestamp_in_release_window": RELEASE_START <= storage["max_timestamp"] <= PUBLISHED,
                 "newer_spl_than_crdroid": date.fromisoformat(SPL) > date.fromisoformat(CRDROID_SPL),
                 "newer_spl_than_donor": date.fromisoformat(SPL) > date.fromisoformat(DONOR_SPL),
                 "partitions": len(parts), "remaining_group_bytes": headroom,
                 "snapshot_space_verified": False, "virtual_ab": storage["virtual_ab"],
                 "nonzero_cow_hints": storage["nonzero_cow_hints"], "cow_hint_bytes": storage["cow_hint_bytes"],
                 "postinstall": storage["postinstall"]}


def signatures(archive, payload, work, release):
    report = inspect_signatures(archive, work, payload, f"neoteric_{release}_only")
    info = report["avb"]
    result = {key: report[key] for key in ("ota_spki_sha256", "whole_file_verified",
                                          "payload_metadata_verified", "payload_verified", "errors")}
    result.update(trusted_by_device=False, avbtool_verified=info["avbtool_verified"],
                  avbtool_status=info.get("avbtool_status", "unreadable"),
                  all_vbmeta_flags_zero=info.get("all_vbmeta_flags_zero"),
                  chain_keys_match=info.get("chain_keys_match", False),
                  differences_from_candidate_requirements=blockers(report))
    result["vbmeta"] = {part: {field: item[field] for field in
                               ("flags", "algorithm", "rollback_index", "rollback_location", "chain", "digest_algorithms")}
                        for part, item in info.get("images", {}).items()}
    return result


def checked_image(payload, parts, offset, block, work, part, ota):
    """Reuse partitions already verified by trust_audit, rechecking after avbtool."""
    if part not in REQUIRED:
        raise ValueError("unexpected external partition request")
    image = work / (part + ".img")
    expected = ota["layout"]["partitions"][part]
    if image.is_symlink():
        raise ValueError("unexpected image link")
    if image.exists():
        sha = digest(image)
    else:
        sha = extract_partition(payload, parts[part], offset, block, image)
    if sha != expected["sha256"] or image.stat().st_size != expected["size"]:
        raise ValueError("reconstructed external partition mismatch")
    return image


def hardware(payload, work, ota):
    result = {"formats": {}, "ramdisks": {}, "vintf": {}, "mismatches": []}
    with payload.open("rb") as stream:
        parts, offset, block = manifest(stream)

        def get(part):
            return checked_image(stream, parts, offset, block, work, part, ota)

        release, config = kernel_metadata(get("boot"))
        result["kernel"] = release
        result["same_kernel_release_as_crdroid"] = release == CRDROID_KERNEL
        result["built_in"] = {key: ("CONFIG_" + key + "=y").encode() in config.splitlines()
                              for key in ("EROFS_FS", "EXT4_FS", "F2FS_FS", "FS_ENCRYPTION",
                                          "DM_VERITY", "SECURITY_SELINUX")}
        vendor_table = vendor_fstab(get("vendor"))
        try:
            fstab = inspect_fstab(vendor_table)
        except ValueError:
            result["mismatches"].append("fstab_profile")
            fstab = {}
        result["fstab"] = {key: value for key, value in fstab.items() if key != "logical"}
        for part in ("vendor_boot", "recovery"):
            tables = ramdisk_fstabs(get(part), part)
            result["ramdisks"][part] = {"tables": len(tables), "same_as_vendor": tables == [vendor_table]}
            if tables != [vendor_table]:
                result["mismatches"].append(part + "_fstab")
        for part in sorted(DYNAMIC):
            image = get(part)
            reader = Reader(image)
            result["formats"][part] = reader.format
            if fstab and reader.format not in fstab["logical"][part]:
                result["mismatches"].append(part + "_mount")
            try:
                status = inspect_logical_image(image, part, ota)
            except ValueError:
                result["mismatches"].append(part + "_fs_postinstall_or_version")
            else:
                if part == "system":
                    result["system_version_matches"] = status["system_version_matches"]
            if part in ("vendor", "odm"):
                roots = ("", "/" + part)
                xml = set().union(*(xml_files(reader, prefix, part) for prefix in roots))
                result["vintf"][part] = {
                    "xml_files": len(xml),
                    "sku_manifests": sum(path.startswith(("etc/vintf/manifest_", "etc/manifest_"))
                                         for path in xml),
                    "api": api_properties(reader, roots)}
    return result


def audit(archive, release=DEFAULT_RELEASE):
    ota, summary = inspect_reference(archive, release)
    notice("external OTA", summary)
    with tempfile.TemporaryDirectory(dir=archive.parent) as temp:
        work = Path(temp)
        payload = work/"payload.bin"
        with zipfile.ZipFile(archive) as ota_zip, ota_zip.open("payload.bin") as src, payload.open("xb") as dst:
            if ota_zip.getinfo("payload.bin").file_size > RELEASES[release].size:
                raise ValueError("oversized external payload")
            shutil.copyfileobj(src, dst, 1024**2)
        trust = signatures(archive, payload, work, release)
        notice("signatures", trust)
        device = hardware(payload, work, ota)
        notice("peridot comparison", device)
    complete = (summary["timestamp_in_release_window"] and not device["mismatches"]
                and all(trust[key] for key in ("whole_file_verified", "payload_metadata_verified",
                                             "payload_verified", "avbtool_verified")))
    notice("scope", {"reference_self_consistent": complete, "reference_only": True, "flash_allowed": False,
                     "installed_release_verified": False, "rollback_compatibility_verified": False})
    return complete


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--release", choices=RELEASES, default=DEFAULT_RELEASE,
                        help="Exact local release to check (default 120951). No network or fallback.")
    args = parser.parse_args()
    try:
        passed = audit(args.archive, args.release)
    except ERRORS as error:
        # Never put archive-supplied strings, raw policy or paths in Actions annotations.
        categories = {"unexpected external OTA size", "OTA archive SHA mismatch", "external OTA metadata mismatch",
                      "external OTA release timestamp mismatch", "missing external OTA partition information",
                      "unexpected external OTA dynamic partitions",
                      "external OTA dynamic partition overflow", "unsupported postinstall filesystem",
                      "unexpected postinstall program", "invalid peridot vendor_boot table header",
                      "missing or ambiguous kernel release or config", "payload timestamp differs from OTA metadata",
                      "OTA text and protobuf postconditions differ", "OTA text and protobuf streaming tables differ",
                      "ramdisk decompression failed", "unsupported ramdisk cpio header", "unexpected data at ramdisk trailer"}
        notice("incomplete", {"release": args.release,
                              "error": str(error) if str(error) in categories else type(error).__name__,
                              "flash_allowed": False})
        passed = False
    raise SystemExit(0 if passed else 1)

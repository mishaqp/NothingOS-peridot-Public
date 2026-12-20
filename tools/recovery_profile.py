"""Inspect a signed peridot OTA's own recovery. No device I/O, mounting or installation."""
import gzip
import io
from pathlib import Path
import re
import struct
import subprocess
import zipfile
import zlib

from tools import orangefox_audit as ramdisk
from tools import recovery_storage as storage
from tools import trust_audit
from tools.candidate_trust import blockers

MIB = 1024**2
STORE = "system/etc/security/otacerts.zip"
ENGINE = "system/bin/update_engine_sideload"
RECOVERY = "system/bin/recovery"
BOOLS = {"0", "1", "true", "false"}
PROPERTIES = {
    "ro.build.type": {"user", "userdebug", "eng"},
    "ro.secure": BOOLS, "ro.debuggable": BOOLS, "ro.ota.allow_downgrade": BOOLS,
    "ro.virtual_ab.enabled": BOOLS, "ro.build.ab_update": BOOLS,
}


def _files(image):
    if not 4096 <= len(image) <= 128*MIB or image[:8] != b"ANDROID!":
        raise ValueError("unexpected recovery image")
    kernel, size, _, header_size = struct.unpack_from("<4I", image, 8)
    start = 4096 + ((kernel + 4095) // 4096) * 4096
    if (header_size != 1584 or struct.unpack_from("<I", image, 40)[0] != 4
            or not size or start+size > len(image)):
        raise ValueError("invalid peridot v4 recovery")
    if image[start:start+2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(image[start:start+size])) as compressed:
            raw = compressed.read(256*MIB+1)
        if len(raw) > 256*MIB:
            raise ValueError("oversized recovery cpio")
    elif image[start:start+6] in (b"070701", b"070702"):
        raw = image[start:start+size]
    else:
        _, raw = ramdisk.ramdisk(image)
    return ramdisk.regular_files(raw)


def _read_certificate(pem, issues):
    """Keep the observed SPKI separate from acceptance by the Android 17 policy."""
    if pem.count(b"-----BEGIN CERTIFICATE-----") != 1 or pem.count(b"-----END CERTIFICATE-----") != 1:
        raise ValueError("invalid certificate format")
    info = ramdisk.openssl(["x509", "-noout", "-text"], pem)
    signatures = re.findall(rb"^ +Signature Algorithm: (.+)$", info, re.M)
    if len(signatures) != 2 or signatures[0] != signatures[1]:
        issues.add("unconfirmed_recovery_certificate_signature")
    elif signatures[0] in (b"md5WithRSAEncryption", b"sha1WithRSAEncryption"):
        # Recovery has a legacy compatibility path. It is not acceptable for the port.
        issues.add("legacy_recovery_certificate_signature")
    elif signatures[0] not in (b"sha256WithRSAEncryption", b"ecdsa-with-SHA256"):
        issues.add("unsupported_recovery_certificate_signature")
    pub = ramdisk.openssl(["x509", "-pubkey", "-noout"], pem)
    desc = ramdisk.openssl(["pkey", "-pubin", "-noout", "-text"], pub)
    key_types = re.findall(rb"^ +Public Key Algorithm: (.+)$", info, re.M)
    rsa = (key_types == [b"rsaEncryption"] and re.search(rb"^Public-Key: \((2048|4096) bit\)", desc)
           and re.search(rb"^Exponent: (3|65537) ", desc, re.M))
    ec = (key_types == [b"id-ecPublicKey"] and desc.startswith(b"Public-Key: (256 bit)")
          and b"ASN1 OID: prime256v1" in desc)
    if not rsa and not ec:
        issues.add("unsupported_recovery_certificate_key")
    return ramdisk.public_key_hash(pub)


def _certificates(blob):
    """Match the canonical PEM name filter used by recovery and update_engine."""
    if len(blob) > 4*MIB:
        raise ValueError("oversized certificate store")
    keys, issues = set(), set()
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        entries = archive.infolist()
        if (len(entries) > 64 or len(set(archive.namelist())) != len(entries)
                or any(item.orig_filename != item.filename for item in entries)):
            raise ValueError("ambiguous certificate store")
        for entry in entries:
            if not entry.filename.endswith("x509.pem"):
                continue
            if not 0 < entry.file_size <= 65536 or entry.flag_bits & 1 or entry.compress_type not in (0, 8):
                issues.add("invalid_recovery_certificate_entry")
                continue
            try:
                keys.add(_read_certificate(archive.read(entry), issues))
            except (ValueError, subprocess.SubprocessError):
                issues.add("malformed_recovery_certificate")
    if not keys and not issues:
        issues.add("no_recovery_x509_pem_entries")
    return keys, issues


def _properties(files):
    props = {k: set() for k in PROPERTIES}
    for path, data in files.items():
        if path.rsplit("/", 1)[-1] not in {"prop.default", "default.prop", "build.prop"}:
            continue
        if len(data) > 2*MIB:
            raise ValueError("oversized property file")
        for line in data.decode(errors="replace").splitlines():
            key, _, raw = line.strip().partition("=")
            if key in props:
                props[key].add(raw if raw in PROPERTIES[key] else "unknown")
    return {k: sorted(v) for k, v in props.items() if v}


def _inventory(files, spki, issues):
    """Only log booleans, counts and reviewed property values. Never expose archive text."""
    elfs = {path: data for path, data in files.items() if data.startswith(b"\x7fELF")}
    recovery = elfs.get(RECOVERY, b"")
    sideload = elfs.get(ENGINE, b"")
    binaries = {name.rsplit("/", 1)[-1] for name in elfs}
    programs = {
        "recovery": bool(recovery), "update_engine_sideload": bool(sideload),
        "payload_route": all(token in recovery for token in
                             (b"payload.bin", b"payload_properties.txt", b"/"+ENGINE.encode())),
        "zip_store_reference": b"/"+STORE.encode() in recovery,
        "payload_store_reference": b"/"+STORE.encode() in sideload,
        "boot_control": any("boot-service" in name or "boot_control" in name for name in binaries),
        "snapuserd": "snapuserd" in binaries,
        "adbd": "adbd" in binaries, "bootctl": "bootctl" in binaries,
        "override_prompt_hint": b"Install anyway?" in recovery,
        "payload_check_skipped_hint": any(b"Payload signature verification skipped" in data
                                          for data in elfs.values()),
    }
    if programs["payload_check_skipped_hint"]:
        issues.add("payload_verification_skip_marker")
    # The bootctl CLI is not a prerequisite for the native BootControlInterface.
    for field in ("recovery", "update_engine_sideload", "payload_route", "zip_store_reference",
                  "payload_store_reference", "boot_control", "snapuserd"):
        if not programs[field]:
            issues.add("unconfirmed_"+field)
    scripts = 0
    for path, data in files.items():
        name = path.rsplit("/", 1)[-1]
        hook = "rom_flash" in name
        if hook:
            issues.add("custom_rom_hook")
        if hook or name.endswith((".sh", ".rc")) or data.startswith(b"#!"):
            if len(data) > 2*MIB:
                issues.add("script_inspection_incomplete")
            else:
                scripts += 1
                issues.update(ramdisk.script_risks(data))
    if any(key in recovery for key in (b"pre_rom_flash", b"post_rom_flash")):
        issues.add("custom_rom_hook_reference")

    props = _properties(files)
    for name in ("ro.build.type", "ro.secure", "ro.debuggable", "ro.virtual_ab.enabled", "ro.build.ab_update"):
        expected = {"user"} if name == "ro.build.type" else ({"0", "false"} if name == "ro.debuggable" else {"1", "true"})
        values = set(props.get(name, []))
        if not values or not values <= expected:
            issues.add("unconfirmed_"+name)
    if not set(props.get("ro.ota.allow_downgrade", [])) <= {"0", "false"}:
        issues.add("unsafe_downgrade_setting")
    keys, store_issues = set(), set()
    if STORE in files:
        try:
            keys, store_issues = _certificates(files[STORE])
        except (ValueError, zipfile.BadZipFile, NotImplementedError, OSError, EOFError, zlib.error):
            store_issues.add("unreadable_recovery_store")
    else:
        store_issues.add("missing_recovery_store")
    issues.update(store_issues)
    if ramdisk.TEST_SPKI in keys:
        issues.add("public_test_key_in_otacerts")
    if store_issues:
        # An unreadable or rejected entry invalidates the entire set. Do not claim
        # absence of the OTA key when the store could not be fully evaluated.
        issues.add("missing_usable_recovery_keys")
    elif spki not in keys:
        issues.add("ota_key_absent_from_recovery_store")
    return {"programs": programs, "scripts_checked": scripts, "properties": props,
            "observed_ota_spki": spki in keys, "parsed_key_count": len(keys),
            "ota_key_count": None if store_issues else len(keys),
            "ota_key_in_store": None if store_issues else spki in keys}


def _storage(work, files, issues):
    recovery = [data for path, data in files.items() if path.rsplit("/", 1)[-1] in ("recovery.fstab", "fstab.qcom")]
    try:
        boot = storage.ramdisk_fstabs(work/"vendor_boot.img", "vendor_boot")
        vendor = storage.vendor_fstab(work/"vendor.img")
        same = recovery == boot == [vendor]
        if not same:
            issues.add("fstab_disagreement")
        if len(recovery) != 1:
            raise ValueError("missing or ambiguous recovery fstab")
        info = storage.inspect_fstab(recovery[0])
        if not info["matches_device_tree"]:
            issues.add("fstab_differs_from_reviewed_peridot_tree")
        return {"same_as_vendor_and_vendor_boot": same, "peridot_fstab": info["matches_device_tree"],
                "fbe_v2": info["fbe_v2"], "metadata_encryption": info["metadata_encryption"],
                "checkpoint_fs": info["checkpoint_fs"], "wrapped_key_v0": info["wrapped_key_v0"]}
    except trust_audit.ERRORS:
        issues.add("unconfirmed_peridot_storage")
        return {"tables": len(recovery)}


def _chain(work, image, report, issues):
    info = ramdisk.avb_metadata(image)
    if not info.get("algorithm") or not info.get("public_key_blob_sha256"):
        issues.add("unsigned_recovery")
        return {"embedded_signature_present": False}
    root, _, chain = trust_audit.vbmeta((work/"vbmeta.img").read_bytes()[:65536])
    start, size = struct.unpack_from(">QQ", image, len(image)-44)
    node, key, _ = trust_audit.vbmeta(image[start:start+size])
    images = report["avb"]["images"]
    matches = (bool(key) and chain.get("recovery") == key and images.get("recovery") == node
               and root == images.get("vbmeta"))
    if not matches:
        issues.add("recovery_avb_link_unconfirmed")
    return {"embedded_signature_present": True, "matches_verified_chain": matches,
            "rollback_index": info["rollback_index"], "flags": info["flags"]}


def inspect(work, report):
    """Run immediately after trust_audit.inspect_signatures in the same private workspace."""
    work = Path(work)
    if (report.get("self_consistent") is not True or report.get("avb", {}).get("avbtool_verified") is not True
            or not re.fullmatch(r"[a-f0-9]{64}", report.get("ota_spki_sha256") or "")):
        raise ValueError("verified OTA required")
    issues = set(blockers(report))
    out = {"flash_allowed": False, "runtime_verified": False, "decryption_tested": False,
           "snapshot_status_known": False, "bootloader_trust_verified": False}
    try:
        for name in ("recovery.img", "vendor.img", "vendor_boot.img", "vbmeta.img"):
            path = work/name
            if path.is_symlink() or not path.is_file():
                raise ValueError("missing verified partition")
        if (work/"recovery.img").stat().st_size > 128*MIB or (work/"vbmeta.img").stat().st_size > 4*MIB:
            raise ValueError("unexpected boot image size")
        image = (work/"recovery.img").read_bytes()
        out["recovery_sha256"] = ramdisk.sha(image)
        out["avb"] = _chain(work, image, report, issues)
        files = _files(image)
        out.update(_inventory(files, report["ota_spki_sha256"], issues))
        out["storage"] = _storage(work, files, issues)
    except trust_audit.ERRORS + (EOFError, zlib.error):
        issues.add("incomplete_recovery_inspection")
    out["blocking_findings"] = sorted(issues)
    return out

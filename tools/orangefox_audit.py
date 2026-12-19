"""Static inspection of pinned OrangeFox peridot recoveries. Never mount or run them."""
import argparse
import ctypes
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import struct
import subprocess
import zipfile

# Third-party identification only. See docs/KYNE_AUDIT.md for provenance and scope.
PINS = {
    "7": (56565915, "f0f04589b68fe096b6ff1fb522bc1b3598d1cb15d3692615b5e9607de30e62b0"),
    "9": (58402138, "79836e10a864492f1762b68ef8ec8bd3b32112d587176d2f33f51c0d676be8ab"),
    "10": (58236931, "7d483a88a6f34d684bdb81036cf33aeeb18cbf919bf533737d17d6f1d254f63b"),
}
ARCHIVE_LIMIT = 100_000_000
# Public testkey.x509.pem, independently fingerprinted as described in docs/KYNE_AUDIT.md.
TEST_SPKI = "ef57b690165cb561b5026922c00d2d6574e8b184fa7d161e076f06e06e6d35db"
MIB = 1024**2
MOUNTS = {"/data", "/metadata", "/system", "/system_ext", "/product", "/vendor",
          "/odm", "/system_dlkm", "/vendor_dlkm", "/super", "/recovery", "/boot",
          "/init_boot", "/vendor_boot", "/vbmeta", "/vbmeta_system", "/mi_ext"}
BINARIES = {
    "recovery", "bootctl", "update_engine_sideload", "update_engine", "snapuserd",
    "snapshotctl", "android.hardware.boot-service.qti.recovery", "libboot_control_qti.so",
    "libboot_control_client.so", "libsnapshot.so", "libfs_mgr.so", "liblp.so",
}
SIGNALS = {
    "payload.bin", "payload_properties.txt", "update_engine_sideload", "update-binary",
    "get-snapshot-merge-status", "get-active-boot-slot", "otacerts.zip", "tw_signed_zip_verify",
    "tw_auto_reflashtwrp", "pre_rom_flash", "post_rom_flash", "/metadata/ota", "snapuserd",
    "ro.virtual_ab.enabled", "ro.virtual_ab.compression.enabled", "ZIP64",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ramdisk(image):
    if len(image) < 4096 or image[:8] != b"ANDROID!":
        raise ValueError("invalid boot image")
    kernel, size, _, header_size = struct.unpack_from("<4I", image, 8)
    version = struct.unpack_from("<I", image, 40)[0]
    start = ((kernel + 4095) // 4096 + 1) * 4096
    end = start + size
    if (version, header_size) not in ((3, 1580), (4, 1584)) or end > len(image) or size <= 8:
        raise ValueError("unsupported recovery header or ramdisk bounds")
    if image[start:start+4] != b"\x02\x21\x4c\x18":
        raise ValueError("expected legacy LZ4 recovery ramdisk")
    decompress = ctypes.CDLL("liblz4.so.1").LZ4_decompress_safe
    decompress.argtypes = (ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int)
    decompress.restype = ctypes.c_int
    block = ctypes.create_string_buffer(8*MIB)
    raw = bytearray()
    pos = start + 4
    while pos < end:
        if pos + 4 > end:
            raise ValueError("short LZ4 block length")
        length = struct.unpack_from("<I", image, pos)[0]
        pos += 4
        if not 0 < length <= min(end-pos, 9*MIB):
            raise ValueError("invalid LZ4 block size")
        decoded = decompress(image[pos:pos+length], block, length, len(block))
        if decoded <= 0 or len(raw) + decoded > 256*MIB:
            raise ValueError("invalid or oversized LZ4 content")
        raw.extend(block[:decoded])
        pos += length
    return {"version": version, "kernel_bytes": kernel, "ramdisk_bytes": len(raw)}, raw


def regular_files(raw):
    """Parse newc in memory. Do not follow links or materialize archive paths."""
    offset = 0
    names = set()
    files = {}
    while True:
        header = raw[offset:offset+110]
        if not re.fullmatch(rb"07070[12][0-9a-fA-F]{104}", header):
            raise ValueError("invalid CPIO header")
        fields = [int(header[i:i+8], 16) for i in range(6, 110, 8)]
        mode, size, length = fields[1], fields[6], fields[11]
        offset += 110
        stop = offset + length
        if not 2 <= length <= 4096 or stop > len(raw) or raw[stop-1] != 0:
            raise ValueError("invalid CPIO name size")
        path = raw[offset:stop-1].decode("utf-8").removeprefix("./")
        if (not path or "\x00" in path or path.startswith("/") or ".." in path.split("/")
                or path in names or len(names) >= 50000):
            raise ValueError("unsafe, duplicate or excessive CPIO entries")
        names.add(path)
        start = (stop + 3) & ~3
        offset = (start + size + 3) & ~3
        if offset > len(raw):
            raise ValueError("short CPIO contents")
        if path == "TRAILER!!!":
            if size or any(raw[offset:]):
                raise ValueError("unexpected data at CPIO end")
            return files
        if stat.S_ISREG(mode):
            data = bytes(raw[start:start+size])
            if header[:6] == b"070702" and sum(data) & 0xffffffff != fields[12]:
                raise ValueError("CPIO checksum mismatch")
            files[path] = data


def avb_metadata(image):
    """Report unverified header fields and hash the AVB-format public key blob."""
    if len(image) < 64 or image[-64:-60] != b"AVBf":
        return {"footer": False}
    original, start, size = struct.unpack_from(">3Q", image, len(image)-52)
    if start < original or size < 256 or start+size > len(image)-64 or image[start:start+4] != b"AVB0":
        raise ValueError("invalid recovery AVB footer")
    auth, aux, algorithm = struct.unpack_from(">QQI", image, start+12)
    key, length = struct.unpack_from(">QQ", image, start+64)
    index, flags, location = struct.unpack_from(">QII", image, start+112)
    if 256 + auth + aux > size or key + length > aux:
        raise ValueError("invalid recovery AVB data")
    key += start + 256 + auth
    return {"footer": True, "algorithm": algorithm, "rollback_index": index,
            "flags": flags, "location": location,
            "public_key_blob_sha256": sha(image[key:key+length]) if length else None}


def fstab_rows(data):
    result = []
    for line in data.decode(errors="replace").splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) < 3:
            continue
        if fields[1] in MOUNTS:
            mount, fs = fields[1:3]
        elif fields[0] in MOUNTS:
            mount, fs = fields[:2]
        else:
            continue
        flags = {v.split("=", 1)[0] for v in re.split(r"[,;\s]+", " ".join(fields[3:]))}
        keys = {"avb", "logical", "slotselect", "first_stage_mount", "fileencryption",
                "metadata_encryption", "keydirectory", "inlinecrypt", "checkpoint", "formattable",
                "wrappedkey", "nofail"}
        result.append([mount, fs if fs in {"f2fs", "mifs", "erofs", "ext4", "emmc", "auto"} else "other",
                       sorted(flags & keys)])
    return result


def script_risks(script):
    """Conservative syntax hints only. Never expand shell variables or execute commands."""
    risks = set()
    ota_names = set()
    for raw in script.splitlines():
        line = raw.partition(b"#")[0].strip()
        binding = re.fullmatch(rb"""([A-Za-z_]\w*)=["']?/metadata/ota/?["']?""", line)
        if binding:
            ota_names.add(binding[1])
        if re.search(rb"\b(?:resetprop|setprop)\s+[^\n]*ro\.build\.version\.security_patch\b", line):
            risks.add("changes_reported_spl")
        if re.search(rb"(?:^|[;&| ])rm\s", line):
            variables = re.findall(rb"\$\{?([A-Za-z_]\w*)", line)
            if b"/metadata/ota" in line or ota_names.intersection(variables):
                risks.add("removes_ota_metadata")
        if re.search(rb"\bdd\s.*\bof=[^\s]*/recovery", line):
            risks.add("writes_recovery")
        if re.search(rb"\b(?:make_f2fs|mkfs\.f2fs|mke2fs)\s.*\/metadata\b", line):
            risks.add("formats_metadata")
    return sorted(risks)


def openssl(args, data):
    # Only the host's OpenSSL processes certificate and public-key data via stdin.
    return subprocess.run(["openssl", *args], input=data, capture_output=True,
                          timeout=5, check=True).stdout


def public_key_hash(data):
    return sha(openssl(["pkey", "-pubin", "-outform", "DER"], data))


def certificate(data):
    encoding = "PEM" if b"-----BEGIN CERTIFICATE-----" in data else "DER"
    args = ["x509", "-inform", encoding]
    der = openssl(args + ["-outform", "DER"], data)
    pub = openssl(args + ["-noout", "-pubkey"], data)
    return {"certificate_der_sha256": sha(der), "spki_sha256": public_key_hash(pub)}


def trust_inventory(files):
    stores, certificates, payload_keys = [], [], []
    unreadable = 0
    for name, data in files.items():
        basename = name.rsplit("/", 1)[-1]
        if basename == "otacerts.zip":
            if len(data) > 4*MIB:
                raise ValueError("oversized OTA certificate archive")
            stores.append(sha(data))
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                entries = [item for item in archive.infolist() if not item.is_dir()]
                if len(entries) > 64 or len({item.filename for item in entries}) != len(entries):
                    raise ValueError("ambiguous or excessive certificate entries")
                for item in entries:
                    if not 0 < item.file_size <= 64*1024:
                        raise ValueError("invalid certificate size")
                    try:
                        certificates.append(certificate(archive.read(item)))
                    except subprocess.CalledProcessError:
                        unreadable += 1
        if basename in {"update-payload-key.pub.pem", "payload-key.pub.pem"}:
            if len(data) > 64*1024:
                raise ValueError("oversized update key")
            try:
                payload_keys.append(public_key_hash(data))
            except subprocess.CalledProcessError:
                unreadable += 1
    return {"otacerts_zip_sha256": stores, "certificates": certificates,
            "payload_spki_sha256": payload_keys, "unparsed": unreadable}


def review(report, ota_spki=None):
    """Block known unsafe samples. Absence of a known issue never authorizes installation."""
    findings = {risk for script in report["script_hints"] for risk in script["risks"]}
    avb = report["image"]["avb"]
    if not avb.get("algorithm") or not avb.get("public_key_blob_sha256"):
        findings.add("no_embedded_avb_signature")
    if avb.get("flags"):
        findings.add("nonzero_avb_flags")
    programs = report["elf_sha256"]
    if not {"bootctl", "recovery", "update_engine_sideload", "snapuserd"} <= programs.keys():
        findings.add("incomplete_virtual_ab_inventory")
    trust = report["trust"]
    keys = {item["spki_sha256"] for item in trust["certificates"]}
    if TEST_SPKI in keys:
        findings.add("public_test_key_in_otacerts")
    if not keys or trust["unparsed"]:
        findings.add("incomplete_ota_certificate_inventory")
    match = None
    if ota_spki is not None:
        if not re.fullmatch("[0-9a-f]{64}", ota_spki):
            raise ValueError("invalid OTA SPKI digest")
        match = ota_spki in keys
        if not match:
            findings.add("ota_key_absent_from_otacerts")
    return {"blocking_findings": sorted(findings), "ota_key_in_otacerts": match, "flash_allowed": False}


def synthetic_password_hints(files):
    """Count ELF references to known diagnostic messages, never inspect user data."""
    references, v4_messages, older_messages = [], [], []
    for data in files.values():
        if not data.startswith(b"\x7fELF"):
            continue
        text = data.lower()
        if not any(term in text for term in (b"spblob", b"synthetic password", b"syntheticpassword")):
            continue
        fingerprint = sha(data)
        references.append(fingerprint)
        # Literal message forms in public recovery trees are documented in KYNE_AUDIT.md.
        if re.search(rb"\bspblob (?:v2 / v3 / )?v4(?=[\r\n\0])", text):
            v4_messages.append(fingerprint)
        if re.search(rb"\bspblob v2 / v3(?=[\r\n\0])", text):
            older_messages.append(fingerprint)
    return {"elf_references": len(references), "v4_message_elf_sha256": sorted(set(v4_messages)),
            "v2_v3_message_elf_sha256": sorted(set(older_messages)), "v4_support": "unverified"}


def summarize(image):
    header, raw = ramdisk(image)
    files = regular_files(raw)
    del raw
    programs, strings, mounts, scripts = {}, {}, [], []
    for path, data in files.items():
        name = path.rsplit("/", 1)[-1]
        if name in BINARIES and data.startswith(b"\x7fELF"):
            programs.setdefault(name, []).append(sha(data))
            found = sorted(signal for signal in SIGNALS if signal.encode() in data)
            if found:
                strings[name] = sorted(set(strings.get(name, [])) | set(found))
        if "fstab" in name or name == "twrp.flags":
            rows = fstab_rows(data)
            if rows:
                mounts.append({"kind": "twrp.flags" if name == "twrp.flags" else "fstab",
                               "sha256": sha(data), "rows": rows})
        if name.endswith(".sh") or "rom_flash" in name:
            live = b"\n".join(line for line in data.splitlines() if not line.lstrip().startswith(b"#"))
            markers = sorted(t for t in ("/metadata/ota", "reflash", "fox_backup", "afterromflash",
                                         "snapuserd", "update_engine_sideload") if t.encode() in live)
            risks = script_risks(live)
            if markers or risks:
                role = next((token for token in ("pre_rom_flash", "post_rom_flash") if token in name), "other")
                scripts.append({"sha256": sha(data), "role": role, "markers": markers, "risks": risks})
    if "recovery" not in programs:
        raise ValueError("missing recovery executable")
    return {"image": {"sha256": sha(image), "bytes": len(image), "boot": header,
                      "avb": avb_metadata(image), "regular_files": len(files)},
            "elf_sha256": programs, "elf_string_hints": strings, "mounts": mounts,
            "script_hints": scripts, "trust": trust_inventory(files),
            "synthetic_password": synthetic_password_hints(files),
            "limits": {"executed": False, "signature_verified": False, "ota_acceptance_tested": False,
                       "decryption_tested": False, "snapshot_status_known": False, "flash_allowed": False}}


def audit(path, ota_spki=None, expected_version=None):
    with path.open("rb") as source:
        size = path.stat().st_size
        if not 0 < size <= ARCHIVE_LIMIT or size not in {length for length, _ in PINS.values()}:
            raise ValueError("OrangeFox archive does not match the reviewed pin")
        digest = hashlib.file_digest(source, "sha256").hexdigest()
        version = next((v for v, (length, expected) in PINS.items()
                        if length == size and expected == digest), None)
        if version is None or expected_version is not None and version != expected_version:
            raise ValueError("OrangeFox archive does not match the reviewed pin")
        with zipfile.ZipFile(source) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)) or "recovery.img" not in names:
                raise ValueError("missing recovery or ambiguous ZIP")
            info = archive.getinfo("recovery.img")
            if info.flag_bits & 1 or not 0 < info.file_size <= 128*MIB:
                raise ValueError("invalid recovery entry")
            report = summarize(archive.read(info))
    variant = "_crypto" if version in ("7", "9") else ""
    label = f"R12.0_{version}{variant}-peridot"
    return {"archive": {"version": label, "sha256": digest, "bytes": size,
                        "third_party_pin": True}, "review": review(report, ota_spki), **report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--version", choices=sorted(PINS), help="Require a particular pinned release")
    parser.add_argument("--ota-spki-sha256", help="Compare the SHA-256 of a known OTA public key in DER SPKI format")
    args = parser.parse_args()
    report = audit(args.archive, args.ota_spki_sha256, args.version)
    if args.out:
        with args.out.open("x") as handle:
            json.dump(report, handle, indent=2)
            handle.write("\n")
    for key, section in report.items():
        # Bound annotation size. No source text, certificate bytes or extracted paths.
        groups = section if isinstance(section, list) else [section]
        for row in groups:
            print(f"::notice title=OrangeFox {key}::" + json.dumps(row)[:5000])


if __name__ == "__main__":
    main()

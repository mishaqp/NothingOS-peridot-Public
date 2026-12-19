"""Read-only self-consistency audit of the pinned peridot control, never a trust decision."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile

from tools.compare_ota import LIMIT, values
from tools.payload_extract import extract_partition, manifest, unpack_zip
from tools.super_research import exact

CERT = "META-INF/com/android/otacert"
ALGORITHMS = ("NONE", "SHA256_RSA2048", "SHA256_RSA4096", "SHA256_RSA8192",
              "SHA512_RSA2048", "SHA512_RSA4096", "SHA512_RSA8192", "MLDSA65", "MLDSA87")
ERRORS = (OSError, ValueError, struct.error, subprocess.SubprocessError, zipfile.BadZipFile)


def openssl(*args, data):
    return subprocess.run(["openssl", *args], input=data, capture_output=True,
                          timeout=30, check=True).stdout


def ota_key(archive, work):
    with zipfile.ZipFile(archive) as z:
        if z.namelist().count(CERT) != 1 or not 0 < z.getinfo(CERT).file_size <= 65536:
            raise ValueError("missing or ambiguous OTA certificate")
        raw = z.read(CERT)
    fmt = "PEM" if b"-----BEGIN CERTIFICATE-----" in raw else "DER"
    cert = openssl("x509", "-inform", fmt, "-outform", "PEM", data=raw)
    public = openssl("x509", "-pubkey", "-noout", data=cert)
    (work / "cert.pem").write_bytes(cert)
    (work / "public.pem").write_bytes(public)
    return hashlib.sha256(openssl("pkey", "-pubin", "-outform", "DER", data=public)).hexdigest()


def verify_ranges(path, spans, args):
    """Stream signed regions unchanged, without buffering a multi-GiB OTA."""
    with path.open("rb") as src, subprocess.Popen(
            ["openssl", *args], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL) as proc:
        try:
            for start, size in spans:
                src.seek(start)
                while size:
                    chunk = exact(src, min(size, 1024 * 1024))
                    proc.stdin.write(chunk)
                    size -= len(chunk)
            proc.stdin.close()
            return proc.wait(timeout=60) == 0
        except BrokenPipeError:
            return False
        finally:
            if proc.poll() is None:
                proc.kill()


def whole_file(archive, work):
    # Android recovery signs through the EOCD, excluding the comment length and comment.
    size = archive.stat().st_size
    with archive.open("rb") as src:
        src.seek(-6, 2)
        start, magic, count = struct.unpack("<H2sH", exact(src, 6))
        if magic != b"\xff\xff" or not 6 < start <= count or size < count + 22:
            raise ValueError("invalid Android footer")
        src.seek(-count - 22, 2)
        tail = exact(src, count + 22)
    eocd = b"PK\x05\x06"
    if (not tail.startswith(eocd) or eocd in tail[4:]
            or struct.unpack_from("<H", tail, 20)[0] != count):
        raise ValueError("invalid EOCD")
    sig = work / "ota.der"
    sig.write_bytes(tail[-start:-6])
    cert = work / "cert.pem"
    # Restrict signer lookup and certificate validation to the ZIP's own otacert.
    return verify_ranges(archive, [(0, size - count - 2)], [
        "cms", "-verify", "-binary", "-inform", "DER", "-in", sig,
        "-content", "/dev/stdin", "-nointern", "-certfile", cert,
        "-CAfile", cert, "-no-CApath", "-no-CAstore", "-purpose", "any"])


def signature(blob):
    # The control uses one update_engine Signatures.Signature per region.
    record, = values(blob, 1, 2)
    raw, = values(record, 2, 2)
    lengths = values(record, 3, 5)
    if lengths:
        length, = lengths
        size, = struct.unpack("<I", length)
        if not 0 < size <= len(raw) or any(raw[size:]):
            raise ValueError("invalid signature size")
        raw = raw[:size]
    if not raw:
        raise ValueError("empty signature")
    return raw


def payload_signatures(path, work):
    with path.open("rb") as src:
        magic, version, n, siglen = struct.unpack(">4sQQI", exact(src, 24))
        if magic != b"CrAU" or version != 2 or not 0 < n <= LIMIT or not 0 < siglen <= 65536:
            raise ValueError("bad payload header")
        data = exact(src, n)
        length, = values(data, 4, 0)
        end_size, = values(data, 5, 0)
        offset = 24 + n + siglen
        if not 0 < end_size <= 65536 or offset + length + end_size != path.stat().st_size:
            raise ValueError("invalid signatures offset")
        metadata = signature(exact(src, siglen))
        src.seek(offset + length)
        body = signature(exact(src, end_size))
    # update_engine hashes header + manifest + data, excluding both signature blobs.
    def verify(raw, spans):
        sig = work / "payload.sig"
        sig.write_bytes(raw)
        return verify_ranges(path, spans, ["dgst", "-sha256", "-verify",
                                          work / "public.pem", "-signature", sig])
    header = (0, 24 + n)
    return verify(metadata, [header]), verify(body, [header, (offset, length)])


def region(data, offset, size):
    if offset + size > len(data):
        raise ValueError("out of bounds AVB region")
    return data[offset:offset + size]


def vbmeta(data):
    """Read AVB 1.x standalone headers and partition descriptors even without avbtool."""
    if data[:4] != b"AVB0" or struct.unpack_from(">I", data, 4)[0] != 1:
        raise ValueError("unsupported vbmeta")
    auth, aux_size, alg = struct.unpack_from(">QQI", data, 12)
    aux = region(data, 256 + auth, aux_size)
    key = region(aux, *struct.unpack_from(">QQ", data, 64))
    descriptors = region(aux, *struct.unpack_from(">QQ", data, 96))
    rollback, flags, slot = struct.unpack_from(">QII", data, 112)
    result = {"algorithm": ALGORITHMS[alg] if alg < len(ALGORITHMS) else "unknown",
              "flags": flags, "rollback_index": rollback, "rollback_location": slot,
              "hash": [], "hashtree": [], "digest_algorithms": {}, "chain": {}}
    chain_keys = {}
    pos = 0
    while pos < len(descriptors):
        tag, length = struct.unpack_from(">QQ", descriptors, pos)
        if length % 8:
            raise ValueError("unaligned AVB descriptor")
        desc = region(descriptors, pos, 16 + length)
        pos += len(desc)
        if tag in (0, 3):  # property and kernel command line
            continue
        if tag == 4:
            location, n, keysize, chain_flags = struct.unpack_from(">4I", desc, 16)
            start = 92
        elif tag in (1, 2):
            start, field = (180, 104) if tag == 1 else (132, 56)
            n, = struct.unpack_from(">I", desc, field)
        else:
            raise ValueError("unknown AVB descriptor")
        name = region(desc, start, n).decode("ascii")
        if not re.fullmatch(r"[a-zA-Z0-9_]{1,64}", name):
            raise ValueError("invalid partition")
        if tag == 4:
            if name in chain_keys or not keysize:
                raise ValueError("invalid AVB chain")
            chain_keys[name] = region(desc, start + n, keysize)
            result["chain"][name] = {"rollback_location": location, "flags": chain_flags}
        else:
            result["hash" if tag == 2 else "hashtree"].append(name)
            algorithm = desc[field - 32:field].rstrip(b"\0").decode("ascii")
            if not re.fullmatch(r"[a-z0-9_-]{1,32}", algorithm):
                raise ValueError("invalid digest algorithm")
            result["digest_algorithms"][name] = algorithm
    return result, key, chain_keys


def avb(payload, work):
    with payload.open("rb") as src:
        parts, offset, block = manifest(src)

        def extract(name):
            path = work / (name + ".img")
            if name not in parts:
                raise ValueError("missing partition")
            if not path.exists():
                extract_partition(src, parts[name], offset, block, path)
            return path

        def inspect(name):
            with extract(name).open("rb") as img:
                # Chain targets can carry a trailing AVB footer, e.g. boot.
                img.seek(-64, 2)
                end = img.tell()
                magic, major, _, original, start, size = struct.unpack(">4sIIQQQ28x", exact(img, 64))
                if magic == b"AVBf":
                    if major != 1 or original > start or start + size > end or not 256 <= size <= 65536:
                        raise ValueError("invalid AVB footer")
                    img.seek(start)
                    return vbmeta(exact(img, size))
                img.seek(0)
                return vbmeta(img.read(65536))

        root, root_key, chains = inspect("vbmeta")
        images = {"vbmeta": root}
        linked = "vbmeta_system" in chains
        result = {"images": images, "chain_keys_match": False,
                  "avbtool_verified": False, "avbtool_status": "unavailable"}
        for name in ["vbmeta_system", *sorted(set(chains) - {"vbmeta_system"})]:
            try:
                child, key, nested = inspect(name)
            except ERRORS:
                result.update(avbtool_status="chain_target_unreadable", failed_partition=name)
                return result
            images[name] = child
            linked = linked and bool(key) and chains.get(name) == key and not nested
        result["chain_keys_match"] = linked
        result["all_vbmeta_flags_zero"] = all(item["flags"] == 0 for item in images.values())
        if not shutil.which("avbtool"):
            return result
        if not linked or not root_key or any(
                item["algorithm"] in ("NONE", "unknown") for item in images.values()):
            result["avbtool_status"] = "unsigned_or_unlinked"
            return result
        needed = {name for item in images.values() for kind in ("hash", "hashtree")
                  for name in item[kind]}
        result["missing_partitions"] = sorted(needed - parts.keys())
        if result["missing_partitions"]:
            result["avbtool_status"] = "missing_partitions"
            return result
        result["avbtool_status"] = "extraction_failed"
        try:
            for name in sorted(needed):
                extract(name)
            result["avbtool_status"] = "verification_failed"
            rc = subprocess.run(["avbtool", "verify_image", "--image", work / "vbmeta.img",
                                 "--follow_chain_partitions"], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=600).returncode
            if rc == 0:
                result.update(avbtool_verified=True, avbtool_status="verified")
        except ERRORS:
            pass
        return result


def audit(archive, work):
    payload = work / "payload.bin"
    unpack_zip(archive, payload)
    return inspect_signatures(archive, work, payload, "pinned_peridot_control_only")


def inspect_signatures(archive, work, payload, scope):
    report = {"scope": scope, "ota_spki_sha256": None,
              "whole_file_verified": False, "payload_metadata_verified": False,
              "payload_verified": False, "avb": {"avbtool_verified": False},
              "orangefox_trust_verified": False, "bootloader_trust_verified": False,
              "device_rollback_compatibility_verified": False, "flash_allowed": False,
              "errors": []}
    try:
        report["ota_spki_sha256"] = ota_key(archive, work)
    except ERRORS:
        report["errors"].append("otacert")
    else:
        try:
            report["whole_file_verified"] = whole_file(archive, work)
        except ERRORS:
            report["errors"].append("whole_file")
        try:
            report["payload_metadata_verified"], report["payload_verified"] = payload_signatures(payload, work)
        except ERRORS:
            report["errors"].append("payload")
    try:
        report["avb"] = avb(payload, work)
    except ERRORS:
        report["errors"].append("avb")
    report["self_consistent"] = all((report["whole_file_verified"], report["payload_metadata_verified"],
                                     report["payload_verified"], report["avb"]["avbtool_verified"]))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--check-policy-sources", action="store_true",
                        help="compare public debug policy declarations on the signed control")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(dir=args.work) as tmp:
            report = audit(args.archive, Path(tmp))
            if args.check_policy_sources and report["self_consistent"]:
                from tools.policy_sources import inspect
                result = inspect(Path(tmp))
                print("::notice title=Control policy source comparison::"+json.dumps(result))
    except ERRORS:
        report = {"self_consistent": False, "flash_allowed": False, "errors": ["input_or_workspace"]}
    from tools.candidate_trust import blockers
    report["candidate_blockers"] = blockers(report)
    print("::notice title=Control OTA signature audit::" + json.dumps(report, separators=(",", ":")))
    return 0 if report["self_consistent"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Read-only OTA ZIP/payload metadata comparison; never extracts or flashes images."""
import argparse
import hashlib
import json
import re
import struct
import zipfile
from pathlib import Path, PurePosixPath

LIMIT = 32 * 1024 * 1024
SYSTEM = {"system", "system_ext", "product"}
IDENT = re.compile(r"[a-zA-Z0-9_.-]{1,128}\Z")
KEYS = {"pre-device", "post-build", "post-build-incremental", "post-sdk-level",
        "post-security-patch-level", "ota-type", "pre-build", "pre-build-incremental", "post-timestamp"}

def varint(data, pos):
    value = 0
    for bit in range(0, 70, 7):
        if pos >= len(data):
            raise ValueError("truncated varint")
        b = data[pos]
        pos += 1
        value |= (b & 127) << bit
        if not b & 128:
            if value >= 1 << 64:
                raise ValueError("varint overflow")
            return value, pos
    raise ValueError("invalid varint")

def fields(data):
    pos = 0
    while pos < len(data):
        tag, pos = varint(data, pos)
        num, wire = tag >> 3, tag & 7
        if not num:
            raise ValueError("invalid field number")
        if wire == 0:
            val, pos = varint(data, pos)
        elif wire in (1, 2, 5):
            if wire == 2:
                size, pos = varint(data, pos)
            else:
                size = 8 if wire == 1 else 4
            if size > len(data) - pos:
                raise ValueError("truncated protobuf field")
            val = data[pos:pos + size]
            pos += size
        else:
            raise ValueError("unsupported protobuf wire type")
        yield num, wire, val

def values(data, number, wire):
    return [v for n, w, v in fields(data) if n == number and w == wire]

def one(data, number, wire, default=None):
    vals = values(data, number, wire)
    return vals[-1] if vals else default

def name(raw):
    text = raw.decode("ascii")
    if not IDENT.fullmatch(text):
        raise ValueError("invalid partition identifier")
    return text

def partition_info(raw, role):
    sizes = values(raw, 1, 0)
    if len(sizes) > 1:
        raise ValueError(f"ambiguous {role} partition size")
    hashes = values(raw, 2, 2)
    if len(hashes) > 1 or (hashes and len(hashes[0]) != 32):
        raise ValueError(f"invalid {role} partition SHA-256")
    return {"size": sizes[0] if sizes else None, "sha256": hashes[0].hex() if hashes else None}

def payload_manifest(stream):
    head = stream.read(24)
    if len(head) != 24:
        raise ValueError("truncated payload header")
    magic, version, length, siglen = struct.unpack(">4sQQI", head)
    if magic != b"CrAU" or version != 2 or not 0 < length <= LIMIT:
        raise ValueError("unsupported payload or oversized manifest")
    data = stream.read(length)
    if len(data) != length:
        raise ValueError("truncated manifest")
    partitions = {}
    for part in values(data, 13, 2):
        old, new = values(part, 6, 2), values(part, 7, 2)
        if len(values(part, 1, 2)) != 1 or len(old) > 1 or len(new) > 1:
            raise ValueError("ambiguous partition identity or partition info")
        label = name(one(part, 1, 2, b""))
        if label in partitions:
            raise ValueError("duplicate partition")
        info = partition_info(new[0] if new else b"", "new")
        info["has_old_info"] = bool(old)
        if old:
            info["old_info"] = partition_info(old[0], "old")
        partitions[label] = info
    if not partitions:
        raise ValueError("no partitions in manifest")
    groups = []
    dynamic = values(data, 15, 2)
    if len(dynamic) > 1:
        raise ValueError("ambiguous dynamic partition metadata")
    for group in values(dynamic[0] if dynamic else b"", 1, 2):
        groups.append({"name": name(one(group, 1, 2, b"")), "max_size": one(group, 2, 0),
                       "partitions": [name(p) for p in values(group, 3, 2)]})
    return {"partitions": partitions, "groups": groups,
            "minor_version": one(data, 12, 0, 0), "partial_update": bool(one(data, 16, 0, 0))}

def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def inspect(path, expected_hash=None):
    sha = digest(path)
    if expected_hash and sha != expected_hash.lower():
        raise ValueError("archive SHA-256 mismatch")
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if len(entries) > 50000:
            raise ValueError("too many ZIP entries")
        paths = [e.filename for e in entries]
        if len(paths) != len(set(paths)):
            raise ValueError("duplicate ZIP paths")
        metadata = {}
        meta = "META-INF/com/android/metadata"
        if meta in paths:
            with archive.open(meta) as f:
                raw = f.read(65537)
            if len(raw) > 65536:
                raise ValueError("oversized OTA metadata")
            for line in raw.decode("utf-8").splitlines():
                key, sep, val = line.partition("=")
                if sep and key in KEYS:
                    if key in metadata:
                        raise ValueError("duplicate OTA metadata field")
                    metadata[key] = val[:512]
        payloads = [e for e in entries if PurePosixPath(e.filename).name == "payload.bin"]
        if len(payloads) > 1:
            raise ValueError("ambiguous payloads")
        result = {"sha256": sha, "hash_verified": bool(expected_hash), "archive_bytes": Path(path).stat().st_size,
                  "metadata": metadata, "zip_entries": len(entries),
                  "image_entries": [{"name": PurePosixPath(e.filename).name, "archive_member_bytes": e.file_size}
                                    for e in entries if e.filename.endswith(".img")][:200]}
        if payloads:
            with archive.open(payloads[0]) as stream:
                result["payload"] = payload_manifest(stream)
        else:
            result["payload"] = None
        return result

def compare(donor, base):
    d, b = donor["payload"], base["payload"]
    checks = []
    for role, report, device in [("donor", donor, "marble"), ("base", base, "peridot")]:
        meta = report["metadata"]
        checks.append({"check": role + " device", "expected": device,
                       "actual": meta.get("pre-device"),
                       "status": "match" if device in re.split(r"[,| ]+", meta.get("pre-device", "")) else "review"})
        checks.append({"check": role + " SDK 37 (Android 17)", "actual": meta.get("post-sdk-level"),
                       "status": "match" if meta.get("post-sdk-level") == "37" else "review"})
    rows = []
    if d and b:
        for part in sorted(set(d["partitions"]) | set(b["partitions"])):
            ds = d["partitions"].get(part, {}).get("size")
            bs = b["partitions"].get(part, {}).get("size")
            rows.append({"partition": part, "donor_bytes": ds, "base_bytes": bs,
                         "delta_bytes": ds-bs if ds is not None and bs is not None else None,
                         "policy": "research only" if part in SYSTEM else "retain peridot; no donor substitution"})
        for group in b["groups"]:
            total = 0
            unknown = []
            for part in group["partitions"]:
                source = d if part in SYSTEM else b
                size = source["partitions"].get(part, {}).get("size")
                if size is None:
                    unknown.append(part)
                else:
                    total += size
            limit = group["max_size"]
            checks.append({"check": "hypothetical target group " + group["name"],
                           "candidate_bytes": total, "max_bytes": limit, "unknown": unknown,
                           "status": "review" if unknown or not limit else ("overflow" if total > limit else "within declared limit")})
    return {"verdict": "NOT FLASHABLE — metadata-only research",
            "checks": checks, "partition_comparison": rows,
            "unverified": ["VINTF/HAL", "SELinux", "AVB/signatures", "filesystem and sparse-image expansion",
                           "actual super capacity / snapshot overhead", "kernel and hardware", "boot and runtime"]}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("donor")
    parser.add_argument("base")
    parser.add_argument("--base-sha256", required=True)
    parser.add_argument("--donor-sha256")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    base = inspect(args.base, args.base_sha256)
    donor = inspect(args.donor, args.donor_sha256)
    report = {"donor": donor, "base": base, "comparison": compare(donor, base)}
    Path(args.output).write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")

if __name__ == "__main__":
    main()

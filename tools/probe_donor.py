"""Read bounded headers from a pinned ROM ZIP without extracting or executing files."""
import argparse
import hashlib
import json
import re
import struct
import zipfile
from pathlib import Path, PurePosixPath

HEADER = 8192
MAX_ENTRIES = 50000
SYSTEM = {"system", "system_ext", "product"}
IMAGE = re.compile(r"^([a-z0-9_]+)\.img(?:\..+)?$", re.I)

def detect(data):
    result = {"format": "unknown"}
    if data.startswith(b"\x3a\xff\x26\xed"):
        result["format"] = "android-sparse"
        if len(data) >= 28:
            magic, major, minor, fh, ch, block, blocks, chunks, crc = struct.unpack_from("<I4H4I", data)
            if major == 1 and fh >= 28 and ch >= 12 and block and block % 4 == 0:
                result.update(expanded_bytes=block * blocks, sparse_chunks=chunks)
            else:
                result["header_warning"] = "invalid sparse header"
    elif data[4096:4100] == b"\x67\x44\x6c\x61":
        result["format"] = "android-super-lp"
    elif data[1024:1028] == b"\xe2\xe1\xf5\xe0":
        result["format"] = "erofs"
    elif data[1080:1082] == b"\x53\xef":
        result["format"] = "ext4"
    elif data.startswith(b"\x28\xb5\x2f\xfd"):
        result["format"] = "zstd"
    elif data.startswith(b"\x04\x22\x4d\x18") or data.startswith(b"\x02\x21\x4c\x18"):
        result["format"] = "lz4"
    elif data.startswith(b"\x1f\x8b"):
        result["format"] = "gzip"
    elif data.startswith(b"\xfd7zXZ\x00"):
        result["format"] = "xz"
    elif data.startswith(b"7z\xbc\xaf\x27\x1c"):
        result["format"] = "7zip"
    elif data.startswith(b"PK\x03\x04"):
        result["format"] = "zip"
    elif data.startswith(b"CrAU"):
        result["format"] = "android-ota-payload"
    elif data.startswith(b"ANDROID!"):
        result["format"] = "android-boot"
    elif data.startswith(b"VNDRBOOT"):
        result["format"] = "android-vendor-boot"
    elif data.startswith(b"AVB0"):
        result["format"] = "avb-vbmeta"
    elif data.startswith(b"\x7fELF"):
        result["format"] = "elf"
    elif data[257:262] == b"ustar":
        result["format"] = "tar"
    return result

def role(filename):
    match = IMAGE.match(PurePosixPath(filename).name)
    if not match:
        return None, "review"
    name = match.group(1).lower()
    if name in SYSTEM:
        return name, "system research only"
    if name == "super" or name.startswith("super_"):
        return name, "container research only; never flash donor super"
    return name, "preserve target; no donor substitution"

def probe(path, expected_sha):
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    sha = h.hexdigest()
    if sha != expected_sha.lower():
        raise ValueError("donor differs from first observed artifact")
    report = []
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ENTRIES:
            raise ValueError("too many ZIP entries")
        seen = set()
        for entry in entries:
            if entry.filename in seen:
                raise ValueError("duplicate ZIP path")
            seen.add(entry.filename)
            if entry.is_dir():
                continue
            with archive.open(entry) as stream:
                header = stream.read(HEADER)
            image, policy = role(entry.filename)
            report.append({"path": entry.filename, "bytes": entry.file_size,
                           "zip_compressed_bytes": entry.compress_size,
                           "partition_candidate": image, "policy": policy, **detect(header)})
    return {"sha256": sha, "hash_basis": "first observed donor bytes, not publisher authentication",
            "entries": report, "verdict": "RESEARCH ONLY: header signatures are not filesystem validation"}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    Path(args.output).write_text(json.dumps(probe(args.archive, args.sha256), indent=2) + "\n")

if __name__ == "__main__":
    main()

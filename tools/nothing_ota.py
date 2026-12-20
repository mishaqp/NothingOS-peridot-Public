"""Cross-check read-only OTA delivery evidence for Nothing OS. Never apply the patch."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import shutil
import tempfile
import zipfile

from tools.compare_ota import inspect
from tools.trust_audit import ota_key, whole_file, payload_signatures

# Observations from both signed Google OTAs in run 50595242601.
# This public-key continuity pin does not authenticate the publisher.
OTA_SPKI = "e637a193ea08b5f4c55238c1db14d82fd86b259f0b6c3f7452c83912183023b8"


@dataclass(frozen=True)
class Release:
    size: int
    sha256: str
    build: str
    timestamp: str
    spl: str
    framework: dict[str, tuple[int, str]]


NOVEMBER = Release(
    5426301170, "8d5aac52d890f6b1c34332c28b39dda083a6d2c382edf0f96bc5d9deee458f8f",
    "2611061007", "1793930849", "2026-11-01", {
        "system": (1343897600, "0f492eada6bb64c4ef674d9c92b582da458303d9cbffdf2e1e26ce5fe5a052d6"),
        "system_ext": (813568000, "18e5eb0b77de701d456a5824862d8cc178015236207ebcc14e648d13146890c0"),
        "product": (2811981824, "c53deb9166989743e62ad59e29f64bc15206131d62fa5e5c5ebaa57f2514f082"),
    })
DECEMBER = Release(
    337734653, "38e2db4922fbb67cb0d53b752f2d06d1202c6e8cf4acca605ebb344cd9b5e0c6",
    "2612091815", "1796811304", "2026-12-01", {
        "system": (1343934464, "0a82531958cbec72fd90f007908ff12a44f059ef213edb58e3fc8eba6bb804e8"),
        "system_ext": (837976064, "757479a93c5e5acfb230084b470550e00252b8e44937023230dc4b07cef0f45e"),
        "product": (2782552064, "85b819392d6dbe51f3b46941cf2a8cd12a76de75a009f00ee0c4a9637ad0c88c"),
    })
FRAMEWORK_HASHES = {p: digest for p, (_, digest) in DECEMBER.framework.items()}


def summarize(data):
    parts = data["payload"]["partitions"]
    result = {"zip_sha256": data["sha256"], "bytes": data["archive_bytes"],
              "publisher_key_authenticated": False, "flash_allowed": False,
              "firmware_reference_only": True, "metadata": {}}
    for key in ("post-security-patch-level", "post-sdk-level", "post-timestamp", "pre-device",
                "post-build-incremental", "pre-build-incremental", "ota-type"):
        value = data["metadata"].get(key, "")
        if re.fullmatch(r"[a-zA-Z0-9._,|+-]{1,120}", value):
            result["metadata"][key] = value
    result["framework"] = {p: parts.get(p) for p in FRAMEWORK_HASHES}
    result["matches_december"] = all(parts.get(p, {}).get("sha256") == sha
                                     for p, sha in FRAMEWORK_HASHES.items())
    return result


def read_ota(path, december=False):
    release = DECEMBER if december else NOVEMBER
    if path.is_symlink() or not path.is_file() or path.stat().st_size != release.size:
        raise ValueError("unexpected archive size or type")
    with tempfile.TemporaryDirectory(dir=path.parent) as temp:
        work = Path(temp)
        # Reject the wrong file before parsing its ZIP or certificate.
        result = summarize(inspect(path, expected_hash=release.sha256))
        result["ota_spki"] = ota_key(path, work)
        if result["ota_spki"] != OTA_SPKI:
            raise ValueError("unrecognized OTA key")
        result["verified_zip"] = whole_file(path, work)
        with zipfile.ZipFile(path) as archive:
            info = archive.getinfo("payload.bin")
            if info.compress_type != zipfile.ZIP_STORED or info.file_size > path.stat().st_size:
                raise ValueError("unexpected payload")
            payload = work/"payload.bin"
            with archive.open(info) as src, payload.open("xb") as dst:
                shutil.copyfileobj(src, dst, 1024*1024)
        result["verified_metadata"], result["verified_payload"] = payload_signatures(payload, work)
    check(result, december)
    return result


def check(report, december):
    release = DECEMBER if december else NOVEMBER
    if (report.get("bytes"), report.get("zip_sha256")) != (release.size, release.sha256):
        raise ValueError("wrong pinned OTA archive")
    if report.get("ota_spki") != OTA_SPKI:
        raise ValueError("unrecognized OTA key")
    if not all(report.get(k) is True for k in ("verified_zip", "verified_metadata", "verified_payload")):
        raise ValueError("inconsistent OTA signatures")
    expected = {"post-sdk-level": "37", "pre-device": "Asteroids", "ota-type": "AB",
                "post-security-patch-level": release.spl, "post-build-incremental": release.build,
                "post-timestamp": release.timestamp}
    if december:
        expected["pre-build-incremental"] = NOVEMBER.build
    if report.get("metadata") != expected:
        raise ValueError("wrong OTA device, source, release or SDK metadata")
    framework = report.get("framework", {})
    for name, (size, digest) in release.framework.items():
        part = framework.get(name)
        if not part or (part.get("size"), part.get("sha256")) != (size, digest):
            raise ValueError("unexpected OTA target partition: "+name)
        if part.get("has_old_info") is not december or ("old_info" in part) != december:
            raise ValueError("incorrect full or incremental partition: "+name)
        if december:
            old_size, old_digest = NOVEMBER.framework[name]
            if part["old_info"] != {"size": old_size, "sha256": old_digest}:
                raise ValueError("OTA source does not match November: "+name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--december", action="store_true")
    args = parser.parse_args()
    try:
        result = read_ota(args.archive, args.december)
    except Exception as exc:
        print("::error title=OTA signature inspection::"+type(exc).__name__)
        raise
    print("::notice title=Nothing delivery evidence::"+json.dumps(result), flush=True)

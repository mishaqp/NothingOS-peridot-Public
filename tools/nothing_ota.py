"""Cross-check read-only OTA delivery evidence for Nothing OS. Never apply the patch."""
import argparse
import json
from pathlib import Path
import re
import shutil
import tempfile
import zipfile

from tools.compare_ota import inspect
from tools.trust_audit import ota_key, whole_file, payload_signatures

# SHA-256 from the Asteroids_C5.0-261209-1815 logical image manifest.
FRAMEWORK_HASHES = {
    "system": "0a82531958cbec72fd90f007908ff12a44f059ef213edb58e3fc8eba6bb804e8",
    "system_ext": "757479a93c5e5acfb230084b470550e00252b8e44937023230dc4b07cef0f45e",
    "product": "85b819392d6dbe51f3b46941cf2a8cd12a76de75a009f00ee0c4a9637ad0c88c",
}


def summarize(data):
    parts = data["payload"]["partitions"]
    result = {"zip_sha256": data["sha256"], "bytes": data["archive_bytes"],
              "publisher_key_authenticated": False, "flash_allowed": False,
              "firmware_reference_only": True, "metadata": {}}
    for key in ("post-security-patch-level", "post-sdk-level", "post-timestamp", "pre-device",
                "post-build-incremental", "ota-type"):
        value = data["metadata"].get(key, "")
        if re.fullmatch(r"[a-zA-Z0-9._,|+-]{1,120}", value):
            result["metadata"][key] = value
    result["framework"] = {p: parts.get(p) for p in FRAMEWORK_HASHES}
    result["matches_december"] = all(parts.get(p, {}).get("sha256") == sha
                                     for p, sha in FRAMEWORK_HASHES.items())
    return result


def read_ota(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 * 1024**3:
        raise ValueError("unexpected archive")
    with tempfile.TemporaryDirectory(dir=path.parent) as temp:
        work = Path(temp)
        result = summarize(inspect(path))
        result["ota_spki"] = ota_key(path, work)
        result["verified_zip"] = whole_file(path, work)
        with zipfile.ZipFile(path) as archive:
            info = archive.getinfo("payload.bin")
            if info.compress_type != zipfile.ZIP_STORED or info.file_size > path.stat().st_size:
                raise ValueError("unexpected payload")
            payload = work/"payload.bin"
            with archive.open(info) as src, payload.open("xb") as dst:
                shutil.copyfileobj(src, dst, 1024*1024)
        result["verified_metadata"], result["verified_payload"] = payload_signatures(payload, work)
    return result


def check(report, december):
    if not all(report.get(k) is True for k in ("verified_zip", "verified_metadata", "verified_payload")):
        raise ValueError("inconsistent OTA signatures")
    if report["metadata"].get("post-sdk-level") != "37":
        raise ValueError("unexpected SDK")
    if december and not report["matches_december"]:
        raise ValueError("framework hashes differ from the reconstruction")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--december", action="store_true")
    args = parser.parse_args()
    try:
        result = read_ota(args.archive)
    except Exception as exc:
        print("::error title=OTA signature inspection::"+type(exc).__name__)
        raise
    print("::notice title=Nothing delivery evidence::"+json.dumps(result), flush=True)
    check(result, args.december)

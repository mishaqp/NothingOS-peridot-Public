"""Identify signed peridot controls and retain private, verified images only in scratch."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import shutil
import tempfile
import zipfile

from tools import recovery_profile, policy_preflight, policy_sources
from tools.recovery_preflight import inspect_ota
from tools.recovery_storage import DYNAMIC
from tools.resumable_download import download
from tools.trust_audit import inspect_signatures
from tools.vintf_preflight import kernel_metadata

LINEAGE_KEY = "0848ca38cb604887cea216a7f39d7dd62bad20b513cfdeff357ece4e731d6372"


@dataclass(frozen=True)
class Pin:
    url: str
    size: int
    sha: str
    spl: str
    key: str | None = None


SOURCES = {
    "crdroid": Pin("https://downloads.sourceforge.net/project/crdroid/peridot/13.x/crDroidAndroid-17.0-20261108-peridot-v13.1.zip",
                   2795536103, "ca30b3021a3da688c6277eb07460a2a04d4dbf04aa4eb29661a49572c3e2e071",
                   "2026-11-01", "9d937edbed8c00409fa32186cd701aec99e3e3a08a924dfd34a42a4f528c0da2"),
    "lineage": Pin("https://mirrorbits.lineageos.org/full/peridot/20261127/lineage-24.0-20261127-nightly-peridot-signed.zip",
                   2519296207, "316e64bc4f7330d3026eb7fd5f04946c8a5d10a43a9035951f5f5a5a87f0fb93",
                   "2026-11-01", LINEAGE_KEY),
    "pixelos": Pin("https://downloads.sourceforge.net/project/pixelos-releases/seventeen/peridot/PixelOS_peridot-17.0-20261115-0503.zip",
                   3818467039, "b6f0e973828c27029aed59f3691df52c9b09ede9e5365795c619413a013abff5", "2026-11-01"),
    "neoteric": Pin("https://downloads.sourceforge.net/project/yukiverse/neoteric/peridot/Neoteric-OS_peridot-5.0-20261206_120951.zip",
                    3965528226, "2166c75da5b1d970b278cdfb2c1b043ce78ccc62f5291bb0871dc8c3d79ea444",
                    "2026-11-05", "abba23e2d9c3ef7a84132c3986e2f6ee20de77230acd30f15b839d707b23982b"),
}


def notice(title, data):
    print("::notice title="+title+"::"+json.dumps(data, separators=(",", ":")).replace("%", "%25"), flush=True)


def validate(meta, pin):
    if (meta["device"] != "peridot" or meta["sdk"] != "37" or meta["security_patch"] != pin.spl
            or not meta["storage"]["protobuf_checked"] or meta["storage"]["payload_spl"] != pin.spl):
        raise ValueError("unexpected control metadata")
    groups = meta["layout"]["groups"]
    if (len(groups) != 1 or groups[0]["max_size"] != 9122611200 or
            sorted(groups[0]["partitions"]) != sorted(DYNAMIC)):
        raise ValueError("unexpected dynamic group")
    return groups[0]["max_size"]


def source(work, role, archive=None):
    pin = SOURCES[role]
    downloaded = archive is None
    if downloaded:
        archive = work/"source.zip"
        download(pin.url, archive, pin.size, pin.sha)
    if archive.is_symlink() or archive.stat().st_size != pin.size:
        raise ValueError("control file size or type")
    meta = inspect_ota(archive, pin.sha)
    capacity = validate(meta, pin)
    payload = work/"payload.bin"
    with zipfile.ZipFile(archive) as ota, ota.open("payload.bin") as reader, payload.open("xb") as dst:
        shutil.copyfileobj(reader, dst, 1024**2)
    result = inspect_signatures(archive, work, payload, role)
    bound = pin.key is not None and result["ota_spki_sha256"] == pin.key
    notice("Peridot full OTA", {"source": role, "sdk": meta["sdk"], "spl": pin.spl,
           "key": result["ota_spki_sha256"], "pinned_key_match": bound, "signed": result["self_consistent"],
           "avb": result["avb"].get("avbtool_status"), "errors": result["errors"], "flash_allowed": False})
    if not result["self_consistent"] or (pin.key and not bound):
        raise ValueError("failed signature check or unexpected signer")
    payload.unlink()
    if downloaded:
        archive.unlink()
    for part in DYNAMIC | {"boot", "recovery", "vendor_boot"}:
        if not (work/(part+".img")).is_file():
            raise ValueError("incomplete verified images")
    version, _ = kernel_metadata(work/"boot.img")
    notice("Peridot recovery", recovery_profile.inspect(work, result))
    notice("Peridot kernel and policy", {"kernel": version, "control": policy_sources.inspect(work),
           "group_remaining_before_framework": capacity-sum((work/(p+".img")).stat().st_size
                for p in DYNAMIC - set(policy_preflight.FRAMEWORK))})
    return meta


def prepare_control(work):
    base = work/"control"
    for part in policy_preflight.FRAMEWORK + policy_preflight.HARDWARE:
        policy_preflight.collect(work/(part+".img"), part, base)
    result = policy_preflight.compile_policy(base, base, work, work/"control.json")
    policy_preflight.report_status(result, "control")
    if result["status"] != "compiled":
        raise ValueError("failed control policy compilation")
    return base


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=SOURCES)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        try:
            source(Path(d), args.role, args.archive)
            prepare_control(Path(d))
        except Exception as exc:
            if isinstance(exc, ValueError):
                reason = str(exc).split(" for ")[0]
                import re
                if re.fullmatch(r"[a-zA-Z0-9 _-]{1,75}", reason):
                    notice("Stopped before integration", {"category": reason})
            raise

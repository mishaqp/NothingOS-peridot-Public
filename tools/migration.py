"""Compare offline rollback floors. This does not read or write a phone or authorize an OTA."""
import argparse
from dataclasses import dataclass
from datetime import date
import hashlib
import json
from pathlib import Path
import struct

from tools.candidate_trust import CHAIN
from tools.compare_ota import digest
from tools.trust_audit import vbmeta


@dataclass(frozen=True)
class Reference:
    spl: str
    timestamp: int
    chain_index: int
    # Canonical SHA-256 of four partition digests from a verified full OTA.
    pin: str


REFERENCES = {
    "crdroid-20261108": Reference("2026-11-01", 1794105603, 1793491200,
        "d9daae11910c53581c7204e5e705c6d26f675fe0dd068ee5fab7a32e697d585b"),
    "neoteric-120951": Reference("2026-11-05", 1796558933, 1793836800,
        "fa61d51eb5f3a3455b1f60ad7003e4f900e55978ec3d54c92299654e8b95feda"),
}
LOCATIONS = {"vbmeta": 0, **CHAIN}


def indices(images):
    if set(images) != set(LOCATIONS):
        raise ValueError("incomplete peridot rollback chain")
    chain = images["vbmeta"].get("chain")
    if chain != {name: {"rollback_location": slot, "flags": 0} for name, slot in CHAIN.items()}:
        raise ValueError("unrecognized peridot rollback locations")
    result = {}
    for part, image in images.items():
        value = image.get("rollback_index")
        if (type(value) is not int or not 0 <= value < 2**64 or image.get("rollback_location") != 0
                or part in CHAIN and image.get("chain")):
            raise ValueError("invalid peridot rollback index")
        result[part] = value
    return result


def compare(reference, spl, timestamp, images):
    """Call only after verification of payload metadata and the AVB chain."""
    profile = REFERENCES[reference]
    if type(timestamp) is not int or not 0 < timestamp < 2**63 or not isinstance(spl, str):
        raise ValueError("invalid release metadata")
    patch = date.fromisoformat(spl)
    if patch.isoformat() != spl:
        raise ValueError("noncanonical security patch level")
    observed = indices(images)
    older = [part for part in CHAIN if observed[part] < profile.chain_index]
    findings = ["rollback_index_"+part for part in older]
    if patch < date.fromisoformat(profile.spl):
        findings.append("security_patch")
    if timestamp < profile.timestamp:
        findings.append("payload_timestamp")
    return {"reference": reference, "below_reference": sorted(findings), "indices": observed,
            "installed_release_verified": False, "hardware_counters_verified": False, "flash_allowed": False}


def candidate_check(reference, ota, report):
    storage = ota["storage"]
    if (ota["device"] != "peridot" or ota["sdk"] != "37" or not storage["protobuf_checked"]
            or ota["security_patch"] != storage["payload_spl"] or not report["self_consistent"]):
        raise ValueError("unverified migration inputs")
    result = compare(reference, ota["security_patch"], storage["max_timestamp"], report["avb"]["images"])
    if result["below_reference"]:
        raise ValueError("rollback below migration reference: "+", ".join(result["below_reference"]))
    return result


def pinned_images(root, name):
    """Read back controls only. Never infer trust from arbitrary local headers."""
    paths = {part: root/(part+".img") for part in LOCATIONS}
    if any(path.is_symlink() or not path.is_file() for path in paths.values()):
        raise ValueError("missing migration reference images")
    table = {p: digest(path) for p, path in paths.items()}
    encoded = json.dumps(table, sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(encoded).hexdigest() != REFERENCES[name].pin:
        raise ValueError("unrecognized migration reference images")
    images = {}
    for part, path in paths.items():
        with path.open("rb") as stream:
            if part in ("boot", "recovery"):
                stream.seek(-64, 2)
                end = stream.tell()
                magic, major, _, original, start, size = struct.unpack(">4sIIQQQ28x", stream.read(64))
                if (magic != b"AVBf" or major != 1 or original > start or start + size > end
                        or not 256 <= size <= 65536):
                    raise ValueError("invalid signed footer")
                stream.seek(start)
            images[part], _, _ = vbmeta(stream.read(65536))
    actual = indices(images)
    if actual["vbmeta"] != 0 or any(actual[p] != REFERENCES[name].chain_index for p in CHAIN):
        raise ValueError("unrecognized rollback floor")
    return images


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crdroid", type=Path)
    parser.add_argument("neoteric", type=Path)
    args = parser.parse_args()
    pinned_images(args.neoteric, "neoteric-120951")
    base = pinned_images(args.crdroid, "crdroid-20261108")
    meta = REFERENCES["crdroid-20261108"]
    result = compare("neoteric-120951", meta.spl, meta.timestamp, base)
    print(json.dumps(result, sort_keys=True))

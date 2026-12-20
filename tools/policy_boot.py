"""Android 17 split policy cache checks for the pinned peridot + Asteroids inputs."""
import hashlib
from pathlib import Path
import re
import shutil
import tempfile

from tools.interface_research import Reader
from tools.policy_labels import audit
from tools.policy_preflight import read_policy

NAMES = {"system": "plat", "system_ext": "system_ext", "product": "product"}
VERSION = "202604"
CACHE = "precompiled_sepolicy"


def fingerprint(tree, part):
    # AOSP system/sepolicy Android.bp: exact ordered concatenation, without delimiter.
    role = NAMES[part]
    cil = tree/part/(role+"_sepolicy.cil")
    mapping = tree/part/"mapping"/(VERSION+".cil")
    return hashlib.sha256(cil.read_bytes()+mapping.read_bytes()).hexdigest().encode()+b"\n"


def marker(data):
    if not data or not re.fullmatch(rb"[0-9a-f]{64}\n", data):
        raise ValueError("missing or noncanonical policy digest")
    return data


def filename(part):
    return NAMES[part]+"_sepolicy_and_mapping.sha256"


def originals(work, control, donor):
    # init selects odm before vendor. Require the exact topology of this reference.
    odm = Reader(work/"source/odm.img")
    vendor = Reader(work/"source/vendor.img")
    directory = "/etc/selinux/"
    if (CACHE not in (odm.list(directory.rstrip("/")) or [])
            or CACHE in (vendor.list(directory.rstrip("/")) or [])):
        raise ValueError("unexpected precompiled policy location")
    cache = {p: marker(odm.read(directory+CACHE+"."+filename(p))) for p in NAMES}
    mismatches = {}
    for role, tree in (("source", control), ("asteroids", donor)):
        mismatches[role] = []
        for part in NAMES:
            reader = Reader(work/role/(part+".img"))
            prefix = "/system" if part == "system" else ""
            actual = marker(reader.read(prefix+directory+filename(part)))
            if fingerprint(tree, part) != actual:
                raise ValueError("policy inputs disagree with partition digest")
            if actual != cache[part]:
                mismatches[role].append(part)
    if mismatches["source"] or set(mismatches["asteroids"]) != set(NAMES):
        raise ValueError("unreviewed precompiled policy match")
    with tempfile.TemporaryDirectory(dir=work) as directory:
        image = Path(directory)/CACHE
        read_policy(odm, "/etc/selinux/"+CACHE, image)
        baseline = audit(control, control, image)
        mixed = audit(donor, control, image)
    if (baseline["permissive"] != 9 or baseline["invalid"] or mixed["permissive"] != 9
            or not mixed["invalid"] or mixed["passed"]):
        raise ValueError("unexpected original policy diagnostics")
    return {"mismatched_markers": mismatches, "original_permissive": baseline["permissive"],
            "invalid_hybrid_contexts_on_original": mixed["invalid"], "reuse_original": False}


def rehearse(replay, compiled, expected, output):
    """Check independent framework/ODM marker readback and the actual replayed binary.

    output belongs to the caller's ephemeral workspace. Never write into a partition.
    """
    if not expected["labels"].get("passed"):
        raise ValueError("strict compile required before cache rehearsal")
    directory = output/"odm/etc/selinux"
    directory.mkdir(parents=True)
    target = directory/CACHE
    shutil.copyfile(compiled, target)
    for part in NAMES:
        entry = output/part/"etc/selinux"/filename(part)
        entry.parent.mkdir(parents=True)
        reference = directory/(CACHE+"."+entry.name)
        checksum = fingerprint(replay, part)
        entry.write_bytes(checksum)
        reference.write_bytes(checksum)
    return readback(replay, expected, output)


def readback(replay, expected, output):
    directory = output/"odm/etc/selinux"
    for part in NAMES:
        entry = output/part/"etc/selinux"/filename(part)
        reference = directory/(CACHE+"."+entry.name)
        if not marker(entry.read_bytes()) == marker(reference.read_bytes()) == fingerprint(replay, part):
            raise ValueError("inconsistent policy cache markers")
    target = directory/CACHE
    if hashlib.sha256(target.read_bytes()).hexdigest() != expected["binary_sha256"]:
        raise ValueError("policy cache binary mismatch")
    labels = audit(replay, replay, target)
    if labels != expected["labels"] or not labels["passed"]:
        raise ValueError("staged policy rejected")
    return {"matched_markers": len(NAMES), "contexts": labels["contexts"], "permissive": labels["permissive"],
            "policy_rebuild_required": True, "device_loaded": False, "flash_allowed": False}

"""Reject candidate layouts weaker than the signed peridot reference. Never approve flashing."""
from pathlib import Path
import shutil
import tempfile
import zipfile

from tools.trust_audit import inspect_signatures

# From control 50550717397. Flags from the control are explicitly unacceptable.
CHAIN = {"boot": 3, "recovery": 1, "vbmeta_system": 2}
MIN_INDEX = 1793491200
TREES = {"vbmeta": {"vendor", "vendor_dlkm", "odm"},
         "vbmeta_system": {"system", "system_ext", "system_dlkm", "product"}}
HASHES = {"vbmeta": {"dtbo", "init_boot", "vendor_boot"}, "boot": {"boot"}, "recovery": {"recovery"}}


def blockers(report):
    """Minimum offline checks. The handset's actual rollback floors may be higher."""
    issues = set()
    for field in ("whole_file_verified", "payload_metadata_verified", "payload_verified"):
        if report.get(field) is not True:
            issues.add(field+"_required")
    avb = report.get("avb", {})
    if not (avb.get("avbtool_verified") and avb.get("chain_keys_match")):
        issues.add("avb_verification_incomplete")
    images = avb.get("images", {})
    if set(images) != {"vbmeta", *CHAIN}:
        issues.add("unexpected_chain")
    chains = images.get("vbmeta", {}).get("chain", {})
    if chains != {part: {"rollback_location": slot, "flags": 0} for part, slot in CHAIN.items()}:
        issues.add("chain_slot_or_flags")
    for name, image in images.items():
        if image.get("flags") != 0:
            issues.add("nonzero_flags_"+name)
        if name in CHAIN and image.get("rollback_index", -1) < MIN_INDEX:
            issues.add("rollback_below_control_"+name)
        if image.get("rollback_location") != 0 or (name in CHAIN and image.get("chain")):
            issues.add("unexpected_chain")
        for kind, layout in (("hash", HASHES), ("hashtree", TREES)):
            expected = layout.get(name, set())
            if sorted(image.get(kind, [])) != sorted(expected):
                issues.add("descriptor_coverage_"+name)
            for part in expected:
                if image.get("digest_algorithms", {}).get(part) not in ("sha256", "sha512"):
                    issues.add("invalid_digest_"+part)
    return sorted(issues)


def verify_ota_signatures(archive, expected_size):
    """The caller has already checked the full archive digest and container."""
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        payload = work/"payload.bin"
        with zipfile.ZipFile(archive) as ota:
            if ota.getinfo("payload.bin").file_size != expected_size:
                raise ValueError("candidate payload changed")
            with ota.open("payload.bin") as src, payload.open("xb") as dst:
                shutil.copyfileobj(src, dst, 1024**2)
        report = inspect_signatures(archive, work, payload, "private_candidate")
    failed = blockers(report)
    if failed:
        raise ValueError("candidate trust checks failed: "+", ".join(failed))
    return report

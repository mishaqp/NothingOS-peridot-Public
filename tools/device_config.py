"""Prepare peridot build inputs from private inventories. No images or package changes."""
import re
from pathlib import Path

# Only public configuration names. Never import signing, build identity, SPL,
# fingerprint, SKU selection, debugging or attestation settings.
PROFILES = {"bluetooth.profile."+p+".enabled" for p in (
    "bap.broadcast.assist", "bap.broadcast.source", "bap.unicast.client", "ccp.server",
    "csip.set_coordinator", "hap.client", "hid.device", "mcp.server", "vcp.controller")}
NFC = "com.android.nfc_extras"
LPA = "com.qualcomm.qti.lpa.uimlpalibrary"


def plan(base, donor, *, source="marble"):
    """Only derive values observed on the control. Do not copy any library."""
    if base["vendor"]["props"].get("ro.product.vendor.device") != "peridot":
        raise ValueError("device config requires peridot")
    if source == "asteroids":
        from tools.nothing_ota import FRAMEWORK_HASHES
        if {p: d.get("verified_sha256") for p, d in donor.items()} != FRAMEWORK_HASHES:
            raise ValueError("unverified Asteroids framework")
        for part in ("system", "product"):
            props = donor[part]["props"]
            if (props.get("ro.build.version.sdk"), props.get("ro.build.version.incremental"),
                    props.get("ro.build.version.security_patch")) != ("37", "2612091815", "2026-12-01"):
                raise ValueError("unexpected Asteroids build")
    elif source != "marble" or donor["system"]["props"].get("ro.product.mod_device") != "marble_global":
        raise ValueError("unexpected donor")
    desired = {}
    base_product = base["product"]["props"]
    if base_product.get("ro.control_privapp_permissions") != "enforce":
        raise ValueError("control does not explicitly enforce privileged permissions")
    for key in sorted(PROFILES):
        if base_product.get(key) != "false":
            raise ValueError("peridot Bluetooth profile changed")
        if donor["product"]["props"].get(key) != "false":
            desired[key] = "false"
    desired["ro.control_privapp_permissions"] = "enforce"
    vendor = base["vendor"]["props"]
    if (vendor.get("vendor.media.target_variant") != "_cliffs_v0" or
            vendor.get("ro.media.xml_variant.profiles") != "_cliffs_v0" or
            base["system"]["props"].get("ro.media.xml_variant.profiles") != "_cliffs_v0"):
        raise ValueError("unverified media profile")
    properties = {"system": {"ro.media.xml_variant.profiles": "_cliffs_v0"}, "product": desired}
    if source == "asteroids":
        from tools.init_pair import media_override
        properties["system"].update(media_override(base, donor))
    mixed = {**donor, "vendor": base["vendor"], "odm": base["odm"]}
    observed = {path for record in mixed.values() for path in record["files"]}
    proposals = {}
    for library in (NFC, LPA):
        references = {p: d["libraries"][library] for p, d in mixed.items() if library in d["libraries"]}
        if None in references.values() or len(set(references.values())) != 1:
            proposals[library] = {"status": "missing_or_ambiguous_declaration"}
            continue
        path = next(iter(references.values()))
        match = re.fullmatch(r"/(system|system_ext|product)/framework/([A-Za-z0-9._+-]+\.jar)", path)
        if not match:
            proposals[library] = {"status": "non_framework_path"}
            continue
        owner, jar = match.groups()
        record = {"declarations": sorted(references), "path": path}
        if path in observed:
            record["status"] = "file_listed"
        elif {d["libraries"][library] for d in base.values() if library in d["libraries"]} != {path}:
            record["status"] = "no_matching_control_declaration"
        elif "framework/"+jar not in base[owner]["archives"]:
            record["status"] = "no_parsed_control_provider"
        elif base[owner]["archives"]["framework/"+jar].get("dex", -1) < 0:
            record["status"] = "control_dex_scan_failed"
        elif base[owner]["archives"]["framework/"+jar]["dex"] == 0:
            record["status"] = "control_jar_without_dex"
        else:
            record["status"] = "control_provider_requires_source_review"
        proposals[library] = record
    return {"properties": properties, "java_libraries": proposals, "flash_allowed": False}


def stage_properties(config, output):
    """Emit per-partition replacement entries, never append duplicates to build.prop."""
    output = Path(output)
    if output.exists() or output.is_symlink() or output.resolve().is_relative_to(Path(__file__).resolve().parents[1]):
        raise ValueError("choose a fresh private destination outside the checkout")
    output.mkdir(mode=0o700)
    for part in ("system", "product"):
        entries = config["properties"][part]
        with (output/(part+".prop")).open("x") as f:
            for key, value in sorted(entries.items()):
                f.write(f"{key}={value}\n")

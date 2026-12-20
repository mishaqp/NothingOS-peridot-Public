"""Private compatibility rehearsal for one target and the signed December Asteroids framework."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

from tools import abi_audit, asteroids, framework_audit, pair_policy, peridot_source, policy_preflight as policy
from tools import asteroids_props, init_pair, java_providers, recovery_budget, vintf_inputs
from tools.compare_ota import digest
from tools.interface_research import Reader
from tools.nothing_ota import FRAMEWORK_HASHES
from tools.peridot_source import notice
from tools.postinstall import configuration
from tools.recovery_storage import DYNAMIC, inspect_fstab, vendor_fstab

# Complete AVB input set from the signed crDroid 20261108 payload. This pin
# protects the experiment inputs, not the disabled AVB flags in the reference.
CONTROL_PARTS = DYNAMIC | {"boot", "dtbo", "init_boot", "vendor_boot", "recovery", "vbmeta", "vbmeta_system"}
CONTROL_SET = "7bb01e2992fb2b2f39cbf19d488860b47361aac996b53a3691cc8fd9abb46ebc"


def verify_control(base):
    observed = {}
    if base.is_symlink() or not base.is_dir():
        raise ValueError("invalid peridot input directory")
    for part in sorted(CONTROL_PARTS):
        image = base/(part+".img")
        if image.is_symlink() or not image.is_file():
            raise ValueError("missing peridot control image")
        observed[part] = (image.stat().st_size, digest(image))
    data = json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(data).hexdigest() != CONTROL_SET:
        raise ValueError("unapproved hardware or mixed peridot inputs")


def totals(base, images, limit):
    originals = sum((base/(part+".img")).stat().st_size for part in DYNAMIC - set(policy.FRAMEWORK))
    added = sum((images/(part+".img")).stat().st_size for part in policy.FRAMEWORK)
    margin = limit - originals - added
    if margin <= 0:
        raise ValueError("peridot dynamic group full")
    return {"limit": limit, "retained": originals, "framework": added,
            "margin_before_snapshots": margin, "cow_checked": False, "flash_allowed": False}


def stage(work, role):
    if role != "crdroid":
        raise ValueError("comparison-only control, use tools.peridot_source")
    work.mkdir(mode=0o700)
    base = work/"source"
    base.mkdir()
    meta = peridot_source.source(base, role)
    verify_control(base)
    peridot_source.prepare_control(base)
    images = work/"asteroids"
    with tempfile.TemporaryDirectory(dir=work) as volumes:
        asteroids.stage(Path(volumes), images, fetch=True)
    limit = meta["layout"]["groups"][0]["max_size"]
    notice("Asteroids partition fit", totals(base, images, limit))
    (work/"postinstall.json").write_text(json.dumps(meta["storage"]["postinstall"]))


def postinstall(work):
    base, images = images_for(work)
    actions = json.loads((work/"postinstall.json").read_text())
    if actions != {p: {"filesystem": "ext4", "optional": True} for p in ("system", "vendor")}:
        raise ValueError("changed reference postinstall actions")
    mounts = inspect_fstab(vendor_fstab(base/"vendor.img"))["logical"]
    text = configuration(actions, mounts,
                         {"system": Reader(images/"system.img"), "vendor": Reader(base/"vendor.img")})
    (work/"postinstall_config.txt").write_text(text)
    notice("Postinstall on Asteroids", text.splitlines())
    notice("Recovery snapshot model", recovery_budget.inspect(base, images))


def images_for(work):
    images = work/"asteroids"
    verify_control(work/"source")
    if images.is_symlink() or not images.is_dir():
        raise ValueError("invalid Asteroids input directory")
    for part, sha in FRAMEWORK_HASHES.items():
        path = images/(part+".img")
        if path.is_symlink() or not path.is_file() or path.stat().st_size != asteroids.SIZES[part] or digest(path) != sha:
            raise ValueError("unexpected Asteroids partition")
    return work/"source", images


def stage_vintf(work):
    base, images = images_for(work)
    inputs = work/"vintf"
    inputs.mkdir()
    (inputs/"base").mkdir()
    (inputs/"donor").mkdir()
    for part in policy.FRAMEWORK + policy.HARDWARE:
        vintf_inputs.stage_partition(base/(part+".img"), part, inputs/"base", True)
    shutil.copyfile(base/"boot.img", inputs/"base"/"boot.img")
    for part in policy.FRAMEWORK:
        vintf_inputs.stage_partition(images/(part+".img"), part, inputs/"donor", True)


def strict(work):
    base, images = images_for(work)
    donor = work/"policy"
    for part in policy.FRAMEWORK:
        policy.collect(images/(part+".img"), part, donor)
    # Recollect from the verified images rather than trusting earlier scratch CIL.
    with tempfile.TemporaryDirectory(dir=work) as fresh:
        control = Path(fresh)/"control"
        for part in policy.FRAMEWORK + policy.HARDWARE:
            policy.collect(base/(part+".img"), part, control)
        result = pair_policy.build(work, control, donor)
    notice("Strict policy on December donor", result)
    if not result.get("replayed"):
        raise ValueError("strict replay incomplete")


def java_inputs(images, mixed, directory):
    """Stage only proven path normalizations and check a second pass without changing any APK."""
    plan = json.loads((directory/"java-paths.json").read_text())
    paths = {(item["partition"], item["source"]) for items in plan["changes"].values() for item in items}
    for part, relative in sorted(paths):
        if part not in policy.FRAMEWORK or not java_providers.SOURCE.fullmatch(relative):
            raise ValueError("unexpected Java configuration path")
        reader = Reader(images/(part+".img"))
        prefix = next((p for p in (("/system", "") if part == "system" else ("", "/"+part))
                       if reader.list(p+"/etc")), None)
        if prefix is None:
            raise ValueError("missing framework root")
        raw = reader.read(prefix+"/"+relative)
        updated = java_providers.rewrite(raw, relative, part, mixed)
        if raw == updated:
            raise ValueError("missing planned Java change")
        target = directory/"xml"/part/relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as dst:
            dst.write(updated)
        data = target.read_bytes()
        entries = [e for e in mixed[part]["java"] if e["source"] != relative]
        entries.extend(java_providers.collect(data, relative))
        mixed = {**mixed, part: {**mixed[part], "java": entries}}
        if data != updated:
            raise ValueError("Java normalization readback differs")
    # rewrite deliberately rejects a no-op. Check the postcondition on the complete tree.
    remaining = java_providers.resolve(mixed, mixed)
    if any(remaining[name]["status"] != "single" or remaining[name]["replacements"]
           for name in plan["changes"]):
        raise ValueError("Java normalization did not stabilize")
    return len(paths)


def framework(work):
    base, images = images_for(work)
    control = {p: framework_audit.scan(base/(p+".img"), p, work) for p in policy.FRAMEWORK + policy.HARDWARE}
    donor = {}
    for p, sha in FRAMEWORK_HASHES.items():
        donor[p] = framework_audit.scan(images/(p+".img"), p, work)
        donor[p]["verified_sha256"] = sha
    config = framework_audit.compare(control, donor, work/"properties", source="asteroids")
    mixed = {**donor, **{part: control[part] for part in policy.HARDWARE}}
    count = java_inputs(images, mixed, work/"java-plan")
    media = config["properties"]["system"].get(init_pair.MEDIA)
    notice("Private build inputs", {"normalized_xml": count, "media_64": media == "true",
           "retain_nfc_module": (work/"java-plan/peridot-nfc.mk").is_file(), "flash_allowed": False})
    if any(record["failed"] for record in [*control.values(), *donor.values()]):
        raise ValueError("incomplete framework inventory")
    if media != "true" or count != 2 or not (work/"java-plan/peridot-nfc.mk").is_file():
        raise ValueError("peridot Java or media inputs require review")
    notice("Verified private property readback",
           asteroids_props.stage(images, config, work/"property-inputs"))


def abi(work):
    base, images = images_for(work)
    stats = Counter()
    hardware = {p: base/(p+".img") for p in policy.HARDWARE}
    consumers, retained = abi_audit.hardware(hardware, work, stats)
    wanted = abi_audit.requirements(consumers)
    def providers(path):
        index = {}
        counts = Counter()
        for part in policy.FRAMEWORK:
            for _, elf, apex in abi_audit.providers(path/(part+".img"), part, set(wanted), work, counts):
                abi_audit.record(index, elf, apex, wanted)
        if not index:
            raise ValueError("no exports found")
        return index
    report = abi_audit.compare(consumers, retained, providers(base), providers(images))
    notice("Asteroids native ABI", report)
    if not report["counts"].get("framework_matches") or report["counts"].get("candidate_losses"):
        raise ValueError("native ABI requires investigation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    checks = {"postinstall": postinstall, "policy": strict, "vintf": stage_vintf, "framework": framework, "abi": abi}
    parser.add_argument("task", choices=["stage", *checks])
    parser.add_argument("work", type=Path)
    parser.add_argument("--source", choices=["crdroid"])
    args = parser.parse_args()
    if args.work.is_symlink() or args.work.resolve().is_relative_to(Path(__file__).resolve().parents[1]):
        parser.error("use private work outside checkout")
    if args.task == "stage":
        if not args.source:
            parser.error("--source required")
        stage(args.work, args.source)
    else:
        checks[args.task](args.work)

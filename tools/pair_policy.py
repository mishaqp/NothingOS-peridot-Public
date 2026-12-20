"""Private Android 17 policy build rehearsal. Never modifies firmware or approves a release."""
from collections import Counter
import hashlib
from pathlib import Path
import shutil
import tempfile

from tools import policy_boot, policy_preflight as policy
from tools.genfs_adaptation import reconcile
from tools.policy_conflicts import REVIEWED, deny_fragment
from tools.policy_sources import DECL, PUBLIC


def tighten(tree):
    """Apply the exact same name set as the source-side TE fix, or require a strict input."""
    paths, *_ = policy.select_inputs(tree, tree)
    observed = {}
    replacements = {}
    for path in paths:
        part = path.relative_to(tree).parts[0]
        if path.is_symlink() or path.stat().st_nlink != 1 or not path.resolve().is_relative_to(tree.resolve()):
            raise ValueError("private policy copy required")
        lines = path.read_bytes().splitlines(keepends=True)
        for i, line in enumerate(lines):
            match = DECL.fullmatch(line)
            if match:
                domain = match[1].decode("ascii")
                observed.setdefault(part, Counter())[domain] += 1
                lines[i] = b"\n"
                replacements[path] = lines
    expected = {p: Counter(names) for p, names in PUBLIC.items()}
    if observed and observed != expected:
        raise ValueError("unreviewed permissive set")
    for path, lines in replacements.items():
        path.write_bytes(b"".join(lines))
    return {p: len(names) for p, names in observed.items()}


def build(work, control, donor):
    """Separate control, stricter control and combined build. No output partition."""
    report = {"flash_allowed": False, "runtime_verified": False, "hardware_image_created": False}
    report["original_cache"] = policy_boot.originals(work, control, donor)
    with tempfile.TemporaryDirectory(dir=work) as directory:
        scratch = Path(directory)
        base = scratch/"target"
        shutil.copytree(control, base)
        report["strict_control_delta"] = tighten(base)
        result = policy.compile_policy(base, base, work, scratch/"control.json")
        report["strict_control"] = result.get("labels", {})
        if not report["strict_control"].get("passed"):
            raise ValueError("strict baseline failed")
        tree = scratch/"framework"
        shutil.copytree(donor, tree)
        # Keep hardware policy as the control unless an exactly reviewed TE change is needed.
        report["hardware_policy_rebuild_required"] = bool(set(report["strict_control_delta"]) & set(policy.HARDWARE))
        conflicts = {}
        trial = policy.compile_policy(tree, base, work, scratch/"trial.json", conflicts=conflicts)
        report["strict_input_status"] = trial["status"]
        if "problems processing genfscon rules" in trial.get("context", {}).get("phases", []):
            counts = reconcile(tree, base)
            if set(counts) != {"sysfs"} or counts["sysfs"] > 2:
                raise ValueError("unreviewed filesystem label collisions")
            report["preserved_device_labels"] = counts
            conflicts = {}
            trial = policy.compile_policy(tree, base, work, scratch/"labels.json", conflicts=conflicts)
        if trial["status"] == "compile_failed" and conflicts:
            pairs = {(obj, cls) for _, _, obj, cls in conflicts}
            if not pairs <= REVIEWED - {("vendor_hal_camerapostproc_xiaomi_hwservice", "hwservice_manager")}:
                raise ValueError("unreviewed permission targets")
            report["deny_groups"] = len(conflicts)
            with (tree/"system/plat_sepolicy.cil").open("a") as out:
                out.write(deny_fragment(conflicts))
            trial = policy.compile_policy(tree, base, work, scratch/"adapted.json")
        report.update(status=trial["status"], labels=trial.get("labels", {}))
        if not report["labels"].get("passed"):
            context = trial.get("context", {})
            report["failure"] = {key: context.get(key) for key in ("phases", "locations", "restriction_review")}
            report["assertion_pairs"] = context.get("assertion_summary", {}).get("pairs", {})
            return report
        # Independently reassemble from the unchanged control + donor and only the changed CILs.
        overlay = scratch/"delta"
        replay = scratch/"replay"
        overlay.mkdir()
        replay.mkdir()
        changed = {}
        for part in policy.FRAMEWORK + policy.HARDWARE:
            original = control if part in policy.HARDWARE else donor
            adapted = base if part in policy.HARDWARE else tree
            shutil.copytree(original/part, replay/part)
            for path in (adapted/part).rglob("*.cil"):
                name = path.relative_to(adapted)
                data = path.read_bytes()
                if data == (original/name).read_bytes():
                    continue
                target = overlay/name
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes(data)
                shutil.copyfile(target, replay/name)
                changed[str(name)] = hashlib.sha256(data).hexdigest()
        def verify_cache(compiled):
            report["cache_readback"] = policy_boot.rehearse(replay, compiled, trial, scratch/"cache")
        rebuilt = policy.compile_policy(replay, replay, work, scratch/"replay.json",
                                        on_strict_compile=verify_cache)
        if (rebuilt["status"] != "compiled" or rebuilt.get("labels") != report["labels"]
                or rebuilt["inputs"] != trial["inputs"] or rebuilt.get("binary_sha256") != trial["binary_sha256"]):
            raise ValueError("policy replay failed")
        if "cache_readback" not in report:
            raise ValueError("missing verified cache")
        report.update(replayed=True, input_delta=changed, binary_sha256=trial["binary_sha256"])
    return report

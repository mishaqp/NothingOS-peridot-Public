"""Diagnose split-policy link errors and test intact framework partition combinations."""
import argparse
from collections import Counter
import itertools
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile

from tools.genfs_adaptation import reconcile
from tools.policy_conflicts import deny_fragment, REVIEWED
from tools.policy_preflight import FRAMEWORK, HARDWARE, compile_policy, report_status, select_inputs

# These patterns cover flat, generated CIL. Only secilc can decide validity.
IDENT = r"[A-Za-z_][A-Za-z0-9_]{0,127}"
DECL = re.compile(rf"\s*\((type|typeattribute|typealias)\s+({IDENT})\s*\)")
AV = re.compile(rf"\s*\((?:allow|auditallow|dontaudit|neverallow|allowx|neverallowx)\s+({IDENT})\s+({IDENT})\s")
PSEUDO = {"self", "notself", "other"}


def inventory(files):
    declared, refs = {}, Counter()
    for path in files:
        with path.open(encoding="utf-8") as source:
            for line in source:
                decl = DECL.match(line)
                if decl:
                    declared[decl[2]] = decl[1]
                rule = AV.match(line)
                if rule:
                    refs.update(rule.groups())
    return declared, refs


def missing_types(base, donor):
    """Report only unresolved access-vector identifiers, never rules or permissions."""
    hybrid, *_ = select_inputs(donor, base)
    control, *_ = select_inputs(base, base)
    declared, refs = inventory(hybrid)
    original, _ = inventory(control)
    extras = sorted(p for p in donor.glob("*/*.cil") if p not in hybrid)
    extra_decls = {str(p.relative_to(donor)): inventory([p])[0] for p in extras}
    missing = refs.keys() - declared.keys() - PSEUDO
    providers = {}
    for symbol in sorted(missing):
        sources = [name for name, defs in extra_decls.items() if symbol in defs]
        if symbol in original:
            sources.append("control:" + original[symbol])
        providers[symbol] = sources
    return {"missing_av_types": len(missing), "first_missing": dict(list(providers.items())[:32]),
            "unselected_framework_files": sorted(extra_decls)[:32]}


def trial(base, donor, work, selection):
    """Test intact partition policy trees. Hardware inputs always come from base."""
    with tempfile.TemporaryDirectory(dir=work) as temp:
        root = Path(temp)
        for part in FRAMEWORK:
            src = donor if part in selection else base
            (root/part).symlink_to((src/part).resolve(), target_is_directory=True)
        output = root/"result.json"
        compile_policy(root, base, work, output)
        return json.loads(output.read_text())["status"]


CAMERA = "vendor_hal_camerapostproc_xiaomi_hwservice"
CAMERA_FRAGMENT = Path(__file__).resolve().parents[1]/"policy/peridot_camera_compat.cil"


def camera_check(base, donor, report):
    if report["missing_av_types"] != 1 or report["first_missing"] != {CAMERA: []}:
        return "unexpected_reference_set"
    contexts = [p for root, parts in ((base, HARDWARE), (donor, FRAMEWORK))
                for part in parts for p in (root/part).glob("*service_contexts")]
    for required in (base/"vendor/vendor_hwservice_contexts", donor/"system/plat_hwservice_contexts"):
        if required not in contexts or not required.stat().st_size:
            return "missing_hwservice_contexts"
    if any(CAMERA.encode() in p.read_bytes() for p in contexts):
        return "existing_service_binding"
    # Accept only references to a lookup of the unregistered service.
    lookup = re.compile(r"\s*\(allow\s+" + IDENT + r"\s+" + CAMERA +
                        r"\s+\(hwservice_manager\s+\(find\)\)\)\s*")
    occurrences = 0
    inputs, *_ = select_inputs(donor, base)
    for path in inputs:
        with path.open() as source:
            for line in source:
                if CAMERA in line:
                    if path != donor/"system/plat_sepolicy.cil" or not lookup.fullmatch(line):
                        return "unexpected_camera_use"
                    occurrences += 1
    return "unbound_lookup" if occurrences else "no_lookup"


def stage_changes(tree, donor, destination):
    """Materialize changed framework inputs only, outside the checkout. Never build an image."""
    checkout = Path(__file__).resolve().parents[1]
    if destination.resolve().is_relative_to(checkout) or destination.exists() or destination.is_symlink():
        raise ValueError("private output must be a new directory outside the checkout")
    matrix = Path("system/etc/vintf/compatibility_matrix.peridot.xml")
    files = {matrix: checkout/"port"/matrix}
    for part in FRAMEWORK:
        for path in (tree/part).rglob("*.cil"):
            relative = path.relative_to(tree/part)
            if path.read_bytes() != (donor/part/relative).read_bytes():
                files[Path(part)/"etc/selinux"/relative] = path
    if len(files) == 1:
        raise ValueError("expected at least one adapted CIL file")
    digests = {}
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        private = Path(temp)/"overlay"
        private.mkdir(mode=0o700)
        for relative, src in files.items():
            dest = private/relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            data = src.read_bytes()
            dest.write_bytes(data)
            digests[str(relative)] = hashlib.sha256(data).hexdigest()
        private.rename(destination)
    return digests


PERMISSIVE = re.compile(rb"\s*\(typepermissive\s+[A-Za-z_][A-Za-z0-9_.-]*\)\s*")


def enforce_copy(tree, target, private):
    """Remove only explicit permissive declarations in disposable source copies.

    Never write hardware inputs back. A trial requiring changes to vendor/odm
    cannot produce a framework overlay for unchanged hardware partitions.
    """
    shutil.copytree(target, private)
    paths, *_ = select_inputs(tree, private)
    counts = Counter()
    for path in paths:
        root = private if path.is_relative_to(private) else tree
        if not path.resolve().is_relative_to(root.resolve()) or path.stat().st_nlink != 1:
            raise ValueError("expected independent source copy")
        lines = path.read_bytes().splitlines(keepends=True)
        changed = False
        for index, line in enumerate(lines):
            if PERMISSIVE.fullmatch(line):
                counts[path.relative_to(root).parts[0]] += 1
                lines[index] = b"\n"
                changed = True
        if changed:
            path.write_bytes(b"".join(lines))
    return dict(counts)


def camera_trial(base, donor, work, report, destination=None):
    """Try the camera label, original device contexts and access restrictions in private scratch."""
    condition = camera_check(base, donor, report)
    if condition != "unbound_lookup":
        return {"status": "blocked", "reason": condition}
    with tempfile.TemporaryDirectory(dir=work) as temp:
        root = Path(temp)
        tree = root/"framework"
        shutil.copytree(donor, tree)
        with (tree/"system/plat_sepolicy.cil").open("ab") as dst:
            dst.write(b"\n"+CAMERA_FRAGMENT.read_bytes())
        private = root/"hardware"
        removed = enforce_copy(tree, base, private)
        result = compile_policy(tree, private, work, root/"diagnostic.json")
        report_status(result, "camera")
        summary = {"status": result["status"], "reason": condition, "context": result.get("context"),
                   "removed_permissive": removed, "hardware_policy_delta": bool(set(removed) & set(HARDWARE))}
        last = result
        if "problems processing genfscon rules" in result.get("context", {}).get("phases", []):
            counts = reconcile(tree, base)
            summary["device_label_conflicts"] = counts
            if counts:
                conflicts = {}
                last = adapted = compile_policy(tree, private, work, root/"with_device_labels.json", conflicts=conflicts)
                report_status(adapted, "with peridot genfs labels")
                summary["with_device_labels"] = adapted["status"]
                if adapted["status"] == "compile_failed" and {(obj, cls) for _, _, obj, cls in conflicts} == REVIEWED:
                    fragment = deny_fragment(conflicts)
                    with (tree/"system/plat_sepolicy.cil").open("a") as dst:
                        dst.write(fragment)
                    last = final = compile_policy(tree, private, work, root/"restricted.json")
                    report_status(final, "restricted hybrid")
                    summary["restricted"] = final["status"]
                    summary["denials"] = len(conflicts)
        effective = summary.get("restricted", summary.get("with_device_labels", summary["status"]))
        summary["labels"] = last.get("labels", {})
        if (destination and not summary["hardware_policy_delta"] and effective == "compiled"
                and summary["labels"].get("passed") is True):
            summary["private_changes_sha256"] = stage_changes(tree, donor, destination)
        return summary


def verify_inputs(framework, base, result):
    paths, *_ = select_inputs(framework, base)
    actual = []
    for path in paths:
        root = framework if path.is_relative_to(framework) else base
        actual.append({"file": str(path.relative_to(root)),
                       "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    if result.get("inputs") != actual:
        raise ValueError("policy inputs differ from compile report")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("reports", type=Path)
    parser.add_argument("--private-overlay", action="store_true",
                        help="After successful compilation stage private edits under WORK/overlay")
    args = parser.parse_args()
    base, donor = args.work/"base", args.work/"donor"
    control = json.loads((args.reports/"control.json").read_text())
    hybrid = json.loads((args.reports/"hybrid.json").read_text())
    if control["status"] != "compiled" or hybrid["status"] != "compile_failed":
        raise ValueError("requires a passing control and a compiler rejection of the full hybrid")
    verify_inputs(base, base, control)
    verify_inputs(donor, base, hybrid)
    report = missing_types(base, donor)
    if control.get("labels", {}).get("permissive"):
        with tempfile.TemporaryDirectory(dir=args.work) as d:
            root = Path(d)
            tree, target = root/"framework", root/"hardware"
            shutil.copytree(base, tree)
            removed = enforce_copy(tree, base, target)
            strict = compile_policy(tree, target, args.work, root/"strict.json")
            report["strict_control"] = {"status": strict["status"], "removed_permissive": removed,
                                        "labels": strict.get("labels", {})}
            print("::notice title=Strict control trial::" + json.dumps(report["strict_control"]))
    print("::notice title=Split policy references::" + json.dumps(report))
    destination = args.work/"overlay" if args.private_overlay else None
    report["camera"] = camera_trial(base, donor, args.work, report, destination)
    print("::notice title=Camera adaptation::" + json.dumps(report["camera"]))
    trials = {}
    for count in (2, 1):
        for selection in itertools.combinations(FRAMEWORK, count):
            key = "+".join(selection)
            trials[key] = trial(base, donor, args.work, selection)
    print("::notice title=Donor policy partitions::" + json.dumps(trials))
    report.update(donor_partitions=trials, flash_allowed=False,
                  control_id=control["compile_id"], hybrid_id=hybrid["compile_id"])
    (args.reports/"adaptation.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    main()

"""Diagnose split-policy link errors and test intact framework partition combinations."""
import argparse
from collections import Counter
import itertools
import json
from pathlib import Path
import re
import tempfile
import shutil

from tools.genfs_adaptation import reconcile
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


def camera_trial(base, donor, work, report):
    """Compile the unchanged hybrid plus one registration-prohibited label in private scratch."""
    condition = camera_check(base, donor, report)
    if condition != "unbound_lookup":
        return {"status": "blocked", "reason": condition}
    with tempfile.TemporaryDirectory(dir=work) as temp:
        root = Path(temp)
        tree = root/"framework"
        shutil.copytree(donor, tree)
        with (tree/"system/plat_sepolicy.cil").open("ab") as dst:
            dst.write(b"\n"+CAMERA_FRAGMENT.read_bytes())
        result = compile_policy(tree, base, work, root/"diagnostic.json")
        report_status(result, "camera")
        summary = {"status": result["status"], "reason": condition, "context": result.get("context")}
        if "problems processing genfscon rules" in result.get("context", {}).get("phases", []):
            counts = reconcile(tree, base)
            summary["device_label_conflicts"] = counts
            if counts:
                adapted = compile_policy(tree, base, work, root/"with_device_labels.json")
                report_status(adapted, "with peridot genfs labels")
                summary["with_device_labels"] = adapted["status"]
        return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("reports", type=Path)
    args = parser.parse_args()
    base, donor = args.work/"base", args.work/"donor"
    control = json.loads((args.reports/"control.json").read_text())
    hybrid = json.loads((args.reports/"hybrid.json").read_text())
    if control["status"] != "compiled" or hybrid["status"] != "compile_failed":
        raise ValueError("requires a passing control and a compiler rejection of the full hybrid")
    report = missing_types(base, donor)
    print("::notice title=Split policy references::" + json.dumps(report))
    report["camera"] = camera_trial(base, donor, args.work, report)
    print("::notice title=Camera adaptation::" + json.dumps(report["camera"]))
    trials = {}
    for count in (2, 1):
        for selection in itertools.combinations(FRAMEWORK, count):
            key = "+".join(selection)
            trials[key] = trial(base, donor, args.work, selection)
    print("::notice title=Donor policy partitions::" + json.dumps(trials))
    report.update(donor_partitions=trials, flash_allowed=False)
    (args.reports/"adaptation.json").write_text(json.dumps(report, indent=2)+"\n")


if __name__ == "__main__":
    main()

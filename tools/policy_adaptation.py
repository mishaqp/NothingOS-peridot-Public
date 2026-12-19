"""Diagnose split-policy link errors and test intact framework partition combinations."""
import argparse
from collections import Counter
import itertools
import json
from pathlib import Path
import re
import tempfile

from tools.policy_preflight import FRAMEWORK, compile_policy, select_inputs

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

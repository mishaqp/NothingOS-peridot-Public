"""Summarize secilc assertion failures without exposing policy or raw diagnostics."""
from collections import Counter
import re

SYMBOL = r"[a-z_][a-z0-9_]{0,127}"
FAILURE = re.compile(r"^neverallowx? check failed at (.+):([0-9]+)", re.M)
LOCATION = re.compile(r"^\s*allowx? at (.+):([0-9]+)", re.M)
PAIR = re.compile(rf"^\s*\(allowx? ({SYMBOL}) ({SYMBOL}) \(({SYMBOL}) ", re.M)


def assertion_summary(diagnostic, paths):
    owners = {str(path).lower(): i for i, path in enumerate(paths)}
    checks, origins, classes, subjects, objects = Counter(), Counter(), Counter(), Counter(), Counter()
    sites = []
    matches = list(FAILURE.finditer(diagnostic))
    for index, failure in enumerate(matches):
        source = owners.get(failure[1], -1)
        checks[source] += 1
        sites.append([source, int(failure[2])])
        end = matches[index+1].start() if index+1 < len(matches) else len(diagnostic)
        lines = diagnostic[failure.end():end]
        for location in LOCATION.finditer(lines):
            origins[owners.get(location[1], -1)] += 1
        for rule in PAIR.finditer(lines):
            subjects[rule[1]] += 1
            objects[rule[2]] += 1
            classes[rule[3]] += 1
    return {"assertions": len(matches), "sites": sites[:40], "assertion_inputs": dict(checks),
            "allow_inputs": dict(origins), "classes": dict(classes.most_common(24)),
            "subjects": dict(subjects.most_common(32)), "objects": dict(objects.most_common(32))}

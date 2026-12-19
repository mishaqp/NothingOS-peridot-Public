"""Summarize secilc assertion failures without exposing policy or raw diagnostics."""
from collections import Counter
import re

SYMBOL = r"[A-Za-z_][A-Za-z0-9_]{0,127}"
FAILURE = re.compile(r"^neverallowx? check failed at ([^\n]+?):([0-9]+)", re.M)
LOCATION = re.compile(r"^\s*allowx? at ([^\n]+?):([0-9]+)", re.M)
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

# These are the only affected object/class combinations in run 50548597187.
# Do not extend automatically to other firmware or new conflicts.
REVIEWED = {
    ("su_202604", "tcp_socket"),
    ("coredump_file_202604", "file"),
    ("ashmem_libcutils_device_202604", "chr_file"),
    ("debugfs_tracing_debug_202604", "dir"),
    ("vendor_hal_camerapostproc_xiaomi_hwservice", "hwservice_manager"),
}
RULE = re.compile(rf"^ +\((neverallow|allow) ({SYMBOL}) ({SYMBOL}) \(({SYMBOL}) "
                  rf"\(({SYMBOL}(?: {SYMBOL})*)\)\)\)$", re.M)


def restrictions(diagnostic):
    """Compute deny-only intersections. No diagnostic text or permissions enter reports."""
    groups = re.split(r"^neverallow check failed at [^\n]+\n", diagnostic, flags=re.M)[1:]
    if not groups or len(groups) > 32 or "neverallowx check failed" in diagnostic:
        return None
    limited = {}
    for group in groups:
        rules = RULE.findall(group)
        if len(rules) < 2 or rules[0][0] != "neverallow" or len(rules)-1 != group.count("(allow "):
            return None
        _, subject, forbidden, cls, prohibitions = rules[0]
        if {subject, forbidden} & {"self", "notself", "other"}:
            return None
        for kind, _, obj, target_class, permissions in rules[1:]:
            if kind != "allow" or cls != target_class or (obj, cls) not in REVIEWED:
                return None
            overlap = set(prohibitions.split()) & set(permissions.split())
            if not overlap:
                return None
            limited.setdefault((subject, forbidden, obj, cls), set()).update(overlap)
    return limited


def deny_fragment(limited):
    # Use the intersection of the prohibited target and the concrete versioned
    # object. The source set stays inside the neverallow subject expression.
    lines = []
    for i, ((subject, forbidden, obj, cls), permissions) in enumerate(sorted(limited.items())):
        target = obj
        if forbidden != obj:
            target = f"peridot_restricted_object_{i}"
            lines.append(f"(typeattribute {target})")
            lines.append(f"(typeattributeset {target} (and {forbidden} {obj}))")
        lines.append(f"(deny {subject} {target} ({cls} ({' '.join(sorted(permissions))})))")
    return "\n".join(lines)+"\n"

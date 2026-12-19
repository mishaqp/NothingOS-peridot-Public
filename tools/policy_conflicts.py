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
    pairs = Counter()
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
            pairs[rule[2]+":"+rule[3]] += 1
    return {"assertions": len(matches), "sites": sites[:40], "assertion_inputs": dict(checks),
            "allow_inputs": dict(origins), "pairs": dict(pairs.most_common(24)), "classes": dict(classes.most_common(24)),
            "subjects": dict(subjects.most_common(32)), "objects": dict(objects.most_common(32))}

# The first report counted targets and classes independently. Both file
# and dir apply to coredump_file. See Android domain.te and run 50550221588.
# Do not extend automatically to other firmware or new conflicts.
REVIEWED = {
    ("su_202604", "tcp_socket"),
    ("coredump_file_202604", "file"),
    ("ashmem_libcutils_device_202604", "chr_file"),
    ("coredump_file_202604", "dir"),
    ("debugfs_tracing_debug_202604", "file"),
    ("vendor_hal_camerapostproc_xiaomi_hwservice", "hwservice_manager"),
}
# secilc prints the fully expanded permission list. Keep the names as
# separate tokens, including identifiers in generated CIL namespaces.
TOKEN = r"[A-Za-z_][A-Za-z0-9_.-]{0,255}"
RULE = re.compile(rf"^[ \t]*\((neverallow|allow)\s+({TOKEN})\s+({TOKEN})\s+\(({SYMBOL})\s+"
                  rf"\(\s*({TOKEN}(?:\s+{TOKEN})*)\s*\)\s*\)\s*\)[ \t]*$", re.M)


def restrictions(diagnostic, details=None):
    """Compute deny-only intersections. No diagnostic text or permissions enter reports."""
    groups = list(FAILURE.finditer(diagnostic))
    limited = {}

    def reject(reason):
        if details is not None:
            details["rejected"] = reason
        return None

    if not groups or len(groups) > 32 or "neverallowx check failed" in diagnostic:
        return reject("unexpected_failure_kind")
    for number, heading in enumerate(groups):
        end = groups[number+1].start() if number+1 < len(groups) else len(diagnostic)
        group = diagnostic[heading.end():end]
        rules = RULE.findall(group)
        if details is not None:
            details.update(group=number, line=int(heading[2]), parsed=len(rules),
                           allowed=group.count("(allow "), assertions=group.count("(neverallow "))
        if not rules or rules[0][0] != "neverallow" or group.count("(neverallow ") != 1:
            return reject("assertion_syntax")
        if len(rules) < 2 or len(rules)-1 != group.count("(allow "):
            return reject("grant_syntax")
        _, subject, forbidden, cls, prohibitions = rules[0]
        if {subject, forbidden} & {"self", "notself", "other"}:
            return reject("special_target")
        for kind, _, obj, target_class, permissions in rules[1:]:
            if kind != "allow" or cls != target_class or (obj, cls) not in REVIEWED:
                if details is not None:
                    details.update(assertion_class=cls, grant_class=target_class, target=obj)
                return reject("unreviewed_pair")
            overlap = set(prohibitions.split()) & set(permissions.split())
            if not overlap:
                return reject("permission_intersection")
            limited.setdefault((subject, forbidden, obj, cls), set()).update(overlap)
    if details is not None:
        details.clear()
        details.update(groups=len(groups), restrictions=len(limited))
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

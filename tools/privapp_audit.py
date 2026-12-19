"""Compare manifest requests to static privileged permission entries. Never grant permissions."""
from collections import Counter
import re

NAME = re.compile(r"[A-Za-z0-9._+-]{1,200}")


def collect(root, entries):
    for group in root.findall("privapp-permissions"):
        package = group.get("package", "")
        if not NAME.fullmatch(package):
            continue
        for rule in group:
            name = rule.get("name", "")
            if rule.tag in ("permission", "deny-permission") and NAME.fullmatch(name):
                entries.append((package, name, rule.tag))


def privileged(raw):
    """Read the typed integer emitted by aapt dump xmltree."""
    m = re.fullmatch(r"(?:\(type 0x1[01]\))?(0x[0-9a-fA-F]+|[0-9]+)", raw)
    if not m:
        return None
    flags = int(m[1], 16 if m[1].startswith("0x") else 10)
    return bool(flags & 0x10) or (flags & 0xf) == 3


def inventory(tree):
    platform = [row for part in tree.values() for row in part["archives"].values()
                if row.get("pkg") == "android"]
    if len(platform) != 1 or not platform[0].get("privileged"):
        raise ValueError("missing or ambiguous Android privileged permission definitions")
    android = platform[0]
    definitions = set(android["privileged"])
    markers = set()
    counts = Counter()
    by_scope = {}
    for part, data in tree.items():
        scope = "vendor" if part == "odm" else part
        for pkg, name, tag in data["privapp_entries"]:
            by_scope.setdefault((scope, pkg, name), set()).add(tag)
    for part, data in tree.items():
        scope = "vendor" if part == "odm" else part
        for path, row in data["archives"].items():
            if not path.startswith("priv-app/") or not row.get("pkg"):
                continue
            counts["apks"] += 1
            pkg = row["pkg"]
            for name in set(row["requested"]) & definitions:
                decisions = by_scope.get((scope, pkg, name), set())
                if decisions == {"permission"}:
                    counts["listed"] += 1
                elif decisions == {"deny-permission"}:
                    counts["denied"] += 1
                else:
                    state = "conflicting" if decisions else "unlisted"
                    counts[state] += 1
                    markers.add((part, pkg, name, state))
    return {"definitions": len(definitions), "unparsed_flags": android["unparsed_flags"],
            "counts": dict(counts)}, markers


def compare(base, mixed):
    before, old = inventory(base)
    after, new = inventory(mixed)
    return {"base": before, "mixed": after, "new_review_pairs": len(new-old),
            "new_examples": sorted(new-old)[:10], "runtime_verified": False}

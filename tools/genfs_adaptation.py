"""Reconcile exact virtual filesystem label collisions in a disposable policy copy."""
from collections import Counter
import re

from tools.policy_preflight import HARDWARE, select_inputs

# Restrict the experiment to plain, complete single-line Android s0 labels.
# Never touch access rules, wildcard entries, root defaults or file-class selectors.
ENTRY = re.compile(
    rb'\(genfscon\s+(sysfs|proc|debugfs|tracefs)\s+"?(/[a-zA-Z0-9._:/@,+-]+)"?\s+'
    rb'\(u\s+object_r\s+([A-Za-z0-9_]+)\s+\(\(s0\)\s+\(s0\)\)\)\)\s*'
)


def entries(path):
    with path.open("rb") as f:
        for index, line in enumerate(f):
            match = ENTRY.fullmatch(line)
            if match:
                fs, key, label = match.groups()
                yield index, (fs, key), label


def reconcile(tree, base):
    """Call only on a private copy after an explicit genfscon compiler error."""
    selected, *_ = select_inputs(tree, base)
    target = {}
    for path in selected:
        if path.is_relative_to(base):
            if path.relative_to(base).parts[0] not in HARDWARE:
                raise ValueError("unexpected source for device labels")
            for _, key, label in entries(path):
                if target.setdefault(key, label) != label:
                    raise ValueError("ambiguous device label")
    counts = Counter()
    for path in selected:
        if not path.is_relative_to(tree):
            continue
        if not path.resolve().is_relative_to(tree.resolve()) or path.stat().st_nlink != 1:
            raise ValueError("expected independent framework copy")
        conflicts = {index: key[0] for index, key, label in entries(path)
                     if key in target and target[key] != label}
        if conflicts:
            lines = path.read_bytes().splitlines(keepends=True)
            for index, fs in conflicts.items():
                if not ENTRY.fullmatch(lines[index]):
                    raise ValueError("label location changed")
                # Original peridot vendor/odm supplies this exact (filesystem,path).
                # Preserve line numbers for later secilc diagnostics.
                lines[index] = b"\n"
                counts[fs.decode()] += 1
            path.write_bytes(b"".join(lines))
    return dict(counts)

"""Validate Android context strings against a private compiled policy."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import subprocess

# The peridot stack requires both platform and vendor label sources.
CORE = ("file_contexts", "property_contexts", "service_contexts", "hwservice_contexts")
KINDS = CORE + ("vndservice_contexts",)
SOURCE = re.compile(r"[A-Za-z0-9_]+_(" + "|".join(KINDS) + r")\Z")


def labels(path, kind):
    """Yield a label, None for malformed records, and omit non-label lines."""
    for line in path.read_bytes().splitlines():
        # A hash in the middle of a file regex is data, not a trailing comment.
        fields = re.split(rb"\s+#", line.strip(), maxsplit=1)[0].split()
        if not fields or fields[0].startswith(b"#"):
            continue
        if len(fields) < 2:
            yield None
            continue
        # A file pattern may include an optional file mode. Property contexts
        # put match mode and value type after the security context.
        label = fields[-1] if kind == "file_contexts" else fields[1]
        if kind == "file_contexts" and label == b"<<none>>":
            continue
        if not re.fullmatch(rb"[A-Za-z0-9_.:,\-]{1,4094}", label) or label.count(b":") < 3:
            yield None
        else:
            yield label


def audit(framework, target, compiled):
    """Use donor framework and target hardware only. Never return raw labels."""
    needed = {f"{part}/{prefix}_{kind}" for part, prefix in
              (("system", "plat"), ("vendor", "vendor")) for kind in CORE}
    sources = defaultdict(set)
    counts, errors = Counter(), Counter()
    malformed = 0
    for part in ("system", "system_ext", "product", "vendor", "odm"):
        root = target if part in ("vendor", "odm") else framework
        for path in sorted((Path(root)/part).glob("*_contexts")):
            match = SOURCE.fullmatch(path.name)
            if not match:
                continue
            key = f"{part}/{path.name}"
            for value in labels(path, match[1]):
                if value is None:
                    errors[key] += 1
                    malformed += 1
                else:
                    sources[value].add(key)
                    counts[key] += 1
                    needed.discard(key)
    report = {"passed": False, "permissive": None, "contexts": 0, "invalid": malformed,
              "missing": sorted(needed), "errors": dict(errors), "sources": len(counts)}
    data = b"".join(value + b"\n" for value in sources)
    try:
        proc = subprocess.run(["peridot-policy-check", str(compiled)], input=data,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120)
        if proc.returncode not in (0, 1):
            raise ValueError("checker failed")
        result = json.loads(proc.stdout)
        rows = result["invalid_rows"]
        if result["contexts"] != len(sources) or result["invalid"] != len(rows):
            raise ValueError("incomplete checker result")
        by_index = list(sources.values())
        for index in rows:
            if not 0 <= index < len(by_index):
                raise ValueError("bad context index")
            errors.update(by_index[index])
        report.update(permissive=result["permissive"], contexts=result["contexts"],
                      invalid=result["invalid"] + malformed, errors=dict(errors))
        report["passed"] = (proc.returncode == 0 and result["permissive"] == 0 and
                            bool(sources) and not needed and not errors)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        report["checker_error"] = type(exc).__name__
    return report

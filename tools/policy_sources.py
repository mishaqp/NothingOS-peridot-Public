"""Compare public source hypotheses with selected CIL in the verified peridot OTA."""
from pathlib import Path
import re
import tempfile

from tools.interface_research import Reader
from tools.policy_preflight import FRAMEWORK, HARDWARE, collect, select_inputs

# Public snapshots and build variant conditions are pinned in POLICY_EXPERIMENT.md.
# Do not print unrecognized identifiers, policy files or arbitrary properties.
PUBLIC = {
    "vendor": {"vendor_pdt_app", "vendor-qti-testscripts", "aoncameraservice_app",
               "vendor_hal_debugutils_default", "vendor_cta_app", "vendor_logkit_app"},
    "system": {"su"},
    # Normal boot excludes recovery_only and includes QSSI generic/private.
    "system_ext": {"backuptool", "qti-testscripts"},
}
DECL = re.compile(rb"\s*\(typepermissive\s+([A-Za-z_][A-Za-z0-9_.-]*)\)\s*")


def compare(root, files):
    observed = {p: set() for p in FRAMEWORK + HARDWARE}
    for path in files:
        part = path.relative_to(root).parts[0]
        for line in path.read_bytes().splitlines():
            match = DECL.fullmatch(line)
            if match:
                observed[part].add(match[1].decode("ascii"))
    return {p: {"seen": len(found), "public_matches": len(found & PUBLIC.get(p, set())),
                "exact_set": found == PUBLIC.get(p, set())} for p, found in observed.items()}


def variants(reader, part):
    keys = {"ro."+part+".build.type"}
    if part == "system":
        keys.add("ro.build.type")
    values = set()
    for prefix in ("", "/"+part):
        for suffix in ("/build.prop", "/etc/build.prop"):
            raw = reader.read(prefix+suffix) or b""
            for line in raw.decode(errors="replace").splitlines():
                k, _, v = line.partition("=")
                if k in keys and v in ("user", "userdebug", "eng"):
                    values.add(v)
    return sorted(values)


def inspect(work):
    """Use only the control images already extracted for avbtool verification."""
    types = {}
    with tempfile.TemporaryDirectory(dir=work) as directory:
        root = Path(directory)
        for part in FRAMEWORK + HARDWARE:
            image = work / (part+".img")
            collect(image, part, root)
            types[part] = variants(Reader(image), part)
        files, *_ = select_inputs(root, root)
        return {"source_hypotheses": compare(root, files), "build_types": types,
                "source_revision_verified": False, "runtime_verified": False, "flash_allowed": False}

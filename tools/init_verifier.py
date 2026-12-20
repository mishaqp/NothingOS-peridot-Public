"""Invoke pinned AOSP host_init_verifier on peridot and hybrid split init inputs."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

from tools.compare_ota import digest
from tools.init_pair import properties
from tools.interface_research import Reader
from tools.peridot_source import notice
from tools.policy_preflight import FRAMEWORK, HARDWARE

TOOL_SHA256 = "c315254be67715c503665128380fc3d2867ff123a2273cce081a540f3bedeb7c"
UNSPECIFIED = re.compile(rb"No user specified for service '([A-Za-z0-9._-]+)', so it (?:would have been|is) root\.")
API_KEYS = {"ro.board.api_level": {"202604"}, "ro.board.first_api_level": {"34"},
            "ro.product.first_api_level": {"34"}, "ro.vendor.api_level": set()}


def result(code, diagnostic):
    services = sorted({match.decode() for match in UNSPECIFIED.findall(diagnostic)})
    return {"passed": code == 0 and b"No user specified for service" not in diagnostic, "returncode": code,
            "uid_unspecified": services, "diagnostic_lines": len(diagnostic.splitlines())}


def uid_profile(base, framework):
    """Model the full-source Android 17 parser only on reviewed raw property inputs.

    The host tool instead uses its own build shipping API. Never override its verdict.
    """
    vendor = {}
    for part in FRAMEWORK + HARDWARE + ("system_dlkm", "vendor_dlkm"):
        image = (framework if part in FRAMEWORK else base)/(part+".img")
        observed = properties(Reader(image), part, "/system" if part == "system" else "",
                              allowed=API_KEYS)
        expected = {key: sorted(values) if part == "vendor" else [] for key, values in API_KEYS.items()}
        if (not observed["build_prop_read"] or not observed["imports_checked"] or
                observed["values"] != expected):
            raise ValueError("unreviewed vendor API property source")
        if part == "vendor":
            vendor = observed["values"]
    # libvendorsupport passes SDK < 35 through unchanged. init takes the lower
    # of that value and the frozen board's current API when no override exists.
    level = min(int(vendor["ro.product.first_api_level"][0]), int(vendor["ro.board.api_level"][0]))
    return {"derived_vendor_api": level, "missing_user_on_aosp":
            "implicit_root_warning" if level <= 202404 else "rejected",
            "runtime_verified": False}


def read_inputs(root, part, image, args):
    reader = Reader(image)
    candidates = ("/system", "") if part == "system" else ("", "/"+part)
    prefix = next((p for p in candidates if reader.list(p+"/etc")), None)
    if prefix is None:
        raise ValueError("unreadable partition root")
    args.append("--out_"+part+"="+str(root))
    count = 0
    for folder in ("etc/init", "etc/init/hw"):
        dest = root/folder
        dest.mkdir(parents=True, exist_ok=True)
        for name in reader.list(prefix+"/"+folder) or []:
            if name.endswith(".rc"):
                data = reader.read(prefix+"/"+folder+"/"+name)
                if data is None or len(data) > 1024**2:
                    raise ValueError("unreadable init input")
                (dest/name).write_bytes(data)
                count += 1
    passwd = reader.read(prefix+"/etc/passwd")
    if passwd:
        path = root/"etc/passwd"
        path.write_bytes(passwd)
        args.extend(["-p", str(path)])
    name = ("plat" if part == "system" else part)+"_property_contexts"
    contexts = reader.read(prefix+"/etc/selinux/"+name)
    if not contexts:
        raise ValueError("incomplete property contexts")
    path = root/name
    path.write_bytes(contexts)
    args.append("--property-contexts="+str(path))
    return count


def verify(work, host):
    from tools.peridot_pair import images_for
    exe = host/"bin/host_init_verifier"
    if exe.is_symlink() or digest(exe) != TOOL_SHA256:
        raise ValueError("unexpected Android 17 init verifier")
    base, donor = images_for(work)
    report = {"flash_allowed": False, "runtime_verified": False}
    for role, framework in (("control", base), ("mixed", donor)):
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            args = [exe]
            count = 0
            for part in FRAMEWORK + HARDWARE:
                directory = framework if part in FRAMEWORK else base
                count += read_inputs(Path(tmp)/part, part, directory/(part+".img"), args)
            if not count:
                raise ValueError("empty init inventory")
            proc = subprocess.run(args, capture_output=True, timeout=90)
            report[role] = dict(result(proc.returncode, proc.stderr), staged_rc=count,
                                full_source_model=uid_profile(base, framework))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("host", type=Path)
    args = parser.parse_args()
    evidence = verify(args.work, args.host)
    notice("AOSP init verifier", evidence)
    if not all(evidence[role]["passed"] for role in ("control", "mixed")):
        raise SystemExit("init source issues remain")

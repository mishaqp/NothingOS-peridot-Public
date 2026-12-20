"""Invoke pinned AOSP host_init_verifier on peridot and hybrid split init inputs."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

from tools.compare_ota import digest
from tools.interface_research import Reader
from tools.peridot_source import notice
from tools.policy_preflight import FRAMEWORK, HARDWARE

TOOL_SHA256 = "c315254be67715c503665128380fc3d2867ff123a2273cce081a540f3bedeb7c"
UNSPECIFIED = re.compile(rb"No user specified for service '([A-Za-z0-9._-]{1,100})', so it would have been root\.")


def result(code, diagnostic):
    services = sorted({match.decode() for match in UNSPECIFIED.findall(diagnostic)})
    return {"passed": code == 0 and not services, "returncode": code,
            "uid_unspecified": services, "diagnostic_lines": len(diagnostic.splitlines())}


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
            report[role] = dict(result(proc.returncode, proc.stderr), staged_rc=count)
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

"""Read-only SELinux compile experiment using the pinned full ROMs, never publish policies."""
import argparse
import hashlib
import json
import re
import resource
import subprocess
import tempfile
import uuid
from pathlib import Path
from tools.interface_research import Reader
from tools.policy_labels import audit
from tools.policy_conflicts import assertion_summary, restrictions
from tools.payload_extract import unpack_zip, manifest, extract_partition
from tools.super_research import merge, read_lp, select, extract

FRAMEWORK = ("system", "system_ext", "product")
HARDWARE = ("vendor", "odm")
LIMIT = 64 * 1024 * 1024
SAFE_NAME = re.compile(r"[A-Za-z0-9_.-]+\Z")

def read_policy(reader, path, destination, max_bytes=LIMIT):
    if reader.format == "erofs":
        command = ["dump.erofs", "--cat", "--path="+path, reader.img]
    elif reader.format == "ext4":
        command = ["debugfs", "-R", "cat "+path, reader.img]
    else:
        raise ValueError("unsupported partition format")
    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE, (max_bytes,max_bytes))
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("xb") as f:
        result = subprocess.run(command, stdout=f, stderr=subprocess.DEVNULL,
                                timeout=120, preexec_fn=limit)
    if result.returncode or destination.stat().st_size >= max_bytes:
        raise ValueError("policy reader failed")
    if not destination.stat().st_size and destination.suffix == ".cil":
        # Empty CIL fragments are permissible; keep the exact file.
        pass

def collect_directory(reader, root, names, output):
    for name in names:
        if SAFE_NAME.fullmatch(name) and (name.endswith((".cil", "_hwservice_contexts", "_service_contexts", "_file_contexts", "_property_contexts", "_vndservice_contexts")) or name in ("plat_sepolicy_vers.txt","genfs_labels_version.txt")):
            read_policy(reader,root+"/"+name,output/name)
    if "mapping" in names:
        names = reader.list(root+"/mapping")
        if names is None:
            raise ValueError("unreadable policy mapping directory")
        for name in names:
            if SAFE_NAME.fullmatch(name) and name.endswith(".cil"):
                read_policy(reader,root+"/mapping/"+name,output/"mapping"/name)

def file_hashes(directory):
    result={}
    for path in directory.rglob("*"):
        if path.is_file():
            with path.open("rb") as f:
                result[str(path.relative_to(directory))]=hashlib.file_digest(f,"sha256").hexdigest()
    return result

def collect(image, part, output):
    reader = Reader(image)
    roots = ("/system/etc/selinux", "/etc/selinux") if part == "system" else ("/etc/selinux", "/"+part+"/etc/selinux")
    candidates = [(root,reader.list(root)) for root in roots]
    valid = [(root,names) for root,names in candidates if names]
    if not valid:
        raise ValueError("missing policy directory: "+part)
    root,names=valid[0]
    partition_dir=output/part
    collect_directory(reader,root,names,partition_dir)
    expected=file_hashes(partition_dir)
    if not expected:
        raise ValueError("no policy files collected: "+part)
    # System-as-root images can expose both paths. Accept aliases only after
    # comparing every selected CIL/version file, not just directory names.
    for alias,alias_names in valid[1:]:
        with tempfile.TemporaryDirectory(dir=output) as temp:
            alias_dir=Path(temp)
            collect_directory(reader,alias,alias_names,alias_dir)
            if file_hashes(alias_dir)!=expected:
                raise ValueError("conflicting policy directory aliases: "+part)
        print("Verified identical policy directory aliases:",part,flush=True)

def collect_base(archive, work, output, consume=False):
    payload = work/"policy-payload.bin"
    unpack_zip(archive,payload)
    if consume:
        archive.unlink()
    with payload.open("rb") as f:
        parts,offset,block = manifest(f)
        for part in FRAMEWORK+HARDWARE:
            with tempfile.TemporaryDirectory(dir=work) as d:
                image=Path(d)/"partition.img"
                extract_partition(f,parts[part],offset,block,image)
                collect(image,part,output)
                print("Verified target policy sources:",part,flush=True)
    payload.unlink()

def collect_donor(archive, work, output, consume=False):
    raw=work/"policy-super.raw"
    merge(archive,raw)
    if consume:
        archive.unlink()
    with raw.open("rb") as f:
        layout=read_lp(f,raw.stat().st_size)
        for part in FRAMEWORK:
            key=select(layout["partitions"],part)
            if not key:
                raise ValueError("missing donor framework partition")
            with tempfile.TemporaryDirectory(dir=work) as d:
                image=Path(d)/"partition.img"
                with image.open("xb") as dest:
                    extract(f,layout["partitions"][key]["extents"],dest)
                collect(image,part,output)
                print("Verified donor policy sources:",part,flush=True)
    raw.unlink()

def select_inputs(framework, target):
    version=(target/"vendor/plat_sepolicy_vers.txt").read_text().strip()
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?",version):
        raise ValueError("invalid vendor policy mapping version")
    genfs=target/"vendor/genfs_labels_version.txt"
    value=genfs.read_text().strip() if genfs.exists() else ""
    genfs_version=int(value) if re.fullmatch(r"[0-9]{6}",value) else 202404
    specs=[
        (framework,"system/plat_sepolicy.cil",True),
        (framework,f"system/mapping/{version}.cil",True),
        (framework,f"system/mapping/{version}.compat.cil",False),
        (framework,"system_ext/system_ext_sepolicy.cil",False),
        (framework,f"system_ext/mapping/{version}.cil",False),
        (framework,f"system_ext/mapping/{version}.compat.cil",False),
        (framework,"product/product_sepolicy.cil",False),
        (framework,f"product/mapping/{version}.cil",False),
        (target,"vendor/plat_pub_versioned.cil",True),
        (target,"vendor/vendor_sepolicy.cil",True),
        (target,"odm/odm_sepolicy.cil",False),
        (framework,f"system/plat_sepolicy_genfs_{genfs_version}.cil",genfs_version>=202504),
    ]
    paths=[]
    for root,name,required in specs:
        path=root/name
        if path.is_file():
            paths.append(path)
        elif required:
            raise ValueError("missing required policy input "+name)
    extras=sorted(str(p.relative_to(framework)) for p in framework.glob("*/*_oem.cil"))
    return paths,version,genfs_version,extras

def diagnostic_context(diagnostic, paths):
    """Expose only known compiler phases, input indexes and CIL statement kinds."""
    phases = ("problems processing genfscon rules", "problems processing filecon rules",
              "problems processing portcon rules", "problems processing nodecon rules",
              "problems processing fsuse rules", "failed post db handling", "post process failed",
              "failed to verify cil database", "failed to process deny rules", "conflicting type rules",
              "conflicting name type transition rules", "failed to build ast", "failed to resolve ast", "failed to compile",
              "failed to parse", "invalid syntax", "invalid token", "invalid argument",
              "failed to generate", "failed to create", "failed to load", "failed to open",
              "failed to read", "failed to write", "unsupported", "policy version",
              "invalid permission", "invalid class", "invalid name", "invalid file",
              "invalid context", "invalid type", "invalid rule", "invalid number",
              "invalid policycap", "invalid keyword", "invalid statement", "invalid character")
    kinds = {"policycap", "genfscon", "type", "typetransition", "typeattributeset", "allow",
             "neverallow", "class", "classorder", "permissionx", "allowx", "dontaudit",
             "netlink", "ioctl", "expandtypeattribute", "constrain", "mlsconstrain",
             "typeattribute", "filecon", "sid", "sidorder", "sidcontext", "booleanif"}
    locations = []
    for index, path in enumerate(paths):
        for match in re.finditer(re.escape(str(path).lower()) + r":([0-9]{1,9})", diagnostic):
            if len(locations) >= 5:
                break
            line = int(match.group(1))
            with path.open(errors="replace") as source:
                text = next((v for n,v in enumerate(source,1) if n == line), "")
            token = re.match(r"\s*\(([a-z]+)", text)
            kind = token.group(1) if token and token.group(1) in kinds else "other"
            locations.append([index, line, kind])
    return {"phases": [p for p in phases if p in diagnostic],
            "unsupported_caps": sorted(set(re.findall(
                r"invalid policycap \((memfd_class|genfs_seclabel_wildcard|functionfs_seclabel|netif_wildcard)\)", diagnostic))),
            "locations": locations, "empty_inputs": [i for i,p in enumerate(paths) if not p.stat().st_size],
            "lines": len(diagnostic.splitlines())}


def compile_policy(framework,target,work,output, *, conflicts=None, on_strict_compile=None):
    try:
        paths,version,genfs,extras=select_inputs(framework,target)
    except (OSError,ValueError) as e:
        # Never publish contents or absolute input paths.
        result={"status":"input_selection_failed","error":str(e) if isinstance(e,ValueError) else type(e).__name__}
    else:
        with tempfile.TemporaryDirectory(dir=work) as d:
            compiled=Path(d)/"compiled"
            # Neverallow checks stay enabled; stricter than init's runtime invocation.
            args=["secilc","-v","-m","-M","true","-G","-c","30","-o",str(compiled),"-f","/dev/null"]
            try:
                p=subprocess.run(args+[str(x) for x in paths],stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT,timeout=240)
                diagnostic=p.stdout.decode(errors="replace").lower()
                categories={k:diagnostic.count(v) for k,v in {
                    "resolve":"failed to resolve","neverallow":"neverallow",
                    "syntax":"syntax error","duplicate":"duplicate",
                    "unknown":"unknown","invalid":"invalid"}.items()}
                result={"status":"compiled" if p.returncode==0 and compiled.is_file() and compiled.stat().st_size > 0 else "compile_failed",
                        "returncode":p.returncode,"diagnostic_categories":categories,
                        "context":diagnostic_context(diagnostic,paths)}
                if result["status"] == "compiled":
                    result["labels"] = audit(framework, target, compiled)
                    result["binary_sha256"] = hashlib.sha256(compiled.read_bytes()).hexdigest()
                    if on_strict_compile is not None and result["labels"].get("passed"):
                        on_strict_compile(compiled)
                if "neverallow check failed" in diagnostic or "neverallowx check failed" in diagnostic:
                    result["context"]["assertion_summary"] = assertion_summary(diagnostic, paths)
                    if conflicts is not None:
                        details = {}
                        conflicts.update(restrictions(p.stdout.decode(errors="replace"), details) or {})
                        result["context"]["restriction_review"] = details
            except (OSError,subprocess.TimeoutExpired) as e:
                result={"status":"compiler_unavailable_or_timeout","error":type(e).__name__}
            result.update({"vendor_mapping_version":version,"genfs_version":genfs,
                           "unselected_oem_fragments":extras,
                           "inputs":[{"file":str(x.relative_to(framework if x.is_relative_to(framework) else target)),
                                      "sha256":hashlib.sha256(x.read_bytes()).hexdigest()} for x in paths]})
    result["compile_id"] = uuid.uuid4().hex
    result["scope"]="Host secilc; standard Android 17 split-policy inputs; not a runtime or boot verdict"
    output.write_text(json.dumps(result,indent=2)+"\n")
    return result

def report_status(result, role):
    summary = {key: result[key] for key in ("status", "returncode", "context", "labels", "diagnostic_categories") if key in result}
    print(f"::notice title=Policy {role}::"+json.dumps(summary),flush=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role",choices=("base","donor","compile"))
    parser.add_argument("--archive",type=Path)
    parser.add_argument("--consume", action="store_true", help="Delete temporary ZIP after verified unpack")
    parser.add_argument("--work",required=True,type=Path)
    parser.add_argument("--framework",required=True,type=Path)
    parser.add_argument("--target",type=Path)
    parser.add_argument("--output",type=Path)
    a=parser.parse_args()
    if a.role=="base": collect_base(a.archive,a.work,a.framework,a.consume)
    elif a.role=="donor": collect_donor(a.archive,a.work,a.framework,a.consume)
    else:
        result = compile_policy(a.framework,a.target,a.work,a.output)
        role = a.output.stem if a.output.stem in ("distribution", "control", "hybrid") else "experiment"
        report_status(result, role)

if __name__=="__main__":
    main()

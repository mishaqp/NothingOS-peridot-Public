"""Read-only native dependency comparison for peridot and donor init services."""
import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path
from tools.interface_research import Reader, scan
from tools.policy_preflight import read_policy
from tools.payload_extract import unpack_zip, manifest, extract_partition
from tools.super_research import merge, read_lp, select, extract

FRAMEWORK=("system","product","system_ext")
HARDWARE=("vendor","odm")
LIBNAME=re.compile(r"[A-Za-z0-9_.+@-]+\.so(?:\.[0-9]+)*\Z")
SAFE_PATH=re.compile(r"/[A-Za-z0-9_.+@/-]+\Z")
LIBDIRS=("", "/hw", "/egl", "/vndk", "/vndk-sp", "/soundfx", "/mediacas", "/camera")

def lib_inventory(reader,part):
    result={"32":set(),"64":set()}
    coverage={}
    for root in ("","/"+part):
        for bits,dirname in (("32","lib"),("64","lib64")):
            for suffix in LIBDIRS:
                path=root+"/"+dirname+suffix
                names=reader.list(path)
                coverage[path]=None if names is None else len(names)
                if names is not None:
                    result[bits].update(n for n in names if LIBNAME.fullmatch(n))
    return {k:sorted(v) for k,v in result.items()},coverage

def readelf(data):
    kind=re.search(r"^\s*Class:\s+ELF(32|64)\s*$",data,re.M)
    machine=re.search(r"^\s*Machine:\s+(.*?)\s*$",data,re.M)
    if not kind or not machine:
        return None
    needed=sorted(set(re.findall(r"\(NEEDED\)\s+Shared library:\s*\[([^\]]+)\]",data)))
    if any(not LIBNAME.fullmatch(n) for n in needed):
        raise ValueError("unexpected dependency name")
    return {"bits":kind.group(1),"machine":machine.group(1),"needed":needed}

def service_elf(reader,part,path,work):
    # Only analyse executables declared on their own partition; never execute them.
    prefixes=("/"+part+"/",)
    if not SAFE_PATH.fullmatch(path) or ".." in path.split("/") or not path.startswith(prefixes):
        return {"status":"outside_partition_or_unsupported"}
    rel=path[len(part)+1:]
    for candidate in (rel,path):
        with tempfile.TemporaryDirectory(dir=work) as d:
            binary=Path(d)/"input"
            try:
                read_policy(reader,candidate,binary)
                with binary.open("rb") as f:
                    if f.read(4)!=b"\x7fELF":
                        continue
                p=subprocess.run(["readelf","-h","-d",str(binary)],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                 text=True,errors="replace",timeout=30)
                parsed=readelf(p.stdout) if p.returncode==0 else None
                if parsed:
                    return dict(parsed,status="parsed")
            except (OSError,ValueError,subprocess.TimeoutExpired):
                continue
    return {"status":"not_read_or_not_elf"}

def inspect_partition(image,part,work):
    reader=Reader(image)
    libraries,coverage=lib_inventory(reader,part)
    services=scan(image,part)["init_services"]
    parsed={}
    for path in sorted(set(services.values())):
        parsed[path]=service_elf(reader,part,path,work)
    print("Native inventory:",part,"services",len(parsed),"ELF parsed",sum(x["status"]=="parsed" for x in parsed.values()),flush=True)
    return {"libraries":libraries,"directory_coverage":coverage,"service_executables":parsed}

def collect_base(archive,work):
    result={}
    payload=work/"payload.bin"
    unpack_zip(archive,payload)
    archive.unlink()
    with payload.open("rb") as f:
        parts,offset,block=manifest(f)
        for part in FRAMEWORK+HARDWARE:
            with tempfile.TemporaryDirectory(dir=work) as d:
                image=Path(d)/"image"
                sha=extract_partition(f,parts[part],offset,block,image)
                result[part]=dict(inspect_partition(image,part,work),image_sha256=sha)
    payload.unlink()
    return result

def collect_donor(archive,work):
    result={}
    raw=work/"super.raw"
    merge(archive,raw)
    archive.unlink()
    with raw.open("rb") as f:
        layout=read_lp(f,raw.stat().st_size)
        for part in FRAMEWORK:
            name=select(layout["partitions"],part)
            if not name:
                raise ValueError("missing donor framework partition")
            with tempfile.TemporaryDirectory(dir=work) as d:
                image=Path(d)/"image"
                with image.open("xb") as dest:
                    sha=extract(f,layout["partitions"][name]["extents"],dest)
                result[part]=dict(inspect_partition(image,part,work),image_sha256=sha)
    raw.unlink()
    return result

def names(reports,bits,parts):
    return {n for part in parts for n in reports[part]["libraries"][bits]}

def compare(base,donor):
    loss=[]
    gains=[]
    unknown=[]
    parsed=0
    for part in HARDWARE:
        for path,service in base[part]["service_executables"].items():
            if service["status"]!="parsed":
                unknown.append({"partition":part,"path":path,"status":service["status"]})
                continue
            parsed+=1
            bits=service["bits"]
            hardware=names(base,bits,HARDWARE)
            original=hardware|names(base,bits,FRAMEWORK)
            hybrid=hardware|names(donor,bits,FRAMEWORK)
            for dep in service["needed"]:
                if dep in original and dep not in hybrid:
                    loss.append({"partition":part,"service":path,"abi":bits,"needed":dep,
                                 "original_providers":[p for p in FRAMEWORK if dep in base[p]["libraries"][bits]]})
                elif dep not in original and dep in hybrid:
                    gains.append({"partition":part,"service":path,"abi":bits,"needed":dep})
    donor_review=[]
    for part in FRAMEWORK:
        for path,service in donor[part]["service_executables"].items():
            if service["status"]!="parsed":
                continue
            bits=service["bits"]
            available=names(base,bits,HARDWARE)|names(donor,bits,FRAMEWORK)
            not_seen=sorted(set(service["needed"])-available)
            if not_seen:
                donor_review.append({"partition":part,"service":path,"abi":bits,"not_seen":not_seen})
    return {"status":"HOLD — NOT FLASHABLE","summary":{"target_service_elfs_parsed":parsed,
            "target_services_unparsed":len(unknown),"observed_library_name_losses":len(loss),
            "observed_library_name_gains":len(gains),"donor_services_with_unseen_dependencies":len(donor_review)},
            "dependency_losses":loss,"dependency_gains":gains,"unparsed_target_services":unknown,
            "donor_service_review":donor_review,"limits":["Basename presence in selected lib directories only; not linker namespace, SONAME, symbol/version, transitive, dlopen or APEX resolution.",
            "Unseen or lost library names are investigation candidates, not proven linker failures.",
            "No proprietary executable or library is published."],"flash_allowed":False}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("role",choices=("base","donor","compare"))
    a.add_argument("input",type=Path)
    a.add_argument("--work",type=Path)
    a.add_argument("--base",type=Path)
    a.add_argument("--output",required=True,type=Path)
    o=a.parse_args()
    if o.role=="compare":
        result=compare(json.loads(o.base.read_text()),json.loads(o.input.read_text()))
        print(result["summary"],flush=True)
    else:
        result=(collect_base if o.role=="base" else collect_donor)(o.input,o.work)
    o.output.write_text(json.dumps(result,indent=2)+"\n")

if __name__=="__main__":
    main()

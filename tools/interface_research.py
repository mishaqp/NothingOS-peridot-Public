"""Read VINTF, SELinux version/mapping and init metadata; no runtime compatibility claim."""
import argparse
import hashlib
import json
import re
import resource
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from tools.super_research import merge,read_lp,select,extract,properties
from tools.payload_extract import unpack_zip,manifest,extract_partition
from tools.probe_donor import detect

MAX_FILE=2*1024*1024
SAFE=re.compile(r"[A-Za-z0-9_.@+-]{1,200}\Z")

def command(args):
    with tempfile.TemporaryFile() as output:
        def limit():
            resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_FILE,MAX_FILE))
        try:
            r=subprocess.run(args,stdout=output,stderr=subprocess.DEVNULL,timeout=30,preexec_fn=limit)
        except (OSError,subprocess.TimeoutExpired):
            return None
        output.seek(0)
        data=output.read(MAX_FILE)
        return data if r.returncode==0 and len(data)<MAX_FILE else None

class Reader:
    def __init__(self,img):
        self.img=str(img)
        with open(img,"rb") as f:
            self.format=detect(f.read(8192))["format"]

    def list(self,path):
        if self.format=="erofs":
            raw=command(["dump.erofs","--ls","--path="+path,self.img])
            if raw is None:
                return None
            names=[]
            started=False
            for line in raw.decode(errors="replace").splitlines():
                if re.fullmatch(r"\s*NID\s+TYPE\s+FILENAME\s*",line):
                    started=True
                    continue
                if started:
                    row=line.split(maxsplit=2)
                    if len(row)==3 and row[0].isdigit() and SAFE.fullmatch(row[2]) and row[2] not in (".",".."):
                        names.append(row[2])
            return sorted(set(names)) if started else None
        if self.format=="ext4":
            raw=command(["debugfs","-R","ls -p "+path,self.img])
            if raw is None:
                return None
            rows=[ln.split("/") for ln in raw.decode(errors="replace").splitlines() if ln.startswith("/")]
            return sorted({r[5] for r in rows if len(r)>6 and SAFE.fullmatch(r[5]) and r[5] not in (".","..")}) if rows else None
        return None

    def read(self,path):
        if self.format=="erofs":
            return command(["dump.erofs","--cat","--path="+path,self.img])
        if self.format=="ext4":
            return command(["debugfs","-R","cat "+path,self.img])
        return None

def parse_xml(raw):
    if not raw or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        return None
    try:
        root=ET.fromstring(raw)
    except ET.ParseError:
        return None
    if root.tag not in ("manifest","compatibility-matrix"):
        return None
    hals=[]
    for h in root.findall("hal"):
        n=h.findtext("name")
        if not n:
            continue
        hals.append({"name":n,"format":h.get("format","hidl"),
            "optional":h.get("optional"),"versions":[e.text for e in h.findall("version") if e.text],
            "interfaces":[{"name":i.findtext("name"),"instances":[e.text for e in i.findall("instance") if e.text],
                           "regex_instances":[e.text for e in i.findall("regex-instance") if e.text]} for i in h.findall("interface")],
            "fqnames":[e.text for e in h.findall("fqname") if e.text]})
    return {"kind":root.tag,"type":root.get("type"),"level":root.get("level"),
            "target_level":root.get("target-level"),"hals":hals}

def scan(img,part):
    r=Reader(img)
    roots=["","/system"] if part=="system" else ["","/"+part]
    vintf,pol,service,coverage={},{},{},{}
    for root in roots:
        for directory in ("etc/vintf","etc/vintf/manifest","etc/vintf/compatibility_matrix",
                          "etc/selinux","etc/selinux/mapping","etc/init","etc/init/hw"):
            path=root+"/"+directory
            files=r.list(path)
            coverage[path]=None if files is None else len(files)
            if files is None:
                # Probe conventional filenames, but never claim directory completeness.
                files=["manifest.xml","compatibility_matrix.xml"] if directory=="etc/vintf" else []
            for n in files:
                p=path+"/"+n
                if directory.startswith("etc/vintf") and n.endswith(".xml"):
                    result=parse_xml(r.read(p))
                    if result:
                        vintf[p]=result
                elif directory.startswith("etc/selinux") and (n.endswith(".cil") or n.endswith(".sha256") or n=="plat_sepolicy_vers.txt"):
                    raw=r.read(p)
                    pol[p]={"present":True,"sha256":hashlib.sha256(raw).hexdigest() if raw else None}
                    if n=="plat_sepolicy_vers.txt" and raw and re.fullmatch(rb"[0-9.]+\s*",raw):
                        pol[p]["version"]=raw.decode().strip()
                elif directory.startswith("etc/init") and n.endswith(".rc"):
                    raw=r.read(p)
                    if raw:
                        for line in raw.decode(errors="replace").splitlines():
                            match=re.match(r"^service\s+([\w.@-]+)\s+(/[^\s]+)",line)
                            if match:
                                service[match[1]]=match[2]
    return {"format":r.format,"properties":properties(img,r.format),"vintf":vintf,"selinux":pol,
            "init_services":service,"directory_coverage":coverage}

def donor(archive,work):
    raw=Path(work)/"super.raw"
    merge(archive,raw)
    Path(archive).unlink()
    result={}
    with raw.open("rb") as f:
        layout=read_lp(f,raw.stat().st_size)
        for p in ("system","product","system_ext"):
            k=select(layout["partitions"],p)
            if not k:
                raise ValueError("missing or ambiguous donor partition "+p)
            with tempfile.TemporaryDirectory(dir=work) as d:
                image=Path(d)/"part.img"
                with image.open("xb") as dst:
                    sha=extract(f,layout["partitions"][k]["extents"],dst)
                result[p]=scan(image,p)
                result[p]["image_sha256"]=sha
                print("Scanned donor",p,flush=True)
    raw.unlink()
    return result

def base(archive,work):
    payload=Path(work)/"payload.bin"
    unpack_zip(archive,payload)
    Path(archive).unlink()
    result={}
    with payload.open("rb") as f:
        partitions,offset,block=manifest(f)
        for p in ("vendor","odm"):
            if p not in partitions:
                raise ValueError("missing target "+p)
            with tempfile.TemporaryDirectory(dir=work) as d:
                image=Path(d)/"part.img"
                sha=extract_partition(f,partitions[p],offset,block,image)
                result[p]=scan(image,p)
                result[p]["image_sha256"]=sha
                print("Scanned base",p,flush=True)
    payload.unlink()
    return result

def docs(parts,kind,typ):
    return [dict(doc,partition=p,path=path) for p,r in parts.items() for path,doc in r["vintf"].items()
            if doc["kind"]==kind and doc["type"]==typ]

def compare(d,b):
    fm=docs(d,"compatibility-matrix","framework")
    dm=docs(b,"manifest","device")
    fmanifest=docs(d,"manifest","framework")
    dmatrix=docs(b,"compatibility-matrix","device")
    levels=sorted({x["target_level"] for x in dm if x["target_level"]})
    # Name+transport triage only. Do not equate name presence to libvintf compatibility.
    def match(req,provided,level=None):
        keys={(h["name"],h["format"]) for doc in provided for h in doc["hals"]}
        candidates={}
        for doc in req:
            if level and doc["level"] not in (None,level):
                continue
            for h in doc["hals"]:
                k=(h["name"],h["format"])
                row=candidates.setdefault(k,{"name":k[0],"format":k[1],"declared_optional":[],"sources":[]})
                row["declared_optional"].append(h["optional"])
                row["sources"].append(doc["partition"]+":"+doc["path"])
        return {"requirements_seen":len(candidates),"providers_seen":len(keys),
                "not_found_by_name":[v for k,v in sorted(candidates.items()) if k not in keys],
                "present_by_name":sum(k in keys for k in candidates)}
    ver=sorted({v["version"] for r in b.values() for v in r["selinux"].values() if "version" in v})
    mappings=sorted({Path(p).name for r in d.values() for p in r["selinux"] if "/mapping/" in p})
    return {"target_fcm_levels":levels,"framework_to_device":match(fm,dm,levels[0] if len(levels)==1 else None),
            "device_to_framework":match(dmatrix,fmanifest),
            "vendor_policy_versions":ver,"donor_mapping_filenames":mappings,
            "mapping_presence":{v:v+".cil" in mappings for v in ver},
            "verdict":"STATIC TRIAGE ONLY — not libvintf, policy compile, or runtime validation",
            "limits":["Directory readers may miss SKU or APEX manifests; inspect coverage.",
                      "HAL versions, instances, regexes, FCM inheritance and kernel requirements are not resolved.",
                      "SELinux mapping presence is not a successful policy compilation.",
                      "Init service declarations only, no executable or ELF dependency validation."]}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("role",choices=("donor","base","compare"))
    a.add_argument("input")
    a.add_argument("--work")
    a.add_argument("--base")
    a.add_argument("--output",required=True)
    o=a.parse_args()
    if o.role=="compare":
        d=json.loads(Path(o.input).read_text()); b=json.loads(Path(o.base).read_text())
        result=compare(d,b)
    else:
        result=(donor if o.role=="donor" else base)(o.input,o.work)
    Path(o.output).write_text(json.dumps(result,indent=2)+"\n")

if __name__=="__main__":
    main()

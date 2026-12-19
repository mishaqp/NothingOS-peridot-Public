"""Plan device-specific adaptation from verified interface metadata without modifying ROMs."""
import argparse
import json
import tempfile
from pathlib import Path
from tools.interface_research import scan, docs, compare
from tools.payload_extract import unpack_zip, manifest, extract_partition

def baseline(archive,work):
    payload=Path(work)/"payload.bin"
    unpack_zip(archive,payload)
    Path(archive).unlink()
    result={}
    with payload.open("rb") as f:
        partitions,offset,block=manifest(f)
        for p in ("system","product","system_ext"):
            if p not in partitions:
                raise ValueError("missing target framework "+p)
            with tempfile.TemporaryDirectory(dir=work) as d:
                image=Path(d)/"part.img"
                sha=extract_partition(f,partitions[p],offset,block,image)
                result[p]=scan(image,p)
                result[p]["image_sha256"]=sha
                print("Verified and scanned target",p,flush=True)
    payload.unlink()
    return result

def keys(parts,kind,typ):
    return {(h["name"],h["format"]) for doc in docs(parts,kind,typ) for h in doc["hals"]}

def all_services(parts):
    services={}
    for partition,report in parts.items():
        for name,path in report.get("init_services",{}).items():
            services.setdefault(name,[]).append({"partition":partition,"path":path})
    return services

def classify(d,b,target=None):
    observed=compare(d,b)
    provides=keys(b,"manifest","device")
    formats={}
    for n,f in provides:
        formats.setdefault(n,set()).add(f)
    reference=compare(target,b) if target is not None else None
    ref_missing={(r["name"],r["format"]) for r in reference["framework_to_device"]["not_found_by_name"]} if reference else set()
    ref_requirements=keys(target,"compatibility-matrix","framework") if target is not None else set()
    rows=[]
    for gap in observed["framework_to_device"]["not_found_by_name"]:
        n,f=gap["name"],gap["format"]
        category=("other transport observed" if formats.get(n) else "not observed")
        if reference is None:
            relation="baseline framework not scanned"
        elif (n,f) in ref_missing:
            relation="also absent in baseline name triage"
        elif (n,f) in ref_requirements:
            relation="declared in baseline (review FCM selection)"
        else:
            relation="donor-only declaration in scanned metadata"
        action="inspect client transport/version and compatibility shim feasibility" if formats.get(n) else "inspect actual client usage; retain target implementation"
        rows.append(dict(gap,target_formats=sorted(formats.get(n,[])),category=category,
                         baseline_relation=relation,action=action))
    ds,bs=all_services(d),all_services(b)
    collision=[{"name":n,"donor":ds[n],"target":bs[n]} for n in sorted(ds.keys()&bs.keys())]
    donor_mapping=observed["mapping_presence"]
    # Presence alone is not compilation or bootability.
    return {"status":"HOLD — no flashable output, no automatic interface edits",
        "summary":{"target_fcm":observed["target_fcm_levels"],
                   "names_present":observed["framework_to_device"]["present_by_name"],
                   "names_missing":len(rows),
                   "alternate_transport":sum(r["category"]=="other transport observed" for r in rows),
                   "unique_init_name_collisions":len(collision),
                   "reverse_names_present":observed["device_to_framework"]["present_by_name"],
                   "reverse_names_missing":len(observed["device_to_framework"]["not_found_by_name"]),
                   "selinux_mapping_presence":donor_mapping,
                   "baseline_comparison_available":reference is not None,
                   "baseline_missing":None if reference is None else len(ref_missing)},
        "interface_review":rows,"init_name_collisions":collision,
        "adaptation_rules":["Preserve peridot boot, init_boot, vendor_boot, dtbo, modem, vbmeta, vendor, odm and kernel modules.",
                            "Do not replace VINTF matrices wholesale or remove HAL requirements based on names alone.",
                            "Keep SELinux enforcing; require compatible CIL policy compilation.",
                            "Require native client and service version/instance verification before a patch is approved.",
                            "No flashable image or proprietary payload may be published."],
        "limitations":["Name+format heuristic, not libvintf; APEX/SKU, overrides, versions, instance regex, kernel not resolved.",
                       "A gap shared with baseline is not proof of optionality.",
                       "No duplicate parsed service names is not a full init dependency check."]}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    sub=a.add_subparsers(dest="cmd",required=True)
    b=sub.add_parser("baseline")
    b.add_argument("archive")
    b.add_argument("--work",required=True)
    b.add_argument("--output",required=True)
    c=sub.add_parser("plan")
    c.add_argument("donor")
    c.add_argument("base")
    c.add_argument("--baseline")
    c.add_argument("--output",required=True)
    o=a.parse_args()
    if o.cmd=="baseline":
        r=baseline(o.archive,o.work)
    else:
        def load(p): return json.loads(Path(p).read_text())
        r=classify(load(o.donor),load(o.base),load(o.baseline) if o.baseline else None)
    Path(o.output).write_text(json.dumps(r,indent=2)+"\n")
    if o.cmd=="plan":
        print(json.dumps(r["summary"],indent=2))

if __name__=="__main__":
    main()

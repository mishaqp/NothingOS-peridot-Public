"""Verify a pinned A/B OTA container and derive a NON-FLASHABLE peridot partition plan."""
import argparse
import base64
from datetime import date
import hashlib
import json
import re
import struct
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from tools.compare_ota import payload_manifest, LIMIT, digest
from tools.payload_extract import BASE_SHA, extract_partition, manifest
from tools.recovery_storage import (DYNAMIC, PROTO, check_paths, check_storage_profile, check_update_flags,
                                    inspect_fstab, inspect_logical_image, payload_storage, ramdisk_fstabs,
                                    vendor_fstab)

CANDIDATES = ("system","product","system_ext")
DONOR_REPORT_SHA = "c842f4dd044fb78d6c04e26e84fdbde007f46a17a94e358076ec4ed4f3965bca"
META = "META-INF/com/android/metadata"
PROPS = "payload_properties.txt"

def kv(archive,name):
    with archive.open(name) as stream:
        raw = stream.read(65537)
    if len(raw)>65536:
        raise ValueError("metadata exceeds limit")
    result={}
    for line in raw.decode("utf-8").splitlines():
        if not line.strip():
            continue
        key,sep,value=line.partition("=")
        if not sep or not key or key in result:
            raise ValueError("malformed or duplicate metadata key")
        result[key]=value.strip()
    return result

def entry_offset(raw,info):
    raw.seek(info.header_offset)
    header=raw.read(30)
    if len(header)!=30:
        raise ValueError("truncated ZIP header")
    sig,_,flags,method,_,_,_,_,_,name_size,extra_size=struct.unpack("<I5H3I2H",header)
    if sig!=0x04034b50 or method!=zipfile.ZIP_STORED or info.compress_type!=zipfile.ZIP_STORED or flags&1:
        raise ValueError("streamed entry is not plain stored ZIP data")
    if raw.read(name_size) != info.filename.encode("ascii") or flags != info.flag_bits:
        raise ValueError("inconsistent local ZIP entry")
    return info.header_offset+30+name_size+extra_size

def check_stream_table(raw,archive,table,metadata_span):
    # AOSP uses basename tokens for stored entries and a virtual header token.
    entries={}
    for info in archive.infolist():
        label=PurePosixPath(info.filename).name
        entries.setdefault(label,[]).append(info)
    seen=set()
    for item in table.split(","):
        token,offset,size=item.split(":")
        if token in seen or not offset.isdecimal() or not size.isdecimal():
            raise ValueError("bad streaming offset token")
        seen.add(token)
        if token=="payload_metadata.bin":
            expected=metadata_span
        else:
            matches=entries.get(token,[])
            if len(matches)!=1:
                raise ValueError("ambiguous streaming ZIP entry")
            entry=matches[0]
            expected=(entry_offset(raw,entry),entry.file_size)
        if (int(offset),int(size))!=expected:
            raise ValueError("streaming offset mismatch for "+token)
    if not {"payload.bin",PROPS,"metadata"}<=seen:
        raise ValueError("streaming table missing required entries")
    return sorted(seen)

def inspect_ota(path,expected_sha):
    if digest(path)!=expected_sha:
        raise ValueError("OTA archive SHA mismatch")
    with zipfile.ZipFile(path) as archive, open(path,"rb") as raw:
        names=archive.namelist()
        check_paths(archive.infolist())
        meta,props=kv(archive,META),kv(archive,PROPS)
        proto = None
        if PROTO in names:
            if archive.getinfo(PROTO).file_size > 1024**2:
                raise ValueError("oversized OTA protobuf")
            proto = archive.read(PROTO)
        protobuf_checked = check_update_flags(meta, props, proto)
        if meta.get("ota-type")!="AB" or "peridot" not in re.split(r"[,| ]+",meta.get("pre-device","")):
            raise ValueError("not a peridot A/B OTA")
        info=archive.getinfo("payload.bin")
        offset=entry_offset(raw,info)
        with archive.open(info) as s:
            header=s.read(24)
            if len(header)!=24:
                raise ValueError("short payload")
            magic,major,manifest_bytes,signature_bytes=struct.unpack(">4sQQI",header)
            if magic!=b"CrAU" or major!=2 or not 0<manifest_bytes<=LIMIT or signature_bytes>LIMIT:
                raise ValueError("unsupported payload header")
            manifest=s.read(manifest_bytes)
            if len(manifest)!=manifest_bytes or not signature_bytes:
                raise ValueError("missing metadata or metadata signature")
            storage = payload_storage(manifest, meta)
            storage["protobuf_checked"] = protobuf_checked
            metadata_size=len(header)+len(manifest)
            if metadata_size+signature_bytes>info.file_size:
                raise ValueError("metadata outside payload")
            metadata_hash=hashlib.sha256(header+manifest).digest()
            full_hash=hashlib.sha256(header+manifest)
            total=metadata_size
            for chunk in iter(lambda:s.read(1024*1024),b""):
                full_hash.update(chunk)
                total+=len(chunk)
        actual={"METADATA_SIZE":str(metadata_size),"FILE_SIZE":str(total),
                "METADATA_HASH":base64.b64encode(metadata_hash).decode(),
                "FILE_HASH":base64.b64encode(full_hash.digest()).decode()}
        if total!=info.file_size or any(props.get(k)!=v for k,v in actual.items()):
            raise ValueError("payload property size or hash mismatch")
        with archive.open(info) as s:
            layout=payload_manifest(s)
        if layout["minor_version"]!=0 or layout["partial_update"] or any(p["has_old_info"] for p in layout["partitions"].values()):
            raise ValueError("not a full standalone payload")
        tables={}
        for key in ("ota-streaming-property-files","ota-property-files"):
            if key in meta:
                tables[key]=check_stream_table(raw,archive,meta[key],(offset,metadata_size+signature_bytes))
        if not tables or "payload_metadata.bin" not in tables.get("ota-property-files",[]):
            raise ValueError("missing A/B property files table")
        return {"sha256":expected_sha,"device":meta["pre-device"],"ota_type":meta["ota-type"],
                "sdk":meta.get("post-sdk-level"),"security_patch":meta.get("post-security-patch-level"),
                "build":meta.get("post-build"),"build_incremental":meta.get("post-build-incremental"),
                "payload_size":total,"metadata_size":metadata_size,
                "metadata_signature_bytes":signature_bytes,"payload_hash_checked":True,
                "metadata_hash_checked":True,"streaming_offsets_checked":tables,
                "layout":layout,"storage":storage,"signature_cryptographically_verified":False}

def plan(base,donor):
    layout=base["layout"]
    parts=layout["partitions"]
    sources={}
    for part,item in parts.items():
        size=item["size"]
        if not isinstance(size,int) or size<0:
            raise ValueError("missing partition size")
        row={"base_bytes":size,"planned_bytes":size,"source":"verified peridot base"}
        if part in CANDIDATES:
            d=donor["inspected"][part]
            if d["format"]!="erofs" or not isinstance(d["size"],int) or d["size"]<=0:
                raise ValueError("invalid donor partition metadata")
            row.update(planned_bytes=d["size"],source="donor candidate; requires adaptation",
                       donor_original_sha256=d["sha256"])
        sources[part]=row
    if not set(CANDIDATES)<=set(sources):
        raise ValueError("missing framework candidates in base")
    groups=[]
    seen=set()
    for g in layout["groups"]:
        members=g["partitions"]
        if len(set(members))!=len(members) or seen.intersection(members) or not set(members)<=set(sources):
            raise ValueError("invalid dynamic partition group members")
        seen.update(members)
        limit=g["max_size"]
        if not isinstance(limit,int) or limit<=0:
            raise ValueError("missing group size")
        total=sum(sources[p]["planned_bytes"] for p in members)
        groups.append({"name":g["name"],"max_bytes":limit,"candidate_bytes":total,"remaining_bytes":limit-total,
                       "capacity_only":total<=limit})
    if not set(CANDIDATES)<=seen:
        raise ValueError("framework candidates outside declared dynamic groups")
    donor_patch=donor["inspected"]["system"]["properties"].get("ro.build.version.security_patch")
    return {"status":"HOLD — NOT FLASHABLE","target":"peridot","intended_installer":"full A/B OTA ZIP for compatible OrangeFox recovery",
            "partition_plan":sources,"groups":groups,
            "security_patch_review":{"base":base.get("security_patch"),"donor_system":donor_patch,
                                      "older_donor":bool(base.get("security_patch") and donor_patch and donor_patch<base["security_patch"])},
            "required_before_build":["Exact installed baseline, recovery version and accepted OTA signing keys",
                                     "VINTF and enforcing SELinux compatibility for the actual candidate",
                                     "Native dependencies and hardware services",
                                     "Generate target-files, AVB chain and signed payload using correct peridot configuration",
                                     "Verify dynamic snapshot capacity, recovery acceptance and device boot"],
            "flash_allowed":False,"no_generated_payload":True}

def check_preservation(base, candidate):
    """Reject hardware substitutions in a local full OTA manifest before device testing."""
    original = base["layout"]["partitions"]
    proposed = candidate["layout"]["partitions"]
    if candidate["device"] != "peridot" or candidate["sdk"] != "37":
        raise ValueError("candidate must target peridot SDK 37")
    for ota in (base, candidate):
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", ota.get("security_patch") or ""):
            raise ValueError("missing or malformed security patch level")
    if date.fromisoformat(candidate["security_patch"]) < date.fromisoformat(base["security_patch"]):
        raise ValueError("candidate declares older security patch level")
    if set(original) != set(proposed):
        raise ValueError("candidate partition set differs from pinned OTA")
    if not {"boot", "vendor", "odm", *CANDIDATES} <= original.keys():
        raise ValueError("missing essential peridot partitions")
    preserved = []
    review = []
    for part in sorted(original):
        expected, actual = original[part], proposed[part]
        if not actual.get("sha256") or not expected.get("sha256"):
            raise ValueError("missing partition digest for " + part)
        if not isinstance(actual.get("size"), int) or actual["size"] <= 0:
            raise ValueError("missing or empty candidate partition size for " + part)
        if part in CANDIDATES:
            continue
        if part in ("vbmeta", "vbmeta_system"):
            # Signed descriptors can change with framework images. Never infer trust here.
            review.append(part)
            continue
        if expected["size"] != actual["size"] or expected["sha256"] != actual["sha256"]:
            raise ValueError("changed protected peridot partition: " + part)
        preserved.append(part)
    # plan() models the unadapted donor sizes. Check the actual local OTA
    # separately against the pinned peridot group membership and limits.
    def groups(ota):
        items = ota["layout"]["groups"]
        result = {g["name"]: (g["max_size"], sorted(g["partitions"])) for g in items}
        if len(result) != len(items):
            raise ValueError("duplicate dynamic partition groups")
        return result

    reference = groups(base)
    if not reference or groups(candidate) != reference:
        raise ValueError("candidate dynamic partition groups differ from pinned OTA")
    remaining = {}
    for name, (limit, members) in reference.items():
        remaining[name] = limit - sum(proposed[p]["size"] for p in members)
        if remaining[name] < 0:
            raise ValueError("candidate exceeds peridot group limit: " + name)
    return {"candidate_sha256": candidate["sha256"], "remaining_group_bytes": remaining,
            "matching_manifest_partitions": preserved, "requires_avb_review": review,
            "partition_bytes_verified": False, "flash_allowed": False}


def verify_protected_bytes(archive, base, protected, *, candidate=None):
    """Reconstruct one partition at a time, keeping no image or program."""
    ramdisks, logical = {}, {}
    vendor_table = None
    with zipfile.ZipFile(archive) as ota, ota.open("payload.bin") as payload:
        parts, offset, block = manifest(payload)
        # Iterate in payload order, minimizing ZipExtFile backwards seeks.
        selected = set(protected)
        if candidate:
            selected.update(CANDIDATES)
        if not selected <= parts.keys():
            raise ValueError("missing partition in payload")
        for part in parts:
            if part not in selected:
                continue
            source = candidate if candidate and part in CANDIDATES else base
            expected = source["layout"]["partitions"][part]
            with tempfile.TemporaryDirectory() as work:
                image = Path(work)/"private.img"
                sha = extract_partition(payload, parts[part], offset, block, image)
                if sha != expected["sha256"] or image.stat().st_size != expected["size"]:
                    raise ValueError("reconstructed partition differs from reference: " + part)
                if candidate and part in DYNAMIC:
                    logical[part] = inspect_logical_image(image, part, candidate)
                if candidate and part == "vendor":
                    vendor_table = vendor_fstab(image)
                elif candidate and part in ("vendor_boot", "recovery"):
                    ramdisks[part] = ramdisk_fstabs(image, part)
    if candidate:
        if not vendor_table:
            raise ValueError("no peridot vendor fstab")
        report = inspect_fstab(vendor_table)
        if any(logical[p]["filesystem"] not in report["logical"][p] for p in DYNAMIC):
            raise ValueError("fstab does not cover reconstructed filesystem")
        report["ramdisks"] = {part: {"fstab_count": len(files), "identical_to_vendor": files == [vendor_table]}
                              for part, files in ramdisks.items()}
        return report, logical


def verify_layout(archive, base, candidate):
    result = check_preservation(base, candidate)
    check_storage_profile(base, candidate)
    protected = result["matching_manifest_partitions"]
    result["fstab"], result["logical_images"] = verify_protected_bytes(archive, base, protected,
                                                                       candidate=candidate)
    for part in ("vendor_boot", "recovery"):
        if not result["fstab"]["ramdisks"].get(part, {}).get("identical_to_vendor"):
            raise ValueError("ramdisk fstab does not match vendor")
    result["verified_protected_partitions"] = protected
    return result


def verify_candidate(archive, base, candidate):
    result = verify_layout(archive, base, candidate)
    identity = result["logical_images"]["system"].get("release_identity", {})
    if identity.get("consistent") is not True:
        raise ValueError("inconsistent peridot Android 17 build identity")
    return result


def main():
    from tools.migration import REFERENCES, candidate_check
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("base",type=Path)
    a.add_argument("donor_report",type=Path)
    a.add_argument("--out",required=True,type=Path)
    a.add_argument("--candidate", type=Path, help="Local full OTA to check against peridot")
    a.add_argument("--candidate-sha256", help="Expected digest for the local OTA")
    a.add_argument("--migration-from", choices=REFERENCES,
                   help="Offline rollback reference for a local candidate (default crdroid-20261108)")
    a.add_argument("--verify-control", action="store_true", help="Exercise preservation on the original OTA itself")
    o=a.parse_args()
    if (o.candidate is None) != (o.candidate_sha256 is None):
        a.error("--candidate and --candidate-sha256 must be supplied together")
    if o.migration_from and not o.candidate:
        a.error("--migration-from requires a local candidate")
    if digest(o.donor_report)!=DONOR_REPORT_SHA:
        raise ValueError("donor report SHA mismatch")
    b=inspect_ota(o.base,BASE_SHA)
    p=plan(b,json.loads(o.donor_report.read_text()))
    print("::notice title=Peridot storage metadata::"+json.dumps(b["storage"]), flush=True)
    p["donor_postinstall_fs_mismatch"] = sorted(
        part for part, settings in b["storage"]["postinstall"].items()
        if part in CANDIDATES and settings["filesystem"] not in ("", "erofs"))
    if o.verify_control:
        # Record contradictions on the pinned original. A local candidate must
        # always pass the additional release identity check, even for this same ZIP.
        verified = verify_layout(o.base, b, b)
        p["control_fstab"] = verified["fstab"]
        p["control_logical_images"] = verified["logical_images"]
        print("::notice title=Peridot logical images::"+json.dumps(p["control_logical_images"]), flush=True)
        print("::notice title=Postinstall mismatch if donor reused unchanged::"+
              json.dumps(p["donor_postinstall_fs_mismatch"]), flush=True)
        print("::notice title=Peridot fstab::"+json.dumps(p["control_fstab"]), flush=True)
        p["control_verified_partitions"] = verified["verified_protected_partitions"]
        print("::notice title=Verified peridot control partitions::"+json.dumps(p["control_verified_partitions"]))
    if o.candidate:
        from tools.candidate_trust import verify_ota_signatures
        candidate = inspect_ota(o.candidate, o.candidate_sha256)
        p["preservation"] = verify_candidate(o.candidate, b, candidate)
        p["candidate_signatures"] = verify_ota_signatures(o.candidate, candidate["payload_size"])
        p["migration"] = candidate_check(o.migration_from or "crdroid-20261108",
                                         candidate, p["candidate_signatures"])
    o.out.mkdir(parents=True,exist_ok=True)
    (o.out/"base-recovery-ota.json").write_text(json.dumps(b,indent=2)+"\n")
    (o.out/"recovery-partition-plan.json").write_text(json.dumps(p,indent=2)+"\n")
    print("Verified original peridot OTA hashes and streaming offsets; candidate groups:",p["groups"])
    print("Flash allowed: false")

if __name__=="__main__":
    try:
        main()
    except ValueError as error:
        # Restrict Actions annotations to static, reviewed failure categories.
        if str(error) in {"unexpected postinstall program", "missing or unreadable postinstall program",
                          "postinstall filesystem differs from actual image", "unsupported logical filesystem",
                          "system properties contradict declared OTA version", "incomplete system version properties",
                          "OTA text and protobuf streaming tables differ", "ramdisk fstab does not match vendor",
                          "unexpected data at ramdisk trailer", "fstab does not cover reconstructed filesystem"}:
            print("::error title=Peridot storage check::" + str(error))
        raise

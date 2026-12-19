"""Merge pinned Android sparse segments and inspect logical partitions, never flash."""
import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path
from tools.probe_donor import detect

DONOR_SHA = "25a6f438022f19ea14f62e1c07c6c30ddea65ca410d102c5db19a08c8c5e75d8"
SUPER_SIZE = 9663676416
CANDIDATES = ("system", "product", "system_ext")
CHUNK = 1024 * 1024
ZERO = bytes(CHUNK)
BASE = {"system":1300144128,"product":2583453696,"system_ext":1048707072,
        "odm":2381135872,"vendor":542334976,"system_dlkm":10059776,"vendor_dlkm":82010112}
BASE_LIMIT = 9122611200

def exact(f, n):
    data = f.read(n)
    if len(data) != n:
        raise ValueError("truncated input")
    return data

def reserve(used, start, end):
    if any(start < b and a < end for a,b in used):
        raise ValueError("overlapping sparse data chunks")
    used.append((start,end))

def apply_sparse(src, dst, used, expected):
    magic, major, minor, fh, ch, block, blocks, chunks, checksum = struct.unpack("<I4H4I", exact(src,28))
    if magic != 0xed26ff3a or major != 1 or not 28 <= fh <= 4096 or not 12 <= ch <= 4096:
        raise ValueError("unsupported sparse header")
    if block < 4 or block % 4 or block * blocks != expected or chunks > 100000:
        raise ValueError("unexpected sparse geometry")
    exact(src,fh-28)
    pos, crc = 0, 0
    for _ in range(chunks):
        kind, _, count, total = struct.unpack("<2H2I", exact(src,12))
        exact(src,ch-12)
        length = count * block
        if pos + length > expected:
            raise ValueError("sparse output exceeds expected size")
        if kind == 0xcac4:
            if count or total != ch+4:
                raise ValueError("invalid CRC chunk")
            value = struct.unpack("<I", exact(src,4))[0]
            if not checksum:
                raise ValueError("CRC chunk without declared checksum unsupported")
            if crc != value:
                raise ValueError("sparse CRC mismatch")
            continue
        if not count:
            raise ValueError("empty data chunk")
        if kind == 0xcac1 and total == ch+length:
            reserve(used,pos,pos+length)
            dst.seek(pos)
            remaining = length
            while remaining:
                n = min(CHUNK,remaining)
                data = exact(src,n)
                dst.write(data)
                if checksum:
                    crc = zlib.crc32(data,crc)
                remaining -= n
        elif kind == 0xcac2 and total == ch+4:
            reserve(used,pos,pos+length)
            pattern = exact(src,4)
            buf = pattern * (CHUNK//4)
            dst.seek(pos)
            remaining = length
            while remaining:
                n = min(CHUNK,remaining)
                if pattern != b"\0"*4:
                    dst.write(buf[:n])
                else:
                    dst.seek(n,1)
                if checksum:
                    crc = zlib.crc32(buf[:n],crc)
                remaining -= n
        elif kind == 0xcac3 and total == ch:
            # A hole in THIS segment must not erase data from other segments.
            if checksum:
                remaining = length
                while remaining:
                    n = min(CHUNK,remaining)
                    crc = zlib.crc32(ZERO[:n],crc)
                    remaining -= n
        else:
            raise ValueError("invalid or unsupported sparse chunk")
        pos += length
    if pos != expected or src.read(1):
        raise ValueError("invalid sparse length")
    if checksum and crc != checksum:
        raise ValueError("sparse header checksum mismatch")

def merge(archive_path, output):
    with open(archive_path,"rb") as f:
        h = hashlib.file_digest(f,"sha256").hexdigest()
    if h != DONOR_SHA:
        raise ValueError("observed donor hash mismatch")
    used = []
    with zipfile.ZipFile(archive_path) as z, open(output,"xb") as dst:
        names = [e.filename for e in z.infolist()]
        expected = [f"images/super.img.{i}" for i in range(12)]
        actual = [n for n in names if re.fullmatch(r"images/super\.img\.\d+",n)]
        if sorted(actual) != sorted(expected):
            raise ValueError("unexpected or duplicate super segments")
        dst.truncate(SUPER_SIZE)
        for n in expected:
            with z.open(n) as src:
                apply_sparse(src,dst,used,SUPER_SIZE)
            print("Merged",n,flush=True)
    return {"segments":12,"logical_bytes":SUPER_SIZE,"non_hole_bytes":sum(b-a for a,b in used)}

def at(f,off,n):
    f.seek(off)
    return exact(f,n)

def checked(data,off):
    expected = data[off:off+32]
    return hashlib.sha256(data[:off]+bytes(32)+data[off+32:]).digest()==expected

def label(b):
    s=b.split(b"\0",1)[0].decode("ascii")
    if not re.fullmatch("[a-zA-Z0-9_]{1,36}",s):
        raise ValueError("invalid LP name")
    return s

def read_lp(f, size):
    geometry = None
    for off in (4096,8192):
        chunk = at(f,off,4096)
        magic,n = struct.unpack_from("<II",chunk)
        if magic != 0x616c4467 or n!=52 or not checked(chunk[:n],8):
            continue
        g=struct.unpack_from("<III",chunk,40)
        if geometry is not None and g!=geometry:
            raise ValueError("conflicting LP geometries")
        geometry=g
    if geometry is None:
        raise ValueError("no valid geometry checksums")
    max_size,slots,logical_block = geometry
    if not 128<=max_size<=4*1024*1024 or max_size%512 or not 1<=slots<=8 or logical_block<512:
        raise ValueError("unsupported LP geometry")
    offset=12288
    # Slot 0; require valid primary or backup metadata.
    parsed=[]
    for loc in (offset,offset+max_size*slots):
        region=at(f,loc,max_size)
        magic,major,minor,hs=struct.unpack_from("<IHHI",region)
        if magic!=0x414c5030 or major!=10 or minor>2 or hs not in (128,256):
            continue
        ts=struct.unpack_from("<I",region,44)[0]
        if hs+ts>max_size or not checked(region[:hs],12):
            continue
        tables=region[hs:hs+ts]
        if hashlib.sha256(tables).digest()!=region[48:80]:
            continue
        parsed.append((region[:hs],tables))
    if not parsed:
        raise ValueError("no valid LP slot 0 metadata")
    if any(x!=parsed[0] for x in parsed[1:]):
        raise ValueError("conflicting valid LP metadata copies")
    header,tables=parsed[0]
    def table(i,width):
        off,num,entry=struct.unpack_from("<III",header,80+i*12)
        if entry!=width or num>10000 or off+num*entry>len(tables):
            raise ValueError("invalid LP table descriptor")
        return [tables[off+j*entry:off+(j+1)*entry] for j in range(num)]
    devices=table(3,64)
    if len(devices)!=1:
        raise ValueError("multi-device LP is unsupported")
    first,_,_,device_size=struct.unpack_from("<QIIQ",devices[0])
    if device_size!=size or first*512<offset+2*slots*max_size:
        raise ValueError("unexpected LP block device")
    groups=[{"name":label(r[:36]),"max_bytes":struct.unpack_from("<Q",r,40)[0]} for r in table(2,48)]
    extents=[struct.unpack("<QIQI",r) for r in table(1,24)]
    partitions={}
    used=[]
    for row in table(0,52):
        name=label(row[:36])
        attr,start,count,group=struct.unpack_from("<4I",row,36)
        if name in partitions or group>=len(groups) or start+count>len(extents):
            raise ValueError("invalid LP partition")
        vectors=[]
        for sectors,kind,target,source in extents[start:start+count]:
            n=sectors*512
            if kind==0 and source==0 and target>=first and target*512+n<=size:
                if n:
                    reserve(used,target*512,target*512+n)
                vectors.append((target*512,n))
            elif kind==1 and target==0 and source==0:
                vectors.append((None,n))
            else:
                raise ValueError("unsupported or out-of-range LP extent")
        partitions[name]={"size":sum(n for _,n in vectors),"group":groups[group]["name"],"extents":vectors}
    return {"metadata_slot":0,"valid_copies":len(parsed),"groups":groups,"partitions":partitions}

def extract(f,vectors,dst):
    h=hashlib.sha256()
    for off,n in vectors:
        if off is not None:
            f.seek(off)
        while n:
            step=min(n,CHUNK)
            data=exact(f,step) if off is not None else ZERO[:step]
            h.update(data)
            if data==ZERO[:step]:
                dst.seek(step,1)
            else:
                dst.write(data)
            n-=step
    dst.truncate(dst.tell())
    return h.hexdigest()

def select(parts,name):
    matches=[key for key in (name,name+"_a",name+"_b") if key in parts and parts[key]["size"]>0]
    return matches[0] if len(matches)==1 else None

def capacity(parts):
    donor={p:parts[select(parts,p)]["size"] if select(parts,p) else None for p in CANDIDATES}
    rows=[{"partition":p,"donor_bytes":donor[p],"base_bytes":BASE[p],
           "delta_bytes":donor[p]-BASE[p] if donor[p] is not None else None} for p in CANDIDATES]
    total=None if any(v is None for v in donor.values()) else sum(donor.values())+sum(n for p,n in BASE.items() if p not in CANDIDATES)
    return {"comparison":rows,"candidate_total_bytes":total,"target_group_limit_bytes":BASE_LIMIT,
            "remaining_bytes":None if total is None else BASE_LIMIT-total,
            "status":"unknown" if total is None else ("exceeds target group" if total>BASE_LIMIT else "within declared group limit"),
            "caveat":"Capacity only; no snapshot/alignment/AVB estimates. Donor allocated sizes, not minimized filesystem sizes."}

PROPS={"ro.build.version.release","ro.build.version.sdk","ro.build.version.security_patch",
       "ro.system.build.version.release","ro.system.build.version.sdk","ro.product.system.device",
       "ro.product.device","ro.build.fingerprint","ro.system.build.fingerprint"}

def properties(image,fmt):
    # No mounting or running donor binaries. Trusted host readers only.
    report={}
    for path in ("/build.prop","/system/build.prop","/etc/build.prop"):
        if fmt=="ext4" and shutil.which("debugfs"):
            cmd=["debugfs","-R","cat "+path,str(image)]
        elif fmt=="erofs" and shutil.which("dump.erofs"):
            cmd=["dump.erofs","--cat","--path="+path,str(image)]
        else:
            continue
        try:
            with tempfile.TemporaryFile() as output:
                import resource
                def bound():
                    resource.setrlimit(resource.RLIMIT_FSIZE,(131072,131072))
                r=subprocess.run(cmd,stdout=output,stderr=subprocess.DEVNULL,timeout=20,preexec_fn=bound)
                output.seek(0)
                data=output.read(65537)
            if r.returncode or len(data)>65536:
                continue
            for line in data.decode("utf-8",errors="replace").splitlines():
                key,sep,value=line.partition("=")
                if sep and key in PROPS and len(value)<=512:
                    report[key]=value
        except (OSError,subprocess.TimeoutExpired):
            pass
    return report

def inspect_super(super_path,work):
    with open(super_path,"rb") as f:
        size=Path(super_path).stat().st_size
        layout=read_lp(f,size)
        parts=layout["partitions"]
        inspected={}
        for p in CANDIDATES:
            chosen=select(parts,p)
            if not chosen:
                inspected[p]={"status":"missing or ambiguous"}
                continue
            with tempfile.TemporaryDirectory(dir=work) as directory:
                image=Path(directory)/"partition.img"
                with image.open("xb") as out:
                    sha=extract(f,parts[chosen]["extents"],out)
                with image.open("rb") as src:
                    fmt=detect(src.read(8192))["format"]
                inspected[p]={"name":chosen,"size":image.stat().st_size,"sha256":sha,
                              "format":fmt,"properties":properties(image,fmt)}
                print("Inspected",p,fmt,flush=True)
        for part in parts.values():
            part.pop("extents")
        return {"layout":layout,"inspected":inspected,"capacity":capacity(parts),
                "verdict":"NOT FLASHABLE; no runtime, VINTF/HAL, SELinux, AVB or device validation"}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="command",required=True)
    m=sub.add_parser("merge")
    m.add_argument("archive")
    m.add_argument("super")
    m.add_argument("--report",required=True)
    i=sub.add_parser("inspect")
    i.add_argument("super")
    i.add_argument("--work",required=True)
    i.add_argument("--report",required=True)
    args=parser.parse_args()
    result=merge(args.archive,args.super) if args.command=="merge" else inspect_super(args.super,args.work)
    Path(args.report).write_text(json.dumps(result,indent=2)+"\n")

if __name__=="__main__":
    main()

"""Extract only requested full OTA partitions, validating every reconstructed image hash."""
import bz2
import hashlib
import lzma
import shutil
import struct
import zipfile
from pathlib import Path
from tools.compare_ota import one, values, name, LIMIT
from tools.super_research import exact

BASE_SHA="ca30b3021a3da688c6277eb07460a2a04d4dbf04aa4eb29661a49572c3e2e071"
OP_LIMIT=64*1024*1024

def unpack_zip(archive, payload):
    with open(archive,"rb") as f:
        if hashlib.file_digest(f,"sha256").hexdigest()!=BASE_SHA:
            raise ValueError("base archive SHA mismatch")
    with zipfile.ZipFile(archive) as z:
        if z.namelist().count("payload.bin")!=1:
            raise ValueError("missing or ambiguous payload")
        info=z.getinfo("payload.bin")
        if info.file_size>4*1024**3:
            raise ValueError("payload exceeds limit")
        with z.open(info) as src, open(payload,"xb") as dst:
            shutil.copyfileobj(src,dst,1024*1024)

def manifest(f):
    magic, major, n, sig=struct.unpack(">4sQQI",exact(f,24))
    if magic!=b"CrAU" or major!=2 or not 0<n<=LIMIT or sig>LIMIT:
        raise ValueError("unsupported payload header")
    data=exact(f,n)
    block=one(data,3,0,4096)
    if one(data,12,0,0)!=0 or block not in (4096,):
        raise ValueError("only full 4 KiB payload supported")
    parts={}
    for p in values(data,13,2):
        key=name(one(p,1,2))
        if key in parts:
            raise ValueError("duplicate partition")
        parts[key]=p
    return parts,24+n+sig,block

def decode(kind,blob,total):
    if kind==0:
        data=blob
    elif kind==1:
        d=bz2.BZ2Decompressor()
        data=d.decompress(blob,max_length=total+1)
        if not d.eof or d.unused_data:
            raise ValueError("invalid bzip2 stream")
    elif kind==8:
        d=lzma.LZMADecompressor(memlimit=256*1024*1024)
        data=d.decompress(blob,max_length=total+1)
        if not d.eof or d.unused_data:
            raise ValueError("invalid xz stream")
    elif kind in (6,7):
        if blob:
            raise ValueError("unexpected zero/discard data")
        data=None
    else:
        raise ValueError(f"unsupported OTA operation {kind}")
    if data is not None and len(data)!=total:
        raise ValueError("operation size mismatch")
    return data

def extract_partition(f,part,offset,block,out):
    info=one(part,7,2,b"")
    size=one(info,1,0)
    expected=one(info,2,2)
    if not size or size>5*1024**3 or size%block or expected is None or len(expected)!=32 or one(part,6,2):
        raise ValueError("invalid full partition metadata")
    extents=[]
    with open(out,"xb") as dst:
        dst.truncate(size)
        for op in values(part,8,2):
            kind=one(op,1,0)
            if values(op,4,2):
                raise ValueError("source-dependent operation")
            ranges=[]
            for e in values(op,6,2):
                start,count=one(e,1,0),one(e,2,0)
                if start is None or not count or (start+count)*block>size:
                    raise ValueError("invalid destination extent")
                a,b=start*block,(start+count)*block
                ranges.append((a,b))
                extents.append((a,b))
            total=sum(b-a for a,b in ranges)
            length=one(op,3,0,0)
            if not 0<total<=OP_LIMIT or length>OP_LIMIT:
                raise ValueError("invalid operation length")
            f.seek(offset+one(op,2,0,0))
            blob=exact(f,length)
            checksum=one(op,8,2,b"")
            if checksum and hashlib.sha256(blob).digest()!=checksum:
                raise ValueError("operation hash mismatch")
            data=decode(kind,blob,total)
            if data is not None:
                pos=0
                for a,b in ranges:
                    dst.seek(a)
                    dst.write(data[pos:pos+b-a])
                    pos+=b-a
        end=0
        for a,b in sorted(extents):
            if a!=end:
                raise ValueError("gap or overlap in reconstructed partition")
            end=b
        if end!=size:
            raise ValueError("incomplete partition")
    with open(out,"rb") as result:
        sha=hashlib.file_digest(result,"sha256").digest()
    if sha!=expected:
        raise ValueError("reconstructed partition SHA mismatch")
    return sha.hex()

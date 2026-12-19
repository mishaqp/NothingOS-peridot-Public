import io
import hashlib
import struct
import unittest
from tools.super_research import apply_sparse, read_lp, capacity, extract

def sparse(seq):
    chunks=[]
    for kind,n,data in seq:
        chunks.append(struct.pack("<2H2I",kind,0,n,12+len(data))+data)
    return io.BytesIO(struct.pack("<I4H4I",0xed26ff3a,1,0,28,12,4,4,len(chunks),0)+b"".join(chunks))

class SuperTests(unittest.TestCase):
    def test_merge_holes_preserved(self):
        dst=io.BytesIO(bytes(16))
        used=[]
        apply_sparse(sparse([(0xcac1,2,b"abcdefgh"),(0xcac3,2,b"")]),dst,used,16)
        apply_sparse(sparse([(0xcac3,2,b""),(0xcac2,2,b"1234")]),dst,used,16)
        self.assertEqual(dst.getvalue(),b"abcdefgh12341234")
        with self.assertRaisesRegex(ValueError,"overlapping"):
            apply_sparse(sparse([(0xcac1,2,b"abcdefgh"),(0xcac3,2,b"")]),dst,used,16)

    def test_truncated(self):
        with self.assertRaises(ValueError):
            apply_sparse(sparse([(0xcac1,4,b"a")]),io.BytesIO(),[],16)

    def test_missing_capacity(self):
        self.assertEqual(capacity({})["status"],"unknown")

    def test_capacity(self):
        parts={p+"_a":{"size":100} for p in ("system","product","system_ext")}
        self.assertEqual(capacity(parts)["status"],"within declared group limit")

    def test_lp_and_extraction(self):
        size=65536
        img=bytearray(size)
        geo=bytearray(struct.pack("<II32sIII",0x616c4467,52,bytes(32),4096,1,4096))
        geo[8:40]=hashlib.sha256(geo).digest()
        img[4096:4096+52]=geo
        img[8192:8192+52]=geo
        tables=[struct.pack("<36s4I",b"system_a",1,0,1,0),struct.pack("<QIQI",8,0,48,0),
                struct.pack("<36sIQ",b"default",0,0),struct.pack("<QIIQ36sI",48,4096,0,size,b"super",0)]
        content=b"".join(tables)
        header=bytearray(struct.pack("<IHHI32sI32s",0x414c5030,10,0,128,bytes(32),len(content),hashlib.sha256(content).digest()))
        offset=0
        for t in tables:
            header.extend(struct.pack("<III",offset,1,len(t)))
            offset+=len(t)
        header[12:44]=hashlib.sha256(header).digest()
        for start in (12288,16384):
            img[start:start+128+len(content)]=header+content
        img[24576:28672]=b"x"*4096
        stream=io.BytesIO(img)
        p=read_lp(stream,size)["partitions"]["system_a"]
        out=io.BytesIO()
        self.assertEqual(extract(stream,p["extents"],out),hashlib.sha256(b"x"*4096).hexdigest())
        self.assertEqual(out.getvalue(),b"x"*4096)

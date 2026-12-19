import unittest
import bz2
import lzma
from tools.payload_extract import decode
from tools.interface_research import parse_xml,compare

class InterfaceTest(unittest.TestCase):
    def test_decoders(self):
        data=b"abcd"*1024
        for k,b in ((0,data),(1,bz2.compress(data)),(8,lzma.compress(data))):
            self.assertEqual(decode(k,b,len(data)),data)
        with self.assertRaises(ValueError):
            decode(1,bz2.compress(data),4)

    def test_xml_and_gap(self):
        mat=parse_xml(b'<compatibility-matrix type="framework" level="7"><hal format="aidl"><name>android.hardware.camera</name><version>1</version></hal></compatibility-matrix>')
        man=parse_xml(b'<manifest type="device" target-level="7"><hal format="aidl"><name>android.hardware.audio</name></hal></manifest>')
        def part(doc): return {"vintf":{"test.xml":doc},"selinux":{}}
        r=compare({"system":part(mat)},{"vendor":part(man)})
        self.assertEqual(r["target_fcm_levels"],["7"])
        self.assertEqual(r["framework_to_device"]["not_found_by_name"][0]["name"],"android.hardware.camera")

    def test_entity_rejected(self):
        self.assertIsNone(parse_xml(b'<!DOCTYPE x [<!ENTITY x "x">]><manifest/>'))

    def test_partition_hash(self):
        import hashlib, io, tempfile
        from pathlib import Path
        from tools.payload_extract import extract_partition
        from test_compare_ota import msg, integer
        data=b"Q"*4096
        extent=integer(1,0)+integer(2,1)
        op=integer(1,0)+integer(2,0)+integer(3,len(data))+msg(6,extent)+msg(8,hashlib.sha256(data).digest())
        info=integer(1,len(data))+msg(2,hashlib.sha256(data).digest())
        part=msg(7,info)+msg(8,op)
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"part.img"
            self.assertEqual(extract_partition(io.BytesIO(data),part,0,4096,p),hashlib.sha256(data).hexdigest())
            self.assertEqual(p.read_bytes(),data)

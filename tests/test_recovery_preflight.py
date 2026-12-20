import base64
import hashlib
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from tools.compare_ota import digest
from tools.recovery_preflight import META, PROPS, inspect_ota, plan, entry_offset
from test_compare_ota import msg, integer

def fixture(path, bad_hash=False, bad_offset=False, device="peridot"):
    # Synthetic metadata-only payload, not a real install package or signature.
    names=("system","product","system_ext","vendor")
    manifest=b"".join(msg(13,msg(1,n.encode())+msg(7,integer(1,100))) for n in names)
    manifest+=msg(15,msg(1,msg(1,b"main")+integer(2,1000)+b"".join(msg(3,n.encode()) for n in names)))
    header=struct.pack(">4sQQI",b"CrAU",2,len(manifest),1)+manifest
    payload=header+b"x"
    def h(b): return base64.b64encode(hashlib.sha256(b).digest()).decode()
    properties=f"FILE_SIZE={len(payload)}\nFILE_HASH={h(payload) if not bad_hash else h(b'wrong')}\nMETADATA_SIZE={len(header)}\nMETADATA_HASH={h(header)}\n"
    def write(meta):
        with zipfile.ZipFile(path,"w") as z:
            z.writestr("payload.bin",payload)
            z.writestr(PROPS,properties)
            z.writestr(META,meta)
    def meta(items):
        t=",".join(f"{n}:{o:010d}:{s:010d}" for n,o,s in items)
        return (f"ota-type=AB\npre-device={device}\npost-sdk-level=37\npost-build-incremental=rev1\n"
                f"post-security-patch-level=2026-11-01\nota-property-files={t}\n")
    keys=("payload.bin",PROPS,"metadata","payload_metadata.bin")
    write(meta([(n,0,0) for n in keys]))
    with zipfile.ZipFile(path) as z, path.open("rb") as f:
        rows=[(label,entry_offset(f,z.getinfo(name)),z.getinfo(name).file_size) for label,name in zip(keys[:3],("payload.bin",PROPS,META))]
        rows.append(("payload_metadata.bin",rows[0][1]+int(bad_offset),len(payload)))
    write(meta(rows))

class RecoveryTests(unittest.TestCase):
    def test_hash_and_offsets(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"synthetic.zip"
            fixture(path)
            b=inspect_ota(path,digest(path))
            self.assertEqual(b["build_incremental"], "rev1")
            self.assertTrue(b["payload_hash_checked"])
            self.assertFalse(b["signature_cryptographically_verified"])
            donor={"inspected":{n:{"format":"erofs","size":200,"sha256":"0"*64,
                                   "properties":{"ro.build.version.security_patch":"2026-09-01"}}
                               for n in ("system","product","system_ext")}}
            p=plan(b,donor)
            self.assertEqual(p["groups"][0]["remaining_bytes"],300)
            self.assertEqual(p["partition_plan"]["vendor"]["planned_bytes"],100)
            self.assertTrue(p["security_patch_review"]["older_donor"])
            self.assertFalse(p["flash_allowed"])
    def test_reject_bad_hash_offset_device(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"synthetic.zip"
            for kw,err in [({"bad_hash":True},"hash mismatch"),({"bad_offset":True},"offset mismatch"),({"device":"marble"},"not a peridot")]:
                fixture(path,**kw)
                with self.assertRaisesRegex(ValueError,err):
                    inspect_ota(path,digest(path))

    def test_preserve_peridot_manifest(self):
        from copy import deepcopy
        from tools.recovery_preflight import check_preservation

        names = ("boot", "vendor_boot", "vendor", "odm", "vendor_dlkm", "modem",
                 "system", "system_ext", "product", "vbmeta")
        parts = {p: {"size": 128, "sha256": "a"*64} for p in names}
        group = {"name": "qti", "max_size": 1024,
                 "partitions": ["system", "system_ext", "product", "vendor", "odm", "vendor_dlkm"]}
        base = {"layout": {"partitions": parts, "groups": [group]}, "device": "peridot",
                "sdk": "37", "security_patch": "2026-11-01", "sha256": "c"*64}
        candidate = deepcopy(base)
        candidate["sha256"] = "d"*64
        new = candidate["layout"]["partitions"]
        new["system"]["sha256"] = "b"*64
        candidate["layout"]["groups"][0]["partitions"].reverse()
        result = check_preservation(base, candidate)
        self.assertEqual(result["candidate_sha256"], candidate["sha256"])
        self.assertEqual(result["remaining_group_bytes"], {"qti": 256})
        self.assertIn("boot", result["matching_manifest_partitions"])
        self.assertEqual(result["requires_avb_review"], ["vbmeta"])
        self.assertFalse(result["flash_allowed"])
        for part in ("boot", "vendor_boot", "vendor", "odm", "vendor_dlkm", "modem"):
            new[part]["sha256"] = "b"*64
            with self.assertRaisesRegex(ValueError, "changed protected"):
                check_preservation(base, candidate)
            new[part]["sha256"] = "a"*64
        with self.assertRaisesRegex(ValueError, "older security patch"):
            check_preservation(base, dict(candidate, security_patch="2026-09-01"))
        with self.assertRaisesRegex(ValueError, "missing or malformed"):
            check_preservation(base, dict(candidate, security_patch=None))
        for size in (None, 0, 385):
            new["system"]["size"] = size
            with self.assertRaisesRegex(ValueError, "partition size|exceeds"):
                check_preservation(base, candidate)
        new["system"]["size"] = 128
        for groups in ([], [dict(group, max_size=2048)], [dict(group, partitions=["system"])], [group, group]):
            changed = dict(candidate, layout=dict(candidate["layout"], groups=groups))
            with self.assertRaisesRegex(ValueError, "dynamic partition groups"):
                check_preservation(base, changed)
        del new["vendor"]
        with self.assertRaisesRegex(ValueError, "partition set"):
            check_preservation(base, candidate)

    def test_real_payload_extent_must_match_expected_boot_bytes(self):
        from tools.recovery_preflight import verify_protected_bytes

        data = b"x"*4096
        sha = hashlib.sha256(data).digest()
        info = integer(1, len(data)) + msg(2, sha)
        extent = integer(1, 0) + integer(2, 1)
        op = integer(1, 0) + integer(3, len(data)) + msg(6, extent)
        manifest = msg(13, msg(1, b"boot") + msg(7, info) + msg(8, op))
        header = struct.pack(">4sQQI", b"CrAU", 2, len(manifest), 1) + manifest + b"x"
        base = {"layout": {"partitions": {"boot": {"sha256": sha.hex(), "size": len(data)}}}}
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp)/"test.zip"
            for blob in (data, b"y"*4096):
                with zipfile.ZipFile(archive, "w") as ota:
                    ota.writestr("payload.bin", header + blob)
                if blob == data:
                    verify_protected_bytes(archive, base, ["boot"])
                else:
                    with self.assertRaisesRegex(ValueError, "SHA mismatch"):
                        verify_protected_bytes(archive, base, ["boot"])

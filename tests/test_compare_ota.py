import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from tools.compare_ota import compare, digest, inspect, payload_manifest

def v(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)

def msg(n, data):
    return v(n * 8 + 2) + v(len(data)) + data

def integer(n, value):
    return v(n * 8) + v(value)

def payload(size):
    part = msg(1, b"system") + msg(7, integer(1, size))
    group = msg(1, b"main") + integer(2, 1000) + msg(3, b"system")
    manifest = msg(13, part) + msg(15, msg(1, group))
    return struct.pack(">4sQQI", b"CrAU", 2, len(manifest), 0) + manifest

class CompareTest(unittest.TestCase):
    def make(self, path, device, size):
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("payload.bin", payload(size))
            z.writestr("META-INF/com/android/metadata", f"pre-device={device}\npost-sdk-level=37\n")

    def test_comparison_and_overflow(self):
        with tempfile.TemporaryDirectory() as root:
            a, b = Path(root)/"a.zip", Path(root)/"b.zip"
            self.make(a, "marble", 1200)
            self.make(b, "peridot", 500)
            donor, base = inspect(a), inspect(b, digest(b))
            r = compare(donor, base)
            self.assertEqual(r["partition_comparison"][0]["delta_bytes"], 700)
            self.assertEqual(r["checks"][-1]["status"], "overflow")
            self.assertFalse(donor["hash_verified"])
            self.assertTrue(base["hash_verified"])

    def test_bad_hash(self):
        with tempfile.TemporaryDirectory() as root:
            a = Path(root)/"a.zip"
            self.make(a, "marble", 500)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                inspect(a, "00"*32)

    def test_bad_payload(self):
        with self.assertRaises(ValueError):
            payload_manifest(io.BytesIO(b"bad"))

    def test_truncated_manifest(self):
        with self.assertRaises(ValueError):
            payload_manifest(io.BytesIO(payload(123)[:-1]))

    def test_image_zip_no_payload(self):
        with tempfile.TemporaryDirectory() as root:
            a = Path(root)/"a.zip"
            with zipfile.ZipFile(a, "w") as z:
                z.writestr("system.img", b"test")
            r = inspect(a)
            self.assertIsNone(r["payload"])
            self.assertEqual(r["image_entries"][0]["archive_member_bytes"], 4)

    def test_new_partition_hash_is_unambiguous(self):
        def parse(hashes):
            info = integer(1, 4096) + b"".join(msg(2, h) for h in hashes)
            manifest = msg(13, msg(1, b"boot") + msg(7, info))
            header = struct.pack(">4sQQI", b"CrAU", 2, len(manifest), 0)
            return payload_manifest(io.BytesIO(header + manifest))["partitions"]["boot"]
        self.assertEqual(parse([bytes(32)])["sha256"], "00"*32)
        for hashes in ([b"short"], [bytes(32), bytes(32)]):
            with self.assertRaises(ValueError):
                parse(hashes)

    def test_reject_ambiguous_size_and_dynamic_metadata(self):
        size = integer(1, 4096)
        for info, metadata in [(size + size, b""), (size, msg(15, b"") * 2)]:
            manifest = msg(13, msg(1, b"system") + msg(7, info)) + metadata
            header = struct.pack(">4sQQI", b"CrAU", 2, len(manifest), 0)
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                payload_manifest(io.BytesIO(header + manifest))

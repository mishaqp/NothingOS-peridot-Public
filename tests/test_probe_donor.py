import hashlib
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from tools.probe_donor import detect, role, probe

class ProbeTest(unittest.TestCase):
    def test_sparse(self):
        raw = struct.pack("<I4H4I", 0xed26ff3a, 1, 0, 28, 12, 4096, 32, 1, 0)
        self.assertEqual(detect(raw)["expanded_bytes"], 131072)

    def test_signatures(self):
        self.assertEqual(detect(b"\0"*1024 + b"\xe2\xe1\xf5\xe0")["format"], "erofs")
        self.assertEqual(detect(b"\0"*1080 + b"\x53\xef")["format"], "ext4")
        self.assertEqual(detect(b"\0"*4096 + b"\x67\x44\x6c\x61")["format"], "android-super-lp")
        self.assertEqual(detect(b"\x28\xb5\x2f\xfd")["format"], "zstd")

    def test_policy(self):
        self.assertEqual(role("images/system.img.zst")[1], "system research only")
        self.assertIn("never flash", role("super.img")[1])
        self.assertIn("preserve target", role("modem.img")[1])

    def test_archive(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root) / "rom.zip"
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("images/product.img.zst", b"\x28\xb5\x2f\xfd")
            sha = hashlib.sha256(p.read_bytes()).hexdigest()
            row = probe(p, sha)["entries"][0]
            self.assertEqual(row["partition_candidate"], "product")
            self.assertEqual(row["format"], "zstd")
            with self.assertRaises(ValueError):
                probe(p, "00"*32)

import hashlib
import io
import tarfile
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from tools import asteroids
from tools.device_config import plan


class AsteroidsTests(unittest.TestCase):
    def archive(self, rows):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name, body in rows:
                entry = tarfile.TarInfo(name)
                entry.size = len(body)
                if name == "link":
                    entry.type = tarfile.SYMTYPE
                archive.addfile(entry, io.BytesIO(body))
        stream.seek(0)
        return stream

    def test_only_exact_framework_data_survives(self):
        names = ["system", "system_ext", "product"]
        rows = [(p+".img", p.encode()) for p in names+["vendor", "vendor_dlkm", "odm"]]
        pins = {k: hashlib.sha256(k.encode()).hexdigest() for k in names}
        with patch.object(asteroids, "FRAMEWORK_HASHES", pins), patch.object(
                asteroids, "SIZES", {k: len(k) for k in names}):
            with tempfile.TemporaryDirectory() as work:
                tree = Path(work)
                asteroids.unpack(self.archive(rows), tree)
                self.assertEqual({p.name for p in tree.iterdir()}, {p+".img" for p in names})
            for invalid in [rows[1:], rows+rows, rows+[("link", b"xx")], rows+[("../bad", b"foo")],
                            [("system.img", b"xxxxxx"), *rows[1:]]]:
                with tempfile.TemporaryDirectory() as work, self.assertRaises(ValueError):
                    asteroids.unpack(self.archive(invalid), Path(work))

    def test_sparse_extent_bounds(self):
        m = tarfile.TarInfo("system.img")
        m.size = 100
        m.type = tarfile.GNUTYPE_SPARSE
        m.sparse = [(0, 40), (99, 1), (100, 0), (0, 0)]
        asteroids.check_extents(m)
        for ranges in [[(0, 10), (9, 1)], [(90, 11)], [(5, -1)], [(-5, 1)]]:
            m.sparse = ranges
            with self.assertRaises(ValueError):
                asteroids.check_extents(m)

    def test_new_config_needs_all_image_hashes_and_real_patch(self):
        donor = {p: {"verified_sha256": h, "props": {"ro.build.version.sdk": "37",
                  "ro.build.version.incremental": "2612091815", "ro.build.version.security_patch": "2026-12-01"}}
                 for p, h in asteroids.FRAMEWORK_HASHES.items()}
        base = {"vendor": {"props": {"ro.product.vendor.device": "peridot"}}, "product": {"props": {}}}
        with self.assertRaisesRegex(ValueError, "control does not explicitly"):
            plan(base, donor, source="asteroids")
        donor["system"]["props"]["ro.build.version.security_patch"] = "2026-09-01"
        with self.assertRaisesRegex(ValueError, "unexpected Asteroids"):
            plan(base, donor, source="asteroids")
        del donor["product"]
        with self.assertRaisesRegex(ValueError, "unverified Asteroids"):
            plan(base, donor, source="asteroids")

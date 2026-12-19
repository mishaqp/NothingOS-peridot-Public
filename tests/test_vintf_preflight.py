import gzip
from pathlib import Path
import struct
from subprocess import CompletedProcess
import tempfile
import unittest
import zipfile

from tools.vintf_preflight import kernel_metadata, validate_apex, verdict


class VintfTests(unittest.TestCase):
    def test_result_contract(self):
        for code, text, expected in [(0, "COMPATIBLE", "compatible"),
                                    (65, "INCOMPATIBLE", "incompatible"),
                                    (70, "INCOMPATIBLE", "checker_error"),
                                    (0, "", "checker_error")]:
            self.assertEqual(verdict(CompletedProcess([], code, stdout=text)), expected)

    def test_kernel_config_and_release(self):
        header = bytearray(4096)
        header[:8] = b"ANDROID!"
        struct.pack_into("<I", header, 40, 4)
        config = b"CONFIG_ARM64=y\n"
        kernel = gzip.compress(b"Linux version 5.15.99-android13 (a@b)\0IKCFG_ST" + gzip.compress(config))
        struct.pack_into("<I", header, 8, len(kernel))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"boot"
            path.write_bytes(header+kernel)
            self.assertEqual(kernel_metadata(path), ("5.15.99-android13", config))
            path.write_bytes(header+kernel[:-1])
            with self.assertRaises(ValueError):
                kernel_metadata(path)

    def test_apex_extraction_path(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"file"
            for name in (b"..", b"../out", b"a/b"):
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("apex_manifest.pb", bytes([10, len(name)]) + name)
                with self.assertRaises(ValueError):
                    validate_apex(path)

    def test_extension_is_additive_and_bound_to_observed_instances(self):
        from tools.vintf_preflight import MATRIX, aidl_instances, parse_xml, stage_extension
        entries = set(aidl_instances(parse_xml(MATRIX.read_bytes())))
        self.assertEqual(len(entries), 11)
        self.assertIn(("vendor.xiaomi.hardware.aon.IAlwaysOn/miaonservicehal", "1"), entries)
        self.assertIn(("vendor.qti.hardware.qconfig.IQConfig/default", "5"), entries)
        names = {name for name, _ in entries}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"vendor").mkdir()
            (root/"system/etc/vintf").mkdir(parents=True)
            original = root/"system/etc/vintf/compatibility_matrix.device.xml"
            original.write_bytes(b"unchanged")
            dest = root/"new"
            with self.assertRaisesRegex(ValueError, "unexpected set"):
                stage_extension(root, root, dest, set())
            with self.assertRaisesRegex(ValueError, "does not supply"):
                stage_extension(root, root, dest, names)
            xml = MATRIX.read_text().replace("compatibility-matrix", "manifest").replace('type="framework"', 'type="device"')
            (root/"vendor/manifest.xml").write_text(xml)
            stage_extension(root, root, dest, names)
            self.assertEqual((dest/"etc/vintf"/original.name).read_bytes(), b"unchanged")
            self.assertFalse((original.parent/MATRIX.name).exists())
            self.assertEqual((dest/"etc/vintf"/MATRIX.name).read_bytes(), MATRIX.read_bytes())

    def test_legacy_and_modern_odm_skus(self):
        from tools.vintf_preflight import skus
        with tempfile.TemporaryDirectory() as tmp:
            odm = Path(tmp)/"odm"
            (odm/"etc/vintf").mkdir(parents=True)
            for name in ("etc/manifest_one.xml", "etc/manifest_two.xml", "etc/vintf/manifest_two.xml"):
                (odm/name).touch()
            self.assertEqual(skus(odm), ["", "one", "two"])

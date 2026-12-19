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

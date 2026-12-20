from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch

from tools import init_verifier as verifier


class AospVerifierTests(TestCase):
    def test_uid_errors_block_even_when_both_profiles_match(self):
        message = b"No user specified for service 'vendor.service', so it would have been root.\n"
        for code in (0, 1):
            report = verifier.result(code, message*2)
            self.assertFalse(report["passed"])
            self.assertEqual(report["uid_unspecified"], ["vendor.service"])
        self.assertFalse(verifier.result(2, b"")["passed"])
        self.assertTrue(verifier.result(0, b"")["passed"])

    def test_uid_warning_blocks_even_with_zero_exit(self):
        message = b"No user specified for service 'vendor.nicmd', so it is root."
        report = verifier.result(0, message)
        self.assertEqual(report["uid_unspecified"], ["vendor.nicmd"])
        self.assertFalse(report["passed"])
        self.assertFalse(verifier.result(0, b"No user specified for service <unknown>")["passed"])

    def test_device_parser_uses_launch_api_and_rejects_unreviewed_overrides(self):
        vendor = (b"ro.product.first_api_level=34\nro.board.api_level=202604\n"
                  b"ro.board.first_api_level=34\n")
        for extra in (b"", b"ro.vendor.api_level=34\n", b"ro.product.first_api_level=34\n",
                      b"ro.board.api_level=202504\n", b"import /other.prop\n"):
            def read(image):
                class Props:
                    def read(self, path):
                        if image.name == "vendor.img" and path == "/build.prop":
                            return vendor + extra
                        return b"# test\n" if path.endswith("build.prop") else None
                return Props()
            with patch.object(verifier, "Reader", side_effect=read):
                if extra:
                    with self.assertRaisesRegex(ValueError, "vendor API"):
                        verifier.uid_profile(Path("base"), Path("donor"))
                else:
                    profile = verifier.uid_profile(Path("base"), Path("donor"))
                    self.assertEqual(profile["derived_vendor_api"], 34)
                    self.assertEqual(profile["missing_user_on_aosp"], "implicit_root_warning")
                    self.assertFalse(profile["runtime_verified"])

    def test_unavailable_contexts_block_check(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(verifier, "Reader") as cls:
            cls.return_value.list.return_value = ["test.rc"]
            cls.return_value.read.side_effect = lambda name: b"service" if name.endswith(".rc") else None
            with self.assertRaisesRegex(ValueError, "property contexts"):
                verifier.read_inputs(Path(temp), "vendor", Path("test.img"), [])

    def test_unsigned_substitute_checker_not_run(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path/"bin").mkdir()
            (path/"bin/host_init_verifier").write_bytes(b"placeholder")
            with self.assertRaises(ValueError):
                verifier.verify(path, path)

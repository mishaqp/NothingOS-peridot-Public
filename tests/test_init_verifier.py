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

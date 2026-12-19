import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from tools.apex_review import inspect, member, provider


class ApexTests(unittest.TestCase):
    def test_member_requires_exact_name_and_bounded_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp)/"apex", Path(tmp)/"payload"
            with zipfile.ZipFile(src, "w") as archive:
                archive.writestr("apex_payload.img", b"data")
            with self.assertRaises(ValueError):
                member(src, "original_apex", dst)
            with patch("tools.apex_review.MAX_BYTES", 4), self.assertRaises(ValueError):
                member(src, "apex_payload.img", dst)
            member(src, "apex_payload.img", dst)
            self.assertEqual(dst.read_bytes(), b"data")

    @patch("tools.apex_review.read_policy")
    @patch("tools.apex_review.subprocess.run")
    def test_provider_requires_correct_arch_and_soname(self, run, read):
        run.return_value.returncode = 0
        with tempfile.TemporaryDirectory() as tmp:
            for arch, name, expected in [
                ("AArch64", "libicu.so", "matching_elf"),
                ("ARM", "libicu.so", "unconfirmed_elf"),
                ("AArch64", "libfake.so", "soname_mismatch"),
            ]:
                run.return_value.stdout = f"Class: ELF64\nMachine: {arch}\n(SONAME) Library soname: [{name}]"
                self.assertEqual(provider(None, "libicu.so", tmp), expected)

    @patch("tools.apex_review.Reader")
    def test_missing_packages_stay_unconfirmed(self, reader):
        reader.return_value.list.return_value = ["unrelated.txt"]
        result = inspect("system", None)
        self.assertEqual(result["providers"], {})
        self.assertEqual(result["packages_seen"], 0)

    def test_compressed_container_with_plain_apex_suffix(self):
        import io
        from tools.apex_review import unpack_payload
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            archive = directory/"module_compressed.apex"
            inner = io.BytesIO()
            with zipfile.ZipFile(inner, "w") as original:
                original.writestr("apex_payload.img", b"fixture")
            with zipfile.ZipFile(archive, "w") as wrapper:
                wrapper.writestr("original_apex", inner.getvalue())
            self.assertEqual(unpack_payload(archive, directory).read_bytes(), b"fixture")
            with zipfile.ZipFile(archive, "a") as wrapper:
                wrapper.writestr("apex_payload.img", b"unexpected")
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                unpack_payload(archive, directory)

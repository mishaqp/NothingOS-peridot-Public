import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.resumable_download import download

DATA = b"abcdefghij"
HASH = hashlib.sha256(DATA).hexdigest()

class ResumeTests(unittest.TestCase):
    def test_partial_then_resume(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "rom.zip"
            calls = []
            def transfer(args, check):
                path = Path(args[args.index("--output") + 1])
                calls.append(args)
                if len(calls) == 1:
                    path.write_bytes(DATA[:4])
                    return subprocess.CompletedProcess(args, 18)
                self.assertIn("--continue-at", args)
                self.assertEqual(path.read_bytes(), DATA[:4])
                with path.open("ab") as f:
                    f.write(DATA[4:])
                return subprocess.CompletedProcess(args, 0)
            with patch("tools.resumable_download.subprocess.run", side_effect=transfer), patch("tools.resumable_download.time.sleep"):
                download("https://example.invalid/rom", output, len(DATA), HASH)
            self.assertEqual(output.read_bytes(), DATA)
            self.assertFalse(output.with_name("rom.zip.part").exists())

    def test_existing_partial_already_complete(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "rom.zip"
            output.with_name("rom.zip.part").write_bytes(DATA)
            with patch("tools.resumable_download.subprocess.run") as run:
                download("https://example.invalid/rom", output, len(DATA), HASH)
            run.assert_not_called()
            self.assertEqual(output.read_bytes(), DATA)

    def test_hash_mismatch_not_promoted(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "rom.zip"
            output.with_name("rom.zip.part").write_bytes(b"x" * len(DATA))
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                download("https://example.invalid/rom", output, len(DATA), HASH)
            self.assertFalse(output.exists())

    def test_range_rejected_keeps_partial(self):
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "rom.zip"
            partial = output.with_name("rom.zip.part")
            partial.write_bytes(DATA[:4])
            with patch("tools.resumable_download.subprocess.run", return_value=subprocess.CompletedProcess([], 33)):
                with self.assertRaisesRegex(ValueError, "Range"):
                    download("https://example.invalid/rom", output, len(DATA), HASH)
            self.assertEqual(partial.read_bytes(), DATA[:4])

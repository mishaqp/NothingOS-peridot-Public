"""Offline checks for pinned, non-flashable AVB build inputs."""
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from tools import strict_avb_source as avb


def sample():
    lines = ["# source preamble", avb.START.rstrip(), "BOARD_AVB_ENABLE := true", avb.FLAGS.rstrip(),
             "BOARD_AVB_VBMETA_SYSTEM := system system_dlkm system_ext product"]
    for prefix in avb.ROLES:
        lines.extend([f"BOARD_AVB_{prefix}ALGORITHM := SHA256_RSA2048",
                      f"BOARD_AVB_{prefix}KEY_PATH := {avb.TEST_KEY}"])
    for part, slot in avb.SLOTS.items():
        lines.extend([f"BOARD_AVB_{part}_ROLLBACK_INDEX := $(PLATFORM_SECURITY_PATCH_TIMESTAMP)",
                      f"BOARD_AVB_{part}_ROLLBACK_INDEX_LOCATION := {slot}"])
    for part in ("VENDOR", "VENDOR_DLKM", "SYSTEM_DLKM"):
        lines.append(f"BOARD_AVB_{part}_ADD_HASHTREE_FOOTER_ARGS += --hash_algorithm sha256")
    lines.extend([avb.END.rstrip(), "# untouched tail", ""])
    return "\n".join(lines).encode()


class AVBSourceTests(unittest.TestCase):
    def setUp(self):
        self.data = sample()
        pin = ("example/peridot", "f"*40, hashlib.sha256(self.data).hexdigest())
        context = patch.dict(avb.PINS, fixture=pin)
        context.start()
        self.addCleanup(context.stop)

    def test_exact_input_and_preserved_rollback(self):
        self.assertRaises(ValueError, avb.render, self.data+b"# unrelated\n", "fixture")
        self.assertRaises(ValueError, avb.render, self.data, "lineage")
        rewritten = avb.render(self.data, "fixture").decode()
        self.assertTrue(rewritten.startswith("# source preamble\n"))
        self.assertIn("# WiFi\n# untouched tail\n", rewritten)
        self.assertNotIn("--flags", rewritten)
        self.assertNotIn(avb.TEST_KEY, rewritten)
        self.assertEqual(rewritten.count("+= --hash_algorithm sha256"), 7)
        for part, slot in avb.SLOTS.items():
            self.assertIn(f"BOARD_AVB_{part}_ROLLBACK_INDEX_LOCATION := {slot}\n", rewritten)
            self.assertIn(f"BOARD_AVB_{part}_ROLLBACK_INDEX := $(PLATFORM_SECURITY_PATCH_TIMESTAMP)\n", rewritten)

    @patch.object(avb.subprocess, "check_output")
    def test_verify_git_mode_and_digest(self, mock):
        tracked = b"100644 blob "+b"0"*40+b"\tBoardConfig.mk\n"
        mock.side_effect = [tracked, self.data]
        self.assertEqual(avb.read(Path("/tmp"), "fixture", False), self.data)
        self.assertIn("f"*40+":BoardConfig.mk", mock.call_args.args[0])
        for pair in ([tracked.replace(b"100644", b"120000"), self.data], [tracked, self.data+b"bad"]):
            mock.side_effect = pair
            self.assertRaises(ValueError, avb.read, Path("/tmp"), "fixture", False)

    def test_unsafe_staging_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            repo = root/"cache"
            (root/"link").symlink_to(root/"missing")
            for dest in (root, root/"link", repo/"stage", avb.ROOT/"should-not-exist"):
                self.assertRaises(ValueError, avb.stage, repo, "fixture", dest)
            with patch.dict(os.environ, TARGET_BUILD_VARIANT="userdebug"):
                self.assertRaises(ValueError, avb.stage, repo, "fixture", root/"out")

    @unittest.skipUnless(shutil.which("make"), "GNU Make required")
    @patch.dict(os.environ, TARGET_BUILD_VARIANT="user")
    def test_isolated_make_and_readback(self):
        with tempfile.TemporaryDirectory() as work, patch.object(avb, "read", return_value=self.data):
            root = Path(work)
            result = avb.stage(root/"cache", "fixture", root/"out")
            self.assertTrue(result["isolated_make_passed"])
            self.assertIsNone(result["isolated_ckati_passed"])
            self.assertIsNone(result["isolated_core_rules_passed"])
            for key in ("keys_verified", "built", "flash_allowed"):
                self.assertFalse(result[key])
            board = root/"out"/avb.DEST
            self.assertEqual(board.read_bytes(), avb.render(self.data, "fixture"))
            self.assertEqual([p for p in (root/"out").rglob("*") if p.is_file()], [board])
            self.assertRaises(ValueError, avb.stage, root/"cache", "fixture", root/"out")

    def test_pinned_ckati_and_libraries_required(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            dest = root/"private"
            binary = root/"bin/ckati"
            binary.parent.mkdir()
            binary.write_bytes(b"not an executable")
            self.assertRaises(ValueError, avb.copy_kati, Path("bin/ckati"), dest)
            self.assertRaises(ValueError, avb.copy_kati, binary, dest)
            with patch.dict(avb.KATI, {"bin/ckati": hashlib.sha256(binary.read_bytes()).hexdigest()}):
                self.assertRaises(ValueError, avb.copy_kati, binary, dest)
            self.assertFalse(os.access(dest/"bin/ckati", os.X_OK))

    def test_require_exact_android_makefile_before_expanding_rules(self):
        with tempfile.TemporaryDirectory() as work, patch.object(avb, "read", return_value=self.data):
            root = Path(work)
            path = root/"Makefile"
            path.write_text("# Unreviewed build rules\n")
            (root/"link").symlink_to(path)
            for candidate in (root, root/"missing", root/"link", path):
                with patch.object(avb.subprocess, "run") as run:
                    self.assertRaises(ValueError, avb.stage, root/"cache", "fixture", root/"out",
                                      core=candidate)
                    run.assert_not_called()
                    self.assertFalse((root/"out").exists())

    def test_make_failure_never_exports_source(self):
        with tempfile.TemporaryDirectory() as work, patch.object(avb, "read", return_value=self.data), \
                patch.object(avb, "probe", side_effect=ValueError("incomplete")):
            root = Path(work)
            self.assertRaises(ValueError, avb.stage, root/"cache", "fixture", root/"out")
            self.assertFalse((root/"out").exists())

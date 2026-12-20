"""Static recovery source checker tests. Never fetch, build or execute Android trees."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import recovery_source as source


class RecoverySourceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        board = self.root/"device/xiaomi/peridot/BoardConfig.mk"
        board.parent.mkdir(parents=True)
        board.write_bytes(b"BOARD_AVB_ENABLE := true\n")
        pins = {}
        for project in source.PINS:
            directory = self.root/project
            directory.mkdir(parents=True)
            (directory/"Android.bp").write_bytes(b"fixture")
            expected = hashlib.sha256(b"100644\0Android.bp\0"+hashlib.sha256(b"fixture").digest())
            pins[project] = {"a"*40: (expected.hexdigest(), ())}
        self.pins = pins
        self.lock = self.root/"manifest.xml"
        self.lock.write_text("<manifest>"+"".join(
            f'<project path="{project}" revision="{"a"*40}"/>' for project in pins)+"</manifest>")

    def test_exact_pins_then_local_change_blocks_each_project(self):
        with patch.object(source, "PINS", self.pins):
            result = source.inspect(self.root, self.lock)
            self.assertTrue(result["source_check_passed"])
            self.assertFalse(result["flash_allowed"])
            for project in self.pins:
                path = self.root/project/"Android.bp"
                path.write_bytes(b"local edit")
                result = source.inspect(self.root, self.lock)
                self.assertIn("source_digest_mismatch_"+project, result["blocking_findings"])
                path.write_bytes(b"fixture")

    def test_unknown_revision_unresolved_manifest_and_duplicate_project(self):
        self.assertFalse(source.inspect(self.root, self.lock)["source_check_passed"])
        self.lock.write_bytes(b'<?xml version="1.0" encoding="unknown-encoding"?><manifest/>')
        self.assertIn("invalid_locked_manifest", source.inspect(self.root, self.lock)["blocking_findings"])
        for blob in (b"<manifest><include name='x'/></manifest>",
                     b"<!DOCTYPE x><manifest/>",
                     b"<manifest><project path='external/avb'/><project path='external/avb'/></manifest>"):
            with self.assertRaises(ValueError):
                source.locked_projects(blob)

    def test_no_follow_of_unexpected_links(self):
        with patch.object(source, "PINS", self.pins):
            child = self.root/"system/update_engine"
            renamed = self.root/"remote"
            child.rename(renamed)
            child.symlink_to(renamed, target_is_directory=True)
            self.assertIn("unreadable_system/update_engine", source.inspect(self.root, self.lock)["blocking_findings"])
            (renamed/"private.cc").symlink_to(self.root/"missing")
            self.assertEqual(source.fingerprint(renamed)[1], 2)

    def test_board_markers(self):
        known = b"BOARD_AVB_ENABLE := true\nBOARD_AVB_MAKE_VBMETA_IMAGE_ARGS += --flags 0\n"
        self.assertFalse(source.board_issues(known))
        for bad in (b"BOARD_AVB_RECOVERY_KEY_PATH := external/avb/test/data/testkey_rsa2048.pem",
                    b"BOARD_AVB_MAKE_VBMETA_IMAGE_ARGS += --flags 3",
                    b"BOARD_AVB_MAKE_VBMETA_IMAGE_ARGS += --flags \\\n  $(UNKNOWN)",
                    b"BOARD_AVB_ENABLE := false"):
            self.assertTrue(source.board_issues(known + bad))
        self.assertTrue(source.board_issues(b""))

    def test_known_unacceptable_sources_always_block(self):
        for revision, expected in (("ae2176902e6052345baaba4d123b8d7a7122e552", "payload_verifier_disabled"),
                                   ("b12fb307bb2f96c06370d143e38c3630f14044e0", "incomplete_recovery_payload_checks"),
                                   ("ba2dec4b035b0a3b61c5f8f8a74d86bcd450b1ee", "missing_avb_allocation_error_fix"),
                                   ("01ecfc9c3df4fbe3e785185742f3313252e70a18", "missing_avb_chain_fix"),
                                   ("082dd18c0797ce5cca71e045bec3dd509d1c819a", "missing_avb_chain_fix"),
                                   ("c1ccd0b4a17557f97ed864b96f160674609c1c54", "conditional_recovery_approval_path")):
            self.lock.write_text(self.lock.read_text().replace("a"*40, revision))
            result = source.inspect(self.root, self.lock)
            self.assertIn(expected, result["blocking_findings"])
            self.lock.write_text(self.lock.read_text().replace(revision, "a"*40))

    def test_only_reviewed_android_17_qpr2_cohort_has_no_known_blocker(self):
        primary = {path: {rev for rev, (_, issues) in pins.items() if not issues}
                   for path, pins in source.PINS.items()}
        self.assertEqual(primary, {
            "bootable/recovery": {"e22a98009c3411d2abb521998a75b09aeb223ba1"},
            "system/update_engine": {"84e8caedd50d942d657fcf1a94285a40d0461df6"},
            "system/fs/fs_mgr": {"82b935c429852ae74506089ce83c32ccaa2ad57f"},
            "external/avb": {"d0168f0691745c7e74c1c2ac6d644feb2f23a63c"},
        })

    def test_strict_snapshot_changes_are_required_in_both_source_trees(self):
        guarded = {(name, "a"*40): "0"*64 for name, _ in source.GUARDED}
        self.assertEqual({name for name, _ in guarded}, {"system/update_engine", "system/fs/fs_mgr"})
        with patch.object(source, "PINS", self.pins), patch.object(source, "GUARDED", guarded):
            rejected = source.inspect(self.root, self.lock)
            self.assertEqual(set(rejected["blocking_findings"]),
                             {"unprotected_snapshot_fallback_"+name for name, _ in guarded})
            for name, revision in guarded:
                root = self.root/name
                (root/"Android.bp").write_bytes(b"guarded")
                guarded[name, revision] = source.fingerprint(root)[0]
            accepted = source.inspect(self.root, self.lock)
            self.assertTrue(accepted["source_check_passed"])
            self.assertFalse(accepted["snapshot_space_verified"])
            self.assertFalse(accepted["flash_allowed"])

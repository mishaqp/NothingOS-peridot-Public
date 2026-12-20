import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from tools import strict_policy_source as strict


class StrictSourceTests(unittest.TestCase):
    def test_only_one_declaration_changes(self):
        prefix = b"# permissive demo;\nuserdebug_or_eng(`\n"
        suffix = b"\nallow demo obj:file read;\nneverallow demo obj:file write;\n')\n"
        self.assertEqual(strict.tighten(prefix + b"    permissive demo;" + suffix, "demo"),
                         prefix + suffix)
        for raw in (b"", b"permissive other;\n", b"permissive demo;\npermissive other;\n",
                    b"permissive demo; allow demo obj:file write;\n"):
            with self.assertRaises(ValueError):
                strict.tighten(raw, "demo")

    @patch.object(strict.subprocess, "check_output")
    def test_regular_tracked_input_and_hash_required(self, mock):
        data = b"permissive su;\n"
        digest = hashlib.sha256(data).hexdigest()
        regular = b"100644 blob 0000000000000000000000000000000000000000\tprivate/su.te\n"
        mock.side_effect = [regular, data]
        self.assertEqual(strict.read(Path("/tmp"), "platform", "private/su.te", digest), data)
        self.assertIn(strict.PROJECTS["platform"][1] + ":private/su.te", mock.call_args.args[0])
        for responses in ([regular.replace(b"100644", b"120000")], [b""], [regular, data + b"# delta"]):
            mock.side_effect = responses
            with self.assertRaises(ValueError):
                strict.read(Path("/tmp"), "platform", "private/su.te", digest)

    def test_reject_debug_stage_and_unsafe_paths(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            cache, dest = root/"sources", root/"out"
            for variant in ("eng", "userdebug", ""):
                with self.assertRaises(ValueError):
                    strict.stage(cache, dest, variant)
            with patch.dict(os.environ, TARGET_BUILD_VARIANT="userdebug"):
                with self.assertRaises(ValueError):
                    strict.stage(cache, dest, "user")
            (root/"link").symlink_to(dest)
            for output in (root, root/"link", cache/"overlap", strict.ROOT/"should-not-exist"):
                with self.assertRaises(ValueError):
                    strict.stage(cache, output, "user")
            self.assertFalse(dest.exists())

    @patch.dict(os.environ, TARGET_BUILD_VARIANT="user")
    def test_failure_leaves_no_staging_output(self):
        with tempfile.TemporaryDirectory() as work:
            dest = Path(work)/"out"
            with patch.object(strict, "read", return_value=b"permissive unexpected;\n"):
                with self.assertRaises(ValueError):
                    strict.stage(Path(work)/"cache", dest, "user")
            self.assertFalse(dest.exists())

    @unittest.skipUnless(shutil.which("make") and shutil.which("m4"), "GNU make and m4 required")
    @patch.dict(os.environ, TARGET_BUILD_VARIANT="user")
    def test_variant_selection_and_staging(self):
        inputs = {("platform", "public/te_macros"):
                  b"define(`test_debug', `ifelse(target_build_variant, `user', `', `$1')')\n",
                  ("device", "common/sepolicy.mk"):
                  b"SYSTEM_EXT_PRIVATE_SEPOLICY_DIRS += device/lineage/sepolicy/common/private\n",
                  ("vendor", "SEPolicy.mk"):
                  b"SYSTEM_EXT_PRIVATE_SEPOLICY_DIRS += device/qcom/sepolicy/generic/private\n"
                  b"ifneq ($(TARGET_BUILD_VARIANT),user)\n"
                  b"BOARD_VENDOR_SEPOLICY_DIRS += device/qcom/sepolicy_vndr/sm8650/generic/vendor/test "
                  b"device/qcom/sepolicy_vndr/sm8650/qva/vendor/test\nendif\n"}
        for project, path, domain, _ in strict.SOURCES:
            line = b"permissive " + domain.encode() + b";\n"
            inputs[project, path] = line if project == "platform" else b"test_debug(`\n" + line + b"')\n"
        with tempfile.TemporaryDirectory() as work, patch.object(
                strict, "read", side_effect=lambda cache, key, path, digest: inputs[key, path]):
            cache, dest = Path(work)/"sources", Path(work)/"ready"
            result = strict.stage(cache, dest, "user")
            self.assertFalse(result["flash_allowed"])
            self.assertFalse(result["compiled"])
            self.assertEqual(len(result["files_sha256"]), 9)
            for path, digest in result["files_sha256"].items():
                data = (dest/path).read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                self.assertNotIn(b"permissive", data)
            self.assertEqual(result["variant_probes"]["user"], {"before": 1, "after": 0, "files": 3})
            for variant in ("eng", "userdebug"):
                self.assertEqual(result["variant_probes"][variant], {"before": 9, "after": 0, "files": 9})
            # Unconditional inclusion of test directories invalidates the probe.
            inputs["vendor", "SEPolicy.mk"] = inputs["vendor", "SEPolicy.mk"].replace(
                b"$(TARGET_BUILD_VARIANT)", b"eng")
            with self.assertRaises(ValueError):
                strict.stage(cache, Path(work)/"invalid", "user")

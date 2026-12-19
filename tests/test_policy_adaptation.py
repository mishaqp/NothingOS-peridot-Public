import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.policy_adaptation import missing_types, trial


class AdaptationTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.work = Path(folder.name)
        self.base, self.donor = self.work/"base", self.work/"donor"
        for root in (self.base, self.donor):
            for name in ("system/mapping/202604.cil", "system_ext/system_ext_sepolicy.cil",
                         "product/product_sepolicy.cil", "system/plat_sepolicy.cil"):
                (root/name).parent.mkdir(parents=True, exist_ok=True)
                (root/name).touch()
        (self.base/"vendor").mkdir()
        (self.base/"vendor/plat_sepolicy_vers.txt").write_text("202604")
        (self.base/"vendor/vendor_sepolicy.cil").write_text("(type hw)")
        (self.base/"vendor/plat_pub_versioned.cil").touch()

    def test_reference_summary_excludes_rules(self):
        (self.base/"system/plat_sepolicy.cil").write_text("(typeattribute original)")
        (self.donor/"system/extra.cil").write_text("(type extra)")
        (self.donor/"system/plat_sepolicy.cil").write_text(
            "(allow hw self (file (read)))\n(allow original extra (file (open)))\n")
        report = missing_types(self.base, self.donor)
        self.assertEqual(report["first_missing"],
                         {"original": ["control:typeattribute"], "extra": ["system/extra.cil"]})
        self.assertNotIn("open", str(report))

    def test_never_select_donor_hardware(self):
        def compiler(root, target, work, output):
            self.assertEqual(target, self.base)
            for part in ("system", "product", "system_ext"):
                expected = self.donor if part == "system" else self.base
                self.assertEqual((root/part).resolve(), expected/part)
            self.assertFalse((root/"vendor").exists())
            output.write_text('{"status":"compile_failed"}')
        with patch("tools.policy_adaptation.compile_policy", side_effect=compiler):
            self.assertEqual(trial(self.base, self.donor, self.work, ("system",)), "compile_failed")

    def test_isolated_camera_trial_blocks_other_usages_and_bindings(self):
        from tools.policy_adaptation import CAMERA, camera_check, camera_trial
        src = self.donor/"system/plat_sepolicy.cil"
        allow = f"(allow hw {CAMERA} (hwservice_manager (find)))\n"
        src.write_text(allow)
        report = missing_types(self.base, self.donor)
        self.assertEqual(camera_check(self.base, self.donor, report), "missing_hwservice_contexts")
        vendor = self.base/"vendor/vendor_hwservice_contexts"
        vendor.write_text("test u:object_r:hw:s0")
        (self.donor/"system/plat_hwservice_contexts").write_text("test u:object_r:hw:s0")
        self.assertEqual(camera_check(self.base, self.donor, report), "unbound_lookup")

        def compiler(root, target, work, output):
            patched = (root/"system/plat_sepolicy.cil").read_text()
            self.assertTrue(patched.startswith(allow))
            self.assertIn(f"(neverallow domain {CAMERA} (hwservice_manager (add)))", patched)
            self.assertEqual(patched.count("(allow "), 1)
            return {"status": "compiled"}

        with patch("tools.policy_adaptation.compile_policy", side_effect=compiler), \
             patch("tools.policy_adaptation.report_status"), patch("builtins.print"):
            self.assertEqual(camera_trial(self.base, self.donor, self.work, report)["status"], "compiled")
        self.assertEqual(src.read_text(), allow)
        src.write_text(allow.replace("find", "add"))
        self.assertEqual(camera_check(self.base, self.donor, report), "unexpected_camera_use")
        vendor.write_text(f"test u:object_r:{CAMERA}:s0")
        self.assertEqual(camera_check(self.base, self.donor, report), "existing_service_binding")

    def test_keep_device_labels_only_on_exact_collision(self):
        from tools.genfs_adaptation import reconcile

        def rule(path, label):
            return f'(genfscon sysfs "{path}" (u object_r {label} ((s0) (s0))))\n'

        target = self.base/"vendor/vendor_sepolicy.cil"
        original = rule("/devices/cam", "peridot") + rule("/", "base") + rule("/other", "same")
        target.write_text(original)
        framework = self.donor/"system/plat_sepolicy.cil"
        keep = (rule("/devices/cam0", "donor") + rule("/", "donor") + rule("/other", "same")
                + "(neverallow a b (file (read)))\n")
        framework.write_text(rule("/devices/cam", "marble") + keep)
        self.assertEqual(reconcile(self.donor, self.base), {"sysfs": 1})
        self.assertEqual(framework.read_text(), "\n"+keep)
        self.assertEqual(target.read_text(), original)
        self.assertEqual(reconcile(self.donor, self.base), {})

    def test_gate_requires_control_and_effective_hybrid(self):
        import json
        from tools.policy_gate import outcome
        def put(name, data):
            (self.work/(name+".json")).write_text(json.dumps(data))
        self.assertFalse(outcome(self.work)["compile_passed"])
        put("hybrid", {"status": "compiled"})
        self.assertFalse(outcome(self.work)["compile_passed"])
        put("control", {"status": "compiled", "compile_id": "base"})
        self.assertTrue(outcome(self.work)["compile_passed"])
        put("hybrid", {"status": "compile_failed", "compile_id": "mixed"})
        ids = {"control_id": "base", "hybrid_id": "mixed"}
        put("adaptation", {**ids, "donor_partitions": {"system": "compiled"},
                           "camera": {"status": "compile_failed"}})
        self.assertFalse(outcome(self.work)["compile_passed"])
        put("adaptation", {**ids, "camera": {"status": "compile_failed", "with_device_labels": "compiled"}})
        self.assertTrue(outcome(self.work)["compile_passed"])
        self.assertFalse(outcome(self.work)["flash_allowed"])
        put("adaptation", {**ids, "camera": {"status": "compile_failed",
                                           "with_device_labels": "compile_failed",
                                           "restricted": "compiled"}})
        self.assertTrue(outcome(self.work)["compile_passed"])
        put("hybrid", {"status": "compiler_unavailable_or_timeout"})
        self.assertFalse(outcome(self.work)["compile_passed"])

    def test_gate_rejects_reused_or_unlinked_reports(self):
        import json
        from tools.policy_gate import outcome
        (self.work/"control.json").write_text('{"status":"compiled","compile_id":"base"}')
        (self.work/"hybrid.json").write_text('{"status":"compile_failed","compile_id":"mixed"}')
        for ids in ({}, {"control_id": "old", "hybrid_id": "mixed"},
                    {"control_id": "base", "hybrid_id": "old"}):
            report = dict(ids, camera={"restricted": "compiled"})
            (self.work/"adaptation.json").write_text(json.dumps(report))
            self.assertEqual(outcome(self.work)["adapted"], "stale_report")
            self.assertFalse(outcome(self.work)["compile_passed"])

    def test_private_stage_filters_inputs_and_refuses_overwrite(self):
        import shutil
        from tools.policy_adaptation import stage_changes
        tree = self.work/"private"
        shutil.copytree(self.donor, tree)
        (tree/"system/plat_sepolicy.cil").write_text("fixture")
        (tree/"system/plat_hwservice_contexts").write_text("never copy")
        target = self.work/"overlay"
        files = stage_changes(tree, self.donor, target)
        self.assertEqual(set(files), {"system/etc/vintf/compatibility_matrix.peridot.xml",
                                      "system/etc/selinux/plat_sepolicy.cil"})
        self.assertEqual((target/"system/etc/selinux/plat_sepolicy.cil").read_text(), "fixture")
        self.assertFalse((target/"vendor").exists())
        self.assertEqual(target.stat().st_mode & 0o777, 0o700)
        with self.assertRaises(ValueError):
            stage_changes(tree, self.donor, target)

    def test_refuse_stale_hardware_inputs(self):
        import hashlib
        from tools.policy_adaptation import verify_inputs, select_inputs
        paths, *_ = select_inputs(self.donor, self.base)
        report = {"inputs": [{"file": str(p.relative_to(self.donor if p.is_relative_to(self.donor) else self.base)),
                              "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in paths]}
        verify_inputs(self.donor, self.base, report)
        (self.base/"vendor/vendor_sepolicy.cil").write_text("different")
        with self.assertRaisesRegex(ValueError, "differ"):
            verify_inputs(self.donor, self.base, report)

    def test_stricter_hardware_trial_is_isolated(self):
        from tools.policy_adaptation import enforce_copy
        import shutil
        vendor = self.base/"vendor/vendor_sepolicy.cil"
        original = "(type hw)\n(typepermissive hw)\n(neverallow hw self (file (read)))\n"
        vendor.write_text(original)
        (self.donor/"system/plat_sepolicy.cil").write_text("(typepermissive sys)\n")
        copy = self.work/"copy"
        shutil.copytree(self.donor, copy)
        temp = self.work/"device"
        self.assertEqual(enforce_copy(copy, self.base, temp), {"vendor": 1, "system": 1})
        self.assertEqual(vendor.read_text(), original)
        self.assertEqual((temp/"vendor/vendor_sepolicy.cil").read_text(),
                         original.replace("(typepermissive hw)", ""))
        self.assertEqual((copy/"system/plat_sepolicy.cil").read_text(), "\n")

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

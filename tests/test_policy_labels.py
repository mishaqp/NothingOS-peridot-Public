import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools.policy_labels import audit, CORE, labels


class LabelTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.framework = self.root/"framework"
        self.target = self.root/"target"
        self.compiled = self.root/"private"
        for root, part, prefix in ((self.framework, "system", "plat"),
                                   (self.target, "vendor", "vendor")):
            (root/part).mkdir(parents=True)
            for kind in CORE:
                (root/part/f"{prefix}_{kind}").write_text("a u:object_r:private_label:s0\n")

    def verify(self, permissive=0, invalid=(), expected=None):
        def fake_run(argv, input, stdout, stderr, timeout):
            self.assertEqual(argv, ["peridot-policy-check", str(self.compiled)])
            self.assertEqual(stderr, subprocess.DEVNULL)
            rows = input.splitlines()
            if expected is not None:
                self.assertEqual(set(rows), expected)
            result = {"permissive": permissive, "contexts": len(rows),
                      "invalid": len(invalid), "invalid_rows": invalid}
            return subprocess.CompletedProcess(argv, int(bool(permissive or invalid or not rows)),
                                               json.dumps(result).encode())
        with patch("tools.policy_labels.subprocess.run", side_effect=fake_run):
            report = audit(self.framework, self.target, self.compiled)
        self.assertNotIn("private_label", json.dumps(report))
        return report

    def test_correct_roles_and_unique_labels(self):
        for root, part in ((self.framework, "vendor"), (self.target, "system")):
            (root/part).mkdir()
            (root/part/"other_service_contexts").write_text("a u:object_r:wrong_source:s0\n")
        report = self.verify(expected={b"u:object_r:private_label:s0"})
        self.assertTrue(report["passed"])
        self.assertEqual((report["sources"], report["contexts"]), (8, 1))

    def test_file_mode_property_type_and_comments(self):
        p = self.root/"test"
        p.write_text(" # ignored\n/foo#bar -- u:object_r:a:s0 # trailing\n/b <<none>>\n")
        self.assertEqual(list(labels(p, "file_contexts")), [b"u:object_r:a:s0"])
        p.write_text("foo.bar u:object_r:b:s0 exact string\n")
        self.assertEqual(list(labels(p, "property_contexts")), [b"u:object_r:b:s0"])

    def test_errors_by_source_and_missing(self):
        (self.target/"vendor/vendor_hwservice_contexts").unlink()
        (self.target/"odm").mkdir()
        (self.target/"odm/odm_service_contexts").write_text("x u:object_r:other:s0\n")
        (self.framework/"system_ext").mkdir()
        (self.framework/"system_ext/system_ext_property_contexts").write_text("malformed\n")
        report = self.verify(invalid=[1])
        self.assertFalse(report["passed"])
        self.assertEqual(report["missing"], ["vendor/vendor_hwservice_contexts"])
        self.assertEqual(report["invalid"], 2)
        self.assertEqual(report["errors"], {"system_ext/system_ext_property_contexts": 1,
                                             "odm/odm_service_contexts": 1})

    def test_permissive_or_no_labels_fails(self):
        self.assertFalse(self.verify(permissive=1)["passed"])
        for path in self.root.rglob("*_contexts"):
            path.write_text("")
        report = self.verify()
        self.assertFalse(report["passed"])
        self.assertEqual(len(report["missing"]), 8)

    def test_bad_checker_response_or_failure(self):
        self.assertFalse(self.verify(invalid=[40])["passed"])
        for failure in (FileNotFoundError(), subprocess.TimeoutExpired(["checker"], 1)):
            with patch("tools.policy_labels.subprocess.run", side_effect=failure):
                report = audit(self.framework, self.target, self.compiled)
            self.assertFalse(report["passed"])
            self.assertIsNone(report["permissive"])
            self.assertNotIn("private", json.dumps(report))

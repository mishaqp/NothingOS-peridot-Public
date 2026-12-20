import hashlib
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch

from tools import policy_boot as boot


class CacheTests(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tree = self.root/"cil"
        self.output = self.root/"output"
        for part, prefix in boot.NAMES.items():
            (self.tree/part/"mapping").mkdir(parents=True)
            (self.tree/part/(prefix+"_sepolicy.cil")).write_bytes(b"policy")
            (self.tree/part/"mapping/202604.cil").write_bytes(b"mapping")
        self.compiled = self.root/"compiled"
        self.compiled.write_bytes(b"compiled")
        self.labels = {"passed": True, "permissive": 0, "contexts": 2}
        self.expected = {"binary_sha256": hashlib.sha256(b"compiled").hexdigest(), "labels": self.labels}

    def rehearse(self):
        return boot.rehearse(self.tree, self.compiled, self.expected, self.output)

    def test_digest_order_and_exact_marker(self):
        value = hashlib.sha256(b"policymapping").hexdigest().encode()
        self.assertEqual(boot.fingerprint(self.tree, "system"), value+b"\n")
        for raw in (None, value, value+b"\n\n", value.upper()+b"\n", value+b"\nmore"):
            with self.assertRaises(ValueError):
                boot.marker(raw)

    def test_required_strict_precondition(self):
        self.labels["passed"] = False
        with self.assertRaises(ValueError):
            self.rehearse()
        self.assertFalse(self.output.exists())

    def test_unchanged_markers_do_not_authorize_another_policy(self):
        with patch.object(boot, "audit", return_value=self.labels):
            self.assertFalse(self.rehearse()["flash_allowed"])
            (self.output/"odm/etc/selinux/precompiled_sepolicy").write_bytes(b"stale")
            with self.assertRaisesRegex(ValueError, "binary mismatch"):
                boot.readback(self.tree, self.expected, self.output)

    def test_detect_new_mapping_and_stale_odm_marker(self):
        with patch.object(boot, "audit", return_value=self.labels):
            self.rehearse()
            mapping = self.tree/"product/mapping/202604.cil"
            mapping.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "inconsistent"):
                boot.readback(self.tree, self.expected, self.output)
            mapping.write_bytes(b"mapping")
            marker = self.output/"odm/etc/selinux/precompiled_sepolicy.plat_sepolicy_and_mapping.sha256"
            marker.write_bytes(b"0"*64+b"\n")
            with self.assertRaisesRegex(ValueError, "inconsistent"):
                boot.readback(self.tree, self.expected, self.output)

    def test_validate_staged_bytes_and_contexts(self):
        with patch.object(boot, "audit", return_value={**self.labels, "permissive": 1, "passed": False}):
            with self.assertRaisesRegex(ValueError, "policy rejected"):
                self.rehearse()

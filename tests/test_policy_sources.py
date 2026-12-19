from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from tools import policy_sources


class PolicySourcesTests(unittest.TestCase):
    def test_compare_names_not_just_counts(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            inputs = []
            for part, names in policy_sources.PUBLIC.items():
                p = root/part/"part.cil"
                p.parent.mkdir()
                p.write_text("".join("(typepermissive "+name+")\n" for name in sorted(names)))
                inputs.append(p)
            self.assertTrue(all(v["exact_set"] for v in policy_sources.compare(root, inputs).values()))
            vendor = root/"vendor"/"part.cil"
            vendor.write_text(vendor.read_text().replace("vendor-qti-testscripts", "another_private_domain"))
            summary = policy_sources.compare(root, inputs)
            self.assertEqual(summary["vendor"], {"seen": 6, "public_matches": 5, "exact_set": False})
            self.assertNotIn("another_private_domain", str(summary))

    def test_variant_whitelist(self):
        reader = Mock()
        reader.read.return_value = b"ro.build.type=user\nro.vendor.build.type=userdebug\nro.vendor.build.type=private"
        self.assertEqual(policy_sources.variants(reader, "vendor"), ["userdebug"])
        self.assertEqual(policy_sources.variants(reader, "system"), ["user"])

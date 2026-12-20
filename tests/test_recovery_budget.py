"""Private, read-only snapshot budget model regression checks."""
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from tools import recovery_budget as budget

BLOCK = budget.BLOCK
A, B = b"a"*BLOCK, b"b"*BLOCK


class RecoveryBudgetTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.old = Path(work.name)/"old"
        self.new = Path(work.name)/"new"
        self.old.mkdir()
        self.new.mkdir()
        for part in budget.DYNAMIC:
            (self.old/(part+".img")).write_bytes(A)
        for part in budget.FRAMEWORK:
            (self.new/(part+".img")).write_bytes(B)

    def simulate(self, physical_blocks):
        with patch.object(budget, "SUPER", BLOCK*physical_blocks), \
                patch.object(budget, "GROUP", BLOCK*(physical_blocks-1)), \
                patch.object(budget, "compressor", return_value=(0, len)):
            result = budget.inspect(self.old, self.new)
            for field in ("flash_allowed", "device_layout_verified", "snapshot_space_verified",
                          "direct_fallback_allowed"):
                self.assertIs(result[field], False)
            return result

    def test_exact_cost_still_inconclusive(self):
        result = self.simulate(10)
        self.assertEqual(result["common_super_free_ceiling_bytes"], 3*BLOCK)
        self.assertEqual(result["group_remaining_bytes"], 2*BLOCK)
        self.assertEqual(result["model_result"], "inconclusive")
        self.assertEqual(result["shortfall_at_least_bytes"], 0)

    def test_both_maps_constrain_free_space(self):
        for directory in (self.old, self.new):
            path = directory/"system.img"
            original = path.read_bytes()
            path.write_bytes(original+B)
            result = self.simulate(9)
            self.assertEqual(result["common_super_free_ceiling_bytes"], BLOCK)
            self.assertEqual(result["model_result"], "insufficient")
            self.assertEqual(result["shortfall_at_least_bytes"], 2*BLOCK)
            path.write_bytes(original)

    def test_zero_same_and_growth_do_not_count(self):
        (self.new/"product.img").write_bytes(budget.ZERO)
        (self.new/"system.img").write_bytes(A+B+B)
        result = self.simulate(12)
        self.assertEqual(result["cow_data_floor_bytes"], BLOCK)

    def test_group_overflow_and_bad_images(self):
        self.assertRaises(ValueError, self.simulate, 7)
        path = self.old/"vendor.img"
        for value in (b"", b"unaligned", bytes.fromhex("3aff26ed")+A[4:]):
            path.write_bytes(value)
            self.assertRaises(ValueError, self.simulate, 10)
        path.unlink()
        path.symlink_to(self.old/"odm.img")
        self.assertRaises(ValueError, self.simulate, 10)
        self.assertRaises(ValueError, budget.image_size, self.new)

    def test_short_reads_are_not_zero_blocks(self):
        self.assertRaises(ValueError, budget.changed, self.old/"system.img", self.new/"system.img",
                          2*BLOCK, len)

    def test_host_codec_bounded(self):
        try:
            version, cost = budget.compressor()
        except OSError:
            self.skipTest("liblz4.so.1 not available")
        self.assertGreater(version, 0)
        self.assertTrue(0 < cost(A) < BLOCK)
        self.assertRaises(ValueError, cost, A[:-1])

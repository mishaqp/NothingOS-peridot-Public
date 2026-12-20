import hashlib
import json
import os
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch

from tools import pair_policy, peridot_pair
from tools.policy_sources import PUBLIC


class IntegrationInputsTests(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_comparison_ota_cannot_enter_integration(self):
        with self.assertRaisesRegex(ValueError, "comparison-only"):
            peridot_pair.stage(self.root/"untrusted", "neoteric")
        self.assertFalse((self.root/"untrusted").exists())

    def test_hardware_rechecked_for_mixed_files_and_symlinks(self):
        pins = {}
        self.assertEqual(len(peridot_pair.CONTROL_PARTS), 14)
        for name in peridot_pair.CONTROL_PARTS:
            data = name.encode()
            (self.root/(name+".img")).write_bytes(data)
            pins[name] = (len(data), hashlib.sha256(data).hexdigest())
        key = hashlib.sha256(json.dumps(pins, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        with patch.object(peridot_pair, "CONTROL_SET", key):
            peridot_pair.verify_control(self.root)
            vendor = self.root/"vendor.img"
            original = self.root/"original"
            vendor.rename(original)
            vendor.write_bytes(b"vendor".upper())
            with self.assertRaises(ValueError):
                peridot_pair.verify_control(self.root)
            vendor.unlink()
            vendor.symlink_to(original)
            with self.assertRaises(ValueError):
                peridot_pair.verify_control(self.root)

    def test_capacity_includes_both_dlkm_and_cannot_approve_snapshots(self):
        for part in peridot_pair.DYNAMIC:
            (self.root/(part+".img")).write_bytes(b"0123456789")
        fit = peridot_pair.totals(self.root, self.root, 71)
        self.assertEqual(fit["margin_before_snapshots"], 1)
        self.assertEqual(fit["retained"], 40)
        self.assertFalse(fit["cow_checked"])
        self.assertFalse(fit["flash_allowed"])
        with self.assertRaises(ValueError):
            peridot_pair.totals(self.root, self.root, 70)

    def test_policy_change_is_exact_and_preserves_every_other_line(self):
        files = []
        for part, domains in PUBLIC.items():
            (self.root/part).mkdir()
            path = self.root/part/"policy.cil"
            path.write_text("; keep\n"+"".join("(typepermissive "+name+")\n" for name in sorted(domains)))
            files.append(path)
        with patch.object(pair_policy.policy, "select_inputs", return_value=(files,)):
            before = [f.read_bytes() for f in files]
            for extra in (b"(typepermissive unexpected)\n", b"(typepermissive su)\n"):
                files[-1].write_bytes(before[-1]+extra)
                with self.assertRaises(ValueError):
                    pair_policy.tighten(self.root)
                files[-1].write_bytes(before[-1])
                self.assertEqual(before, [f.read_bytes() for f in files])
            os.link(files[0], self.root/"shared")
            with self.assertRaises(ValueError):
                pair_policy.tighten(self.root)
            (self.root/"shared").unlink()
            self.assertEqual(pair_policy.tighten(self.root), {p: len(s) for p, s in PUBLIC.items()})
            for part, file in zip(PUBLIC, files):
                self.assertEqual(file.read_bytes(), b"; keep\n"+b"\n"*len(PUBLIC[part]))
            self.assertEqual(pair_policy.tighten(self.root), {})

    def test_stage_vintf_uses_only_peridot_boot_and_no_donor_hardware(self):
        base, donor = self.root/"source", self.root/"asteroids"
        base.mkdir()
        (base/"boot.img").write_bytes(b"peridot")
        def collect(image, name, directory, apex):
            self.assertTrue(apex)
            (directory/name).mkdir()
            self.assertEqual(image, (base if directory.name == "base" else donor)/(name+".img"))
        with patch.object(peridot_pair, "images_for", return_value=(base, donor)), \
                patch.object(peridot_pair.vintf_inputs, "stage_partition", side_effect=collect):
            peridot_pair.stage_vintf(self.root)
        staged = self.root/"vintf"
        self.assertEqual((staged/"base/boot.img").read_bytes(), b"peridot")
        self.assertEqual({p.name for p in (staged/"donor").iterdir()}, {"system", "system_ext", "product"})

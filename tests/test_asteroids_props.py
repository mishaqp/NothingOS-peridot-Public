from unittest import TestCase
from tools import asteroids_props as p


class PropertyInputsTests(TestCase):
    def test_only_reviewed_assignments_change(self):
        keep = b"# untouched\nro.build.version.security_patch=2026-12-01\nro.product.device=demo\n"
        raw = keep+(p.HID+"=true\n").encode()
        out = p.edit(raw, "product", p.EXPECTED["product"])
        self.assertTrue(out.startswith(keep))
        self.assertEqual(out.count(p.HID.encode()), 1)
        self.assertIn(b"ro.control_privapp_permissions=enforce\n", out)
        self.assertIn((p.HID+"=false\n").encode(), out)
        self.assertTrue(p.edit(keep, "system", p.EXPECTED["system"]).startswith(keep))
        with self.assertRaises(ValueError):
            p.edit(out, "product", p.EXPECTED["product"])

    def test_reject_ambiguous_properties_and_scope_changes(self):
        raw = (p.HID+"=true\n").encode()
        for bad in (raw+raw, raw+b"import /vendor/etc/test.prop\n", raw+b"ro.control_privapp_permissions?=log\n",
                    raw+b"ro.control_privapp_permissions =log\n", raw.rstrip(), b"# empty\n"):
            with self.assertRaises(ValueError):
                p.edit(bad, "product", p.EXPECTED["product"])
        for entry in ("ro.build.fingerprint", "ro.build.version.security_patch", "ro.debuggable", p.MEDIA):
            with self.assertRaises(ValueError):
                p.edit(raw, "product", {**p.EXPECTED["product"], entry: "true"})

import tempfile
from pathlib import Path
import unittest
import zipfile

from tools.framework_audit import dex_markers, manifest_summary, xml_info, view


class FrameworkTests(unittest.TestCase):
    def test_scoped_attributes(self):
        manifest = manifest_summary("""
  E: manifest (line=1)
    A: package="org.demo" (Raw: "org.demo")
    A: android:sharedUserId(0x0101000b)="android.uid.system"
    E: overlay (line=7)
      A: android:targetPackage(0x01010000)="android"
      A: android:requiredSystemPropertyName="ro.boot.example"
      A: android:requiredSystemPropertyValue="enabled"
    E: uses-library (line=8)
      A: android:name(0x01010003)="lib.test"
    E: uses-library (line=9)
      A: android:name(0x01010003)="lib.optional"
      A: android:required(0x0101028e)=(type 0x12)0x0
    E: protected-broadcast
      A: android:name(0x01010003)="org.codeaurora.intent.action.RADIO_POWER_STATE"
""")
        self.assertEqual(manifest["required"], ["lib.test"])
        self.assertTrue(manifest["conditional_overlay"])
        self.assertEqual(manifest["uid"], "android.uid.system")
        self.assertEqual(manifest["target"], "android")
        self.assertEqual(len(manifest["broadcasts"]), 1)

    def test_reference_scan_is_bounded_to_dex(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"input.apk"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("classes.dex", b"dex\nLvendor/noth/hardware/face/IFace;")
                archive.writestr("classes2.dex", b"dex\nvendor.cnce.hardware.facsvc2")
                archive.writestr("assets/private", b"GlyphService")
            self.assertEqual(dex_markers(path), {"dex": 2, "markers": [
                "vendor.cnce.hardware.facsvc2", "vendor.noth.hardware.face"]})

    def test_distinguish_configured_library_from_actual_provider(self):
        libs = xml_info(b'<permissions><library name="x" file="/system/framework/x.jar"/></permissions>')
        with self.assertRaises(ValueError):
            xml_info(b'<!DOCTYPE x><permissions/>')
        def item(pkg, cert):
            return {"pkg": pkg, "uid":"a", "required": ["x","z"], "signers":[cert]}
        part = {"archives": {"a.apk":item("a","sig1"), "b.apk":item("b","sig2")}, "libraries":libs, "files":[]}
        _, _, gaps, missing, conflicts = view({"system":part})
        self.assertEqual(missing, {"x"})
        self.assertEqual(gaps, {("a","z"), ("b","z")})
        self.assertEqual(conflicts, {"a":["a","b"]})

    def test_compare_current_signer_sets_and_mark_unknowns(self):
        from tools.framework_audit import signer_comparison
        def tree(value):
            return {"system": {"archives": {"res.apk": {"pkg":"android", "signers": value}}}}
        self.assertEqual(signer_comparison(tree(["a"]), tree(["b"]))["core_changed"], ["android"])
        self.assertEqual(signer_comparison(tree(["a"]), tree([]))["core_incomplete"], ["android"])
        self.assertEqual(signer_comparison(tree(["a"]), tree(["a"]))["unchanged"], 1)

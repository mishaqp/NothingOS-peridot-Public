import json
import unittest

from tools import privapp_audit as audit
from tools.framework_audit import manifest_summary, xml_info


class PermissionAuditTests(unittest.TestCase):
    def setUp(self):
        manifest = manifest_summary("""
 E: manifest
   A: package="android"
   E: permission
      A: android:name(0x01010003)="android.permission.TEST"
      A: android:protectionLevel(0x01010009)=(type 0x11)0x12
   E: permission
      A: android:name(0x01010003)="android.permission.UNRELATED"
      A: android:protectionLevel(0x01010009)=(type 0x11)0x2
""")
        package = manifest_summary("""
 E: manifest
   A: package="test.demo"
   E: uses-permission
      A: android:name(0x01010003)="android.permission.TEST"
   E: uses-permission-sdk-23
      A: android:name(0x01010003)="android.permission.UNRELATED"
""")
        self.base = {p: {"archives": {}, "privapp_entries": []} for p in ("system", "product", "vendor", "odm")}
        self.base["system"]["archives"]["framework/res.apk"] = manifest
        self.base["product"]["archives"]["priv-app/a.apk"] = package
        xml_info(b'<permissions><privapp-permissions package="test.demo"><permission name="android.permission.TEST"/>'
                 b'</privapp-permissions></permissions>', self.base["product"]["privapp_entries"])
        self.mixed = json.loads(json.dumps(self.base))

    def test_scoped_xml_and_privileged_flags(self):
        self.assertEqual(audit.inventory(self.base)[0]["counts"], {"apks": 1, "listed": 1, "sdk_unknown": 0})
        self.mixed["system"]["privapp_entries"] = self.mixed["product"]["privapp_entries"]
        self.mixed["product"]["privapp_entries"] = []
        self.assertEqual(audit.compare(self.base, self.mixed)["new_review_pairs"], 1)
        self.mixed["product"]["archives"]["app/a.apk"] = self.mixed["product"]["archives"].pop("priv-app/a.apk")
        self.assertEqual(audit.compare(self.base, self.mixed)["new_review_pairs"], 0)

    def test_deny_conflict_and_vendor_odm_scope(self):
        self.mixed["odm"]["archives"] = self.mixed["product"].pop("archives")
        self.mixed["product"]["archives"] = {}
        self.mixed["vendor"]["privapp_entries"] = [["test.demo", "android.permission.TEST", "deny-permission"]]
        self.assertEqual(audit.inventory(self.mixed)[0]["counts"]["denied"], 1)
        self.mixed["odm"]["privapp_entries"] = self.mixed["product"]["privapp_entries"]
        self.assertEqual(audit.inventory(self.mixed)[0]["counts"]["conflicting"], 1)

    def test_require_framework_definitions(self):
        self.mixed["system"]["archives"].clear()
        with self.assertRaises(ValueError):
            audit.inventory(self.mixed)
        self.assertIsNone(audit.privileged("@ref"))
        self.assertTrue(audit.privileged("3"))
        self.assertFalse(audit.privileged("0x10002"))

    def test_numeric_sdk_bounds_are_inclusive_and_unreadable_bounds_stay_visible(self):
        manifest = manifest_summary("""
 E: manifest
   A: package="test.demo"
   E: uses-permission
      A: android:name="android.permission.SCHEDULE_EXACT_ALARM"
      A: android:maxSdkVersion(0x01010271)=(type 0x10)0x20
   E: uses-permission
      A: android:name="test.CURRENT"
      A: android:minSdkVersion="37"
      A: android:maxSdkVersion="37"
   E: uses-permission
      A: android:name="test.UNKNOWN"
      A: android:maxSdkVersion="@ref"
   E: uses-permission
      A: android:name="test.FUTURE"
      A: android:minSdkVersion="38"
""")
        self.assertEqual(manifest["sdk_unknown"], 1)
        self.assertEqual(manifest["requested"], ["test.CURRENT", "test.UNKNOWN"])
        self.assertEqual(manifest["sdk_excluded"], [["android.permission.SCHEDULE_EXACT_ALARM", 0, 32],
                                                    ["test.FUTURE", 38, 2147483647]])

    def test_conflicting_jar_providers_across_and_within_xml(self):
        first = b'<library name="x" file="/system/framework/x.jar"/>'
        other = b'<library name="x" file="/system/framework/y.jar"/>'
        def doc(body):
            return b"<permissions>"+body+b"</permissions>"
        libraries = xml_info(doc(first))
        xml_info(doc(other), libraries=libraries)
        self.assertIsNone(libraries["x"])
        self.assertIsNone(xml_info(doc(first+other+first))["x"])

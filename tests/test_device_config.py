from pathlib import Path
import tempfile
from unittest import TestCase

from tools import device_config as config
from tools.framework_audit import signer_digests


class DeviceConfigTests(TestCase):
    def setUp(self):
        def parts(names):
            return {p: {"props": {}, "files": [], "libraries": {}, "archives": {}} for p in names}
        self.base = parts(["system", "vendor", "odm", "product", "system_ext"])
        self.donor = parts(["system", "product", "system_ext"])
        self.base["vendor"]["props"] = {"ro.product.vendor.device": "peridot", "vendor.media.target_variant": "_cliffs_v0",
                                          "ro.media.xml_variant.profiles": "_cliffs_v0"}
        self.base["product"]["props"] = dict.fromkeys(config.PROFILES, "false")
        self.base["product"]["props"].update({"ro.control_privapp_permissions": "enforce", "ro.build.version.security_patch":"test"})
        self.base["system"]["props"]["ro.media.xml_variant.profiles"] = "_cliffs_v0"
        self.donor["system"]["props"]["ro.product.mod_device"] = "marble_global"
        self.base["odm"]["libraries"][config.NFC] = "/system/framework/nfc.jar"

    def test_build_inputs_exclude_identity_and_rollback(self):
        result = config.plan(self.base, self.donor)
        with tempfile.TemporaryDirectory() as work:
            output = Path(work)/"props"
            config.stage_properties(result, output)
            props = (output/"product.prop").read_text()
            self.assertIn("ro.control_privapp_permissions=enforce", props)
            self.assertNotIn("security_patch", props)
            self.assertNotIn("mod_device", props)
            self.assertEqual(len(props.splitlines()), 10)
            with self.assertRaises(ValueError):
                config.stage_properties(result, output)

    def test_do_not_transfer_jar_or_assume_provider(self):
        def status():
            return config.plan(self.base, self.donor)["java_libraries"][config.NFC]["status"]
        self.assertEqual(status(), "no_parsed_control_provider")
        self.base["system"]["archives"]["framework/nfc.jar"] = {"dex": 0}
        self.assertEqual(status(), "control_jar_without_dex")
        self.base["system"]["archives"]["framework/nfc.jar"]["dex"] = -1
        self.assertEqual(status(), "control_dex_scan_failed")
        self.base["system"]["archives"]["framework/nfc.jar"]["dex"] = 1
        self.assertEqual(status(), "control_provider_requires_source_review")
        self.donor["system"]["libraries"][config.NFC] = "/system/framework/another.jar"
        self.assertEqual(status(), "missing_or_ambiguous_declaration")

    def test_block_changes_to_target_or_enforcement(self):
        self.base["product"]["props"]["ro.control_privapp_permissions"] = "log"
        with self.assertRaises(ValueError):
            config.plan(self.base, self.donor)

    def test_only_current_signer_from_sdk_36_or_37(self):
        cert = " certificate SHA-256 digest: "
        for prefix in ("V3.0 Signer:", "V2 Signer #1:", "Signer #1",
                       "V3.1 Signer: (minSdkVersion=33, maxSdkVersion=2147483647)",
                       "Signer (minSdkVersion=37, maxSdkVersion=37)"):
            records = [prefix+cert+"A"*64, "Source Stamp Signer"+cert+"b"*64,
                       "V3.0 Signer: (minSdkVersion=28, maxSdkVersion=32)"+cert+"c"*64]
            self.assertEqual(signer_digests("\n".join(records)), ["a"*64])
        self.assertFalse(signer_digests("V3.2 Hybrid Classical Signer:"+cert+"a"*64))

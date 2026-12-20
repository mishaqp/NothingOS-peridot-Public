"""Synthetic init branches and property inventories for the peridot staging proposal."""
import copy
import struct
import unittest
from unittest.mock import patch

from tools import init_audit, init_pair as pair
from tools.nothing_ota import FRAMEWORK_HASHES


class Reader:
    def __init__(self, files):
        self.files = files

    def list(self, path):
        return [key.rsplit("/", 1)[-1] for key in self.files if key.rsplit("/", 1)[0] == path] or None

    def read(self, path):
        return self.files.get(path)


def scan(part, files):
    with patch.object(init_audit, "Reader", return_value=Reader(files)):
        return init_audit.scan(None, part)


def inputs():
    executable = bytearray(64)
    executable[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HH", executable, 16, 3, 183)
    init = {
        "/build.prop": b"ro.build.version.sdk=37",
        "/etc/init/mediaserver_dynamic.rc":
            b"import /system/etc/init/hw/mediaserver.64bit_${ro.mediaserver.64b.enable:-false}.rc",
        "/etc/init/hw/init.rc": b"import /system/etc/init/hw/init.${ro.zygote}.rc\non boot\n    class_start main",
        "/etc/init/hw/init.zygote64.rc": b"service zygote /system/bin/app_process64",
        "/etc/init/hw/mediaserver.64bit_true.rc": b"service media /system/bin/mediaserver64\n    class main",
        "/etc/init/hw/mediaserver.64bit_false.rc": b"service media /system/bin/mediaserver32\n    class main",
        "/etc/selinux/plat_property_contexts": b"ro.mediaserver.64b.enable u:object_r:test:s0 exact bool",
        "/bin/app_process64": b"file",
        "/bin/mediaserver64": bytes(executable),
    }
    empty = {"/etc/init/empty.rc": b"#", "/etc/build.prop": b"#"}
    vendor = {"/build.prop": b"ro.zygote=zygote64",
              "/etc/init/boringssl_self_test.rc": b"import /vendor/etc/boringssl_self_test.${ro.zygote}.rc",
              "/etc/boringssl_self_test.zygote64.rc": b"on boot\n    exec_start boringssl_self_test64_vendor",
              "/etc/boringssl_self_test.zygote32.rc": b"on boot\n    exec_start boringssl_self_test32_vendor"}
    base = {"vendor": {"init": scan("vendor", vendor), "props": {"ro.product.vendor.device": "peridot"}},
            "odm": {"init": scan("odm", empty)}}
    donor = {p: {"init": scan(p, init if p == "system" else empty), "verified_sha256": sha}
             for p, sha in FRAMEWORK_HASHES.items()}
    return base, donor


class InitPairTests(unittest.TestCase):
    def test_only_one_verified_override_never_modifies_inventory(self):
        base, donor = inputs()
        before = copy.deepcopy((base, donor))
        mixed = {p: row["init"] for p, row in {**base, **donor}.items()}
        active = pair.choices(mixed)
        self.assertEqual(active["media"]["origin"], "fallback")
        self.assertFalse(active["media"]["executable_listed"])
        self.assertEqual(active["zygote"]["self_tests"], {"vendor": ["boringssl_self_test64_vendor"]})
        self.assertEqual(pair.media_override(base, donor), {pair.MEDIA: "true"})
        self.assertEqual((base, donor), before)

    def test_existing_values_and_unverified_donor_do_not_authorize_override(self):
        base, donor = inputs()
        for value in ("true", "false", "unknown"):
            base["vendor"]["init"]["selectors"]["values"][pair.MEDIA] = [value]
            self.assertEqual(pair.media_override(base, donor), {})
        base, donor = inputs()
        donor["system"]["verified_sha256"] = "0"*64
        self.assertEqual(pair.media_override(base, donor), {})
        self.assertEqual(pair.media_override({}, {}), {})

    def test_ambiguity_missing_or_unproven_evidence_blocks_staging(self):
        for mutation in (
                lambda init: init["services"].append(copy.copy(init["services"][-1])),
                lambda init: init["media_inputs"].update(elf64_arm=False),
                lambda init: init["media_inputs"].update(exact_bool=False),
                lambda init: init["selectors"].update(imports_checked=False),
                lambda init: init["selectors"].update(build_prop_read=False),
                lambda init: init["files"].append("/system/bin/mediaserver32"),
                lambda init: init["files"].remove("/system/bin/mediaserver64"),
                lambda init: init["class_starts"].clear(),
                lambda init: init["selectors"]["imports"].append([pair.MEDIA, "false"]),
                lambda init: init["selectors"]["values"][pair.ZYGOTE].append("zygote32")):
            base, donor = inputs()
            mutation(donor["system"]["init"])
            self.assertEqual(pair.media_override(base, donor), {})

    def test_unrecognized_import_and_mixed_odm_overrides(self):
        files = {"/etc/build.prop": b"import /odm/etc/odm_${ro.boot.hwc}.prop",
                 "/etc/odm_CN.prop": b"#", "/etc/odm_GL.prop": b"#"}
        self.assertFalse(pair.properties(Reader(files), "odm", "")["imports_checked"])
        files["/etc/odm_IN.prop"] = b"ro.mediaserver.64b.enable=true"
        report = pair.properties(Reader(files), "odm", "")
        self.assertTrue(report["imports_checked"])
        self.assertEqual(report["values"][pair.MEDIA], ["true"])
        files["/etc/odm_IN.prop"] = b"import /untrusted"
        self.assertFalse(pair.properties(Reader(files), "odm", "")["imports_checked"])

    def test_non_arm64_and_non_bool_rejected(self):
        reader = Reader({"/bin/mediaserver64": b"\x7fELF\x01\x01\x01" + bytes(60),
                         "/etc/selinux/plat_property_contexts":
                         b"ro.mediaserver.64b.enable u:object_r:test:s0 exact string"})
        self.assertEqual(pair.media_inputs(reader, ""), {"exact_bool": False, "elf64_arm": False})

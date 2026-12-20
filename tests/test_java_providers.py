import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile
import zlib

from tools import java_providers as java


LIB = "com.qti.location.sdk"
JAR = "/system_ext/framework/location.jar"
STALE = "/system/framework/location.jar"


def fixture():
    """Minimal class table for the bounded descriptor check, not an executable DEX."""
    data = bytearray(152) + b"\x03LA;\x00"
    data[:8] = b"dex\n039\0"
    struct.pack_into("<III", data, 32, len(data), 112, 0x12345678)
    struct.pack_into("<IIII", data, 56, 1, 112, 1, 116)
    struct.pack_into("<II", data, 96, 1, 120)
    struct.pack_into("<I", data, 112, 152)
    data[12:32] = hashlib.sha1(data[32:]).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
    return data


def declare(tree, path, extra="", part="system_ext", name=LIB):
    source = "etc/permissions/library%d.xml" % len(tree[part]["java"])
    xml = f'<permissions><library name="{name}" file="{path}" {extra}/></permissions>'.encode()
    tree[part]["java"].extend(java.collect(xml, source))


def tree():
    return {p: {"java": [], "files": [], "archives": {}, "framework_listed": True, "failed": []}
            for p in java.PARTS}


def provide(data, path):
    _, part, relative = path.split("/", 2)
    data[part]["files"].append(path)
    data[part]["archives"][relative] = {"java_dex": {"state": "class_defs", "classes": 3}}


class JavaProvidersTests(unittest.TestCase):
    def setUp(self):
        self.base, self.mixed = tree(), tree()
        declare(self.mixed, JAR)
        provide(self.mixed, JAR)

    def test_numeric_gates_and_private_replacement(self):
        declare(self.mixed, STALE)
        declare(self.mixed, "/bad/opaque", 'max-device-sdk="36"')
        declare(self.mixed, STALE, 'min-device-sdk="38"')
        with tempfile.TemporaryDirectory() as work:
            output = Path(work)/"private"
            result = java.resolve(self.base, self.mixed, output)
            self.assertEqual(result[LIB]["counts"], {"found": 1, "missing": 1, "excluded": 2})
            self.assertNotIn(STALE, json.dumps(result))
            self.assertFalse(result["flash_allowed"])
            plan = json.loads((output/"java-paths.json").read_text())
            item, = plan["changes"][LIB]
            self.assertEqual(item["expected"]["file"], STALE)
            self.assertEqual(item["replace_file"], JAR)
            self.assertEqual(self.mixed["system_ext"]["java"][1]["attrs"]["file"], STALE)
            with self.assertRaises(FileExistsError):
                java.resolve(self.base, self.mixed, output)

    def test_present_conflicting_jars_block_even_if_one_has_bad_dex(self):
        declare(self.mixed, STALE)
        provide(self.mixed, STALE)
        self.assertEqual(java.resolve(self.base, self.mixed)[LIB]["status"], "ambiguous")
        self.mixed["system"]["archives"]["framework/location.jar"] = {}
        self.assertEqual(java.resolve(self.base, self.mixed)[LIB]["status"], "unresolved")

    def test_completed_normalization_requires_no_new_edits(self):
        from tools.peridot_pair import java_inputs
        declare(self.mixed, STALE)
        raw = f'<permissions><library name="{LIB}" file="{STALE}" /></permissions>'.encode()
        with tempfile.TemporaryDirectory() as work, patch("tools.peridot_pair.Reader") as reader:
            directory = Path(work)/"private"
            java.resolve(self.base, self.mixed, directory)
            reader.return_value.read.return_value = raw
            self.assertEqual(java_inputs(Path(work), self.mixed, directory), 1)
            result = directory/"xml/system_ext/etc/permissions/library1.xml"
            self.assertEqual(result.read_bytes(), raw.replace(STALE.encode(), JAR.encode()))

    def test_require_absolute_link_in_verified_image(self):
        alt = "/system"+JAR
        declare(self.mixed, alt)
        reader = Mock(format="erofs", img="/private/system.img")
        for info, data, expected in (
                (b"Size: 11  On-disk size: 11  regular file\n", b"/system_ext", False),
                (b"Size: 11  On-disk size: 11  symlink file\n", b"/product", False),
                (b"Size: 11  On-disk size: 11  symlink file\n", b"/system_ext", True)):
            reader.read.return_value = data
            with patch.object(java, "command", return_value=info):
                self.mixed["system"]["java_aliases"] = java.aliases(reader, "/system")
            result = java.resolve(self.base, self.mixed)[LIB]
            self.assertEqual(result["status"], "single" if expected else "unresolved")
            self.assertEqual(result["replacements"], int(expected))
        # A reversed declaration order cannot make the alias the destination.
        self.mixed["system_ext"]["java"].reverse()
        result = java.resolve(self.base, self.mixed)[LIB]
        self.assertEqual(result["counts"], {"found": 1, "verified_alias": 1})
        raw = f'<permissions><library name="{LIB}" file="{alt}" /></permissions>'.encode()
        self.assertEqual(java.rewrite(raw, "etc/permissions/library1.xml", "system_ext", self.mixed),
                         raw.replace(alt.encode(), JAR.encode()))

    def test_ext4_proof_and_conflicting_attributes(self):
        reader = Mock(format="ext4", img="/private/system.img")
        info = b'Inode: 429  Type: symlink   Mode:  0755   Flags: 0x0\nFast link dest: "/system_ext"\n'
        with patch.object(java, "command", return_value=info):
            links = java.aliases(reader, "/system")
        self.assertEqual(links, {"/system/system_ext": "/system_ext"})
        self.mixed["system"]["java_aliases"] = links
        declare(self.mixed, "/system"+JAR, 'dependency="other.lib"')
        self.assertEqual(java.resolve(self.base, self.mixed)[LIB]["status"], "ambiguous")
        self.assertEqual(java.resolve(self.base, self.mixed)[LIB]["replacements"], 0)

    def test_only_allow_fixed_link_pairs(self):
        reader = Mock(format="ext4", img="/private/vendor.img")
        with patch.object(java, "command") as run:
            self.assertFalse(java.link_matches(reader, "/vendor/odm", "/system_ext"))
            self.assertFalse(java.link_matches(reader, "/vendor/../odm", "/odm"))
            self.assertFalse(java.link_matches(reader, "/vendor/odm", "../../etc"))
            run.assert_not_called()
            run.return_value = b'Inode: 431  Type: symlink   Mode:  0755   Flags: 0x0\nFast link dest: "/odm"\n'
            self.assertTrue(java.link_matches(reader, "/vendor/odm", "/odm"))

    def test_exact_xml_edits_preserve_comments_rules_and_inactive_variants(self):
        source = "etc/permissions/old.xml"
        raw = (f'<permissions><!-- {STALE} --><privapp-permissions package="keep"/>'
               f"<library name='{LIB}' file = '{STALE}'/>"
               f'<library name="{LIB}" file="{STALE}" max-device-sdk="36"/>'
               f'<library name="{LIB}" file="{STALE}"/></permissions>').encode()
        self.mixed["system_ext"]["java"].extend(java.collect(raw, source))
        revised = java.rewrite(raw, source, "system_ext", self.mixed)
        self.assertEqual(revised, raw.replace(f"'{STALE}'".encode(), f"'{JAR}'".encode())
                         .replace(f'"{STALE}"/>'.encode(), f'"{JAR}"/>'.encode()))
        with self.assertRaises(ValueError):
            java.rewrite(raw+b" ", source, "system_ext", self.mixed)
        with self.assertRaises(ValueError):
            java.rewrite(raw, source, "vendor", self.mixed)
        provide(self.mixed, STALE)
        with self.assertRaises(ValueError):
            java.rewrite(raw, source, "system_ext", self.mixed)

    def test_ignore_order_and_block_unknowns(self):
        declare(self.mixed, STALE)
        self.mixed["system_ext"]["java"].reverse()
        self.mixed["system"]["framework_listed"] = False
        self.assertEqual(java.resolve(self.base, self.mixed)[LIB]["status"], "unresolved")
        self.mixed["system"]["framework_listed"] = True
        declare(self.mixed, STALE, 'min-device-sdk="Preview"')
        self.assertEqual(java.resolve(self.base, self.mixed)[LIB]["replacements"], 0)
        self.mixed["odm"]["failed"].append("etc/permissions/x.xml")
        self.assertEqual(java.resolve(self.base, self.mixed)[LIB]["status"], "incomplete")

    def test_no_hardware_rewrites_or_condition_changes(self):
        for attrs, part in (("", "odm"), ('on-bootclasspath-since="37"', "system_ext"),
                            ('dependency="xyz"', "system_ext"), ('min-device-sdk="37"', "system_ext")):
            with self.subTest(attrs=attrs, part=part):
                mixed = tree()
                declare(mixed, JAR)
                provide(mixed, JAR)
                declare(mixed, STALE, attrs, part)
                self.assertEqual(java.resolve(self.base, mixed)[LIB]["replacements"], 0)

    def test_nfc_control_and_apk_users_are_distinct(self):
        for data in (self.base, self.mixed):
            declare(data, STALE, part="odm", name=java.NFC)
        provide(self.base, STALE)
        self.mixed["product"]["archives"]["app/a.apk"] = {"required": [java.NFC], "optional": [java.LPA]}
        result = java.resolve(self.base, self.mixed)
        self.assertEqual(result[java.NFC]["control"], "single")
        self.assertEqual(result[java.NFC]["status"], "absent")
        self.assertEqual(result[java.NFC]["replacements"], 0)
        self.assertEqual(result[java.NFC]["clients"], {"required": 1})
        self.assertEqual(result[java.LPA]["clients"], {"optional": 1})
        self.assertEqual(result[java.LPA]["status"], "undeclared")

    def test_conditional_overlay_dependency_is_not_dropped(self):
        self.mixed["product"]["archives"]["app/a.apk"] = {"required": [java.LPA], "conditional_overlay": True}
        declare(self.mixed, "/product/framework/uimlpalibrary.jar", part="product", name=java.LPA)
        result = java.resolve(self.base, self.mixed)[java.LPA]
        self.assertEqual(result["clients"], {"required": 1, "conditional_required": 1})
        self.assertEqual(result["status"], "absent")
        self.assertEqual(result["replacements"], 0)

    def test_require_exact_peridot_reference_before_retaining_nfc_source(self):
        target = "/system/framework/com.android.nfc_extras.jar"
        for data in (self.base, self.mixed):
            declare(data, target, part="odm", name=java.NFC)
            data["vendor"]["props"] = {"ro.product.vendor.device": "peridot"}
            data["odm"]["java"][0]["sha256"] = java.NFC_ODM_XML_SHA256
        provide(self.base, target)
        self.assertFalse(java.resolve(self.base, self.mixed)[java.NFC]["retain_source_module"])
        dex = self.base["system"]["archives"]["framework/com.android.nfc_extras.jar"]["java_dex"]
        dex.update(classes=9, nfc_matches=8)
        with tempfile.TemporaryDirectory() as work:
            output = Path(work)/"private"
            self.assertTrue(java.resolve(self.base, self.mixed, output)[java.NFC]["retain_source_module"])
            self.assertIn("PRODUCT_PACKAGES += com.android.nfc_extras", (output/"peridot-nfc.mk").read_text())
            self.assertFalse(list(output.rglob("*.jar")))
        self.mixed["odm"]["java"][0]["sha256"] = "0"*64
        self.assertFalse(java.resolve(self.base, self.mixed)[java.NFC]["retain_source_module"])

    def test_archive_structure_and_checksums(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/"provider.jar"
            def info(name, data):
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr(name, data)
                return java.dex_info(path)["state"]
            self.assertEqual(info("classes.dex", fixture()), "class_defs")
            self.assertEqual(info("classes2.dex", fixture()), "bad_multidex")
            self.assertEqual(info("metadata", fixture()), "no_dex")
            data = fixture()
            data[-2] = 18
            self.assertEqual(info("classes.dex", data), "unverified_dex")
            self.assertEqual(info("classes.dex", b"dex\n041\0"), "unverified_dex")

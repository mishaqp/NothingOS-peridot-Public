import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from tools import vintf_inputs as inputs

MANIFEST = b'<manifest version="1.0" type="framework"/>\n'
MATRIX = b'<compatibility-matrix version="1.0" type="framework"/>\n'


class FakeReader:
    format = "erofs"

    def __init__(self, files):
        self.files = files

    def list(self, path):
        prefix = path.rstrip("/")+"/"
        entries = {name[len(prefix):].split("/")[0] for name in self.files if name.startswith(prefix)}
        return sorted(entries) or None

    def read(self, path):
        return self.files.get(path)


class VintfInputsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.archive = self.work/"archive.zip"
        self.archive.write_bytes(b"fixture")
        self.dest = self.work/"out"

    def test_exact_xml_and_numeric_props_only(self):
        files = {
            "/system/etc/vintf/manifest.xml": MANIFEST,
            "/system/etc/vintf/manifest/a.xml": MANIFEST,
            "/system/etc/vintf/compatibility_matrix.202604.xml": MATRIX,
            "/system/etc/vintf/notes": b"private",
            "/system/build.prop": b"ro.system.build.version.sdk=37\nro.other=private\n",
            "/system/apex/test.apex": b"ignored",
        }
        files.update({k.removeprefix("/system"): v for k, v in files.items()})
        with patch.object(inputs, "Reader", return_value=FakeReader(files)):
            counts = inputs.stage_partition(None, "system", self.work, False)
        self.assertEqual(counts, {"xml": 3, "api_properties": 1, "apex": None})
        root = self.work/"system"
        self.assertEqual((root/"etc/vintf/manifest/a.xml").read_bytes(), MANIFEST)
        self.assertEqual((root/"build.prop").read_text(), "ro.system.build.version.sdk=37\n")
        self.assertFalse((root/"etc/vintf/notes").exists())
        self.assertFalse((root/"apex").exists())

    def test_legacy_and_sku_manifest_paths(self):
        files = {"/etc/manifest_sku.xml": MANIFEST, "/etc/vintf/manifest.xml": MANIFEST}
        self.assertEqual(inputs.xml_files(FakeReader(files), "", "odm"),
                         {"etc/manifest_sku.xml", "etc/vintf/manifest.xml"})
        legacy = FakeReader({"/manifest.xml": MANIFEST, "/compatibility_matrix.xml": MATRIX})
        self.assertEqual(inputs.xml_files(legacy, "", "vendor"),
                         {"manifest.xml", "compatibility_matrix.xml"})

    def test_reject_conflicts_and_invalid_fragments(self):
        for other in (MATRIX, None, b"not xml"):
            files = {"/system/etc/vintf/manifest.xml": MANIFEST, "/etc/vintf/manifest.xml": other}
            with tempfile.TemporaryDirectory(dir=self.work) as dest, self.assertRaises(ValueError):
                inputs.copy_xml(FakeReader(files), ("/system", ""), "system", Path(dest))
        with self.assertRaisesRegex(ValueError, "conflicting API"):
            inputs.api_properties(FakeReader({"/build.prop": b"ro.product.first_api_level=34",
                                              "/etc/build.prop": b"ro.product.first_api_level=37"}), ("",))

    def test_apex_is_opt_in_and_bounded(self):
        package = io.BytesIO()
        with zipfile.ZipFile(package, "w") as archive:
            archive.writestr("original_apex", b"fixture")
        data = package.getvalue()
        reader = FakeReader({"/apex/foo_compressed.apex": data, "/apex/other": b"ignored"})
        def copy(reader, path, dst, limit):
            self.assertEqual(limit, inputs.MAX_APEX_BYTES)
            dst.write_bytes(reader.read(path))
        with patch.object(inputs, "read_policy", side_effect=copy):
            with patch.object(inputs, "MAX_APEX_TOTAL", 1), self.assertRaisesRegex(ValueError, "exceed"):
                inputs.copy_apex(reader, ("",), self.work)
            self.assertEqual(inputs.copy_apex(reader, ("",), self.work), 1)
        self.assertEqual((self.work/"apex/foo_compressed.apex").read_bytes(), data)

    def test_reject_symlinks_and_traversal(self):
        alias = self.work/"alias"
        alias.symlink_to(self.work)
        for out in (alias, alias/"inputs", self.work):
            with self.assertRaisesRegex(ValueError, "destination"):
                inputs.stage("base", self.archive, out)
        reader = FakeReader({})
        reader.list = lambda path: ["../bad.xml"]
        with self.assertRaisesRegex(ValueError, "unsafe"):
            inputs.copy_xml(reader, ("",), "system", self.work)

    def test_failed_pin_keeps_archive_and_hides_outputs(self):
        with self.assertRaisesRegex(ValueError, "SHA mismatch"):
            inputs.stage("base", self.archive, self.dest, consume=True)
        self.assertTrue(self.archive.exists())
        self.assertFalse(self.dest.exists())

    def test_donor_cannot_supply_boot(self):
        with self.assertRaisesRegex(ValueError, "only available"):
            inputs.stage("donor", self.archive, self.dest, consume=True, boot=True)
        self.assertTrue(self.archive.exists())

    def test_boot_uses_peridot_payload_only(self):
        parts = {p: p.encode() for p in inputs.FRAMEWORK + inputs.HARDWARE + ("boot",)}
        def fake_extract(src, partition, offset, block, dst):
            dst.write_bytes(partition)
        with patch.object(inputs, "unpack_zip", side_effect=lambda src, dst: dst.touch()), \
             patch.object(inputs, "manifest", return_value=(parts, 0, 4096)), \
             patch.object(inputs, "extract_partition", side_effect=fake_extract), \
             patch.object(inputs, "stage_partition", return_value={}):
            result = inputs.stage("base", self.archive, self.dest, consume=True, boot=True)
        self.assertEqual(set(result), set(inputs.FRAMEWORK + inputs.HARDWARE))
        self.assertEqual((self.dest/"boot.img").read_bytes(), b"boot")
        self.assertFalse(self.archive.exists())

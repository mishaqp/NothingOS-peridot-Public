"""Tests for the independent Neoteric reference, without real firmware."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tools import neoteric_audit as ref
from tools.compare_ota import digest


def reference():
    partitions = {key: {"size": 4096, "sha256": "a"*64} for key in ref.REQUIRED}
    layout = {"partitions": partitions,
              "groups": [{"name": "qti_dynamic_partitions", "max_size": 9122611200,
                          "partitions": sorted(ref.DYNAMIC)}]}
    storage = {"payload_spl": ref.SPL, "protobuf_checked": True, "max_timestamp": 1796558933,
               "virtual_ab": {"snapshot_enabled": True}, "nonzero_cow_hints": 0, "cow_hint_bytes": 0,
               "postinstall": {}}
    return {"device": "peridot", "sdk": "37", "ota_type": "AB", "security_patch": ref.SPL,
            "layout": layout, "storage": storage}


class NeotericTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.path = self.work/"fixture"
        self.path.write_bytes(b"fixture")

    def test_pins_before_opening_zip(self):
        with self.assertRaisesRegex(ValueError, "size"):
            ref.inspect_reference(self.path)
        test = ref.RELEASES["120951"]._replace(size=self.path.stat().st_size)
        with patch.dict(ref.RELEASES, {"120951": test}):
            with self.assertRaisesRegex(ValueError, "SHA mismatch"):
                ref.inspect_reference(self.path)

    @patch.object(ref, "inspect_ota")
    def test_explicit_releases_do_not_fall_back(self, inspect):
        self.assertEqual(ref.DEFAULT_RELEASE, "120951")
        for release, other in (("082438", "120951"), ("120951", "082438")):
            pin = ref.RELEASES[release]
            self.assertNotEqual(pin.sha256, ref.RELEASES[other].sha256)
            with patch.dict(ref.RELEASES, {release: pin._replace(size=self.path.stat().st_size)}):
                with self.assertRaisesRegex(ValueError, "size"):
                    ref.inspect_reference(self.path, other)
                inspect.assert_not_called()
                inspect.return_value = reference()
                if release == "082438":
                    with self.assertRaisesRegex(ValueError, "release timestamp"):
                        ref.inspect_reference(self.path, release)
                    inspect.return_value["storage"]["max_timestamp"] = 1796545338
                _, summary = ref.inspect_reference(self.path, release)
                self.assertEqual(summary["release"], release)
                inspect.assert_called_with(self.path, pin.sha256)
                inspect.reset_mock()

    @patch.dict(ref.RELEASES, {"120951": ref.RELEASES["120951"]._replace(size=len(b"fixture"))})
    @patch.object(ref, "inspect_ota")
    def test_require_linked_metadata_and_known_dynamic_group(self, inspect):
        baseline = reference()
        inspect.return_value = baseline
        _, summary = ref.inspect_reference(self.path)
        inspect.assert_called_once_with(self.path, ref.RELEASES["120951"].sha256)
        self.assertTrue(summary["newer_spl_than_crdroid"])
        self.assertTrue(summary["newer_spl_than_donor"])
        self.assertFalse(summary["snapshot_space_verified"])
        self.assertTrue(summary["timestamp_in_release_window"])
        inspect.return_value = deepcopy(baseline)
        inspect.return_value["storage"]["max_timestamp"] = ref.PUBLISHED + 1
        with self.assertRaisesRegex(ValueError, "release timestamp"):
            ref.inspect_reference(self.path)
        for attr, value in (("device", "marble"), ("sdk", "36"), ("security_patch", "2026-11-01")):
            inspect.return_value = {**baseline, attr: value}
            with self.assertRaisesRegex(ValueError, "metadata mismatch"):
                ref.inspect_reference(self.path)
        for key in ("payload_spl", "protobuf_checked", "max_timestamp"):
            inspect.return_value = {**baseline, "storage": {**baseline["storage"], key: None}}
            with self.assertRaisesRegex(ValueError, "metadata mismatch"):
                ref.inspect_reference(self.path)
        inspect.return_value = deepcopy(baseline)
        inspect.return_value["layout"]["groups"][0]["partitions"].append("extra")
        with self.assertRaisesRegex(ValueError, "dynamic partitions"):
            ref.inspect_reference(self.path)
        inspect.return_value = deepcopy(baseline)
        del inspect.return_value["layout"]["partitions"]["boot"]
        with self.assertRaisesRegex(ValueError, "partition information"):
            ref.inspect_reference(self.path)

    def test_recheck_extracted_partition(self):
        image = self.work/"boot.img"
        image.write_bytes(b"data")
        ota = reference()
        ota["layout"]["partitions"]["boot"] = {"size": 4, "sha256": digest(image)}
        self.assertEqual(ref.checked_image(None, {}, 0, 0, self.work, "boot", ota), image)
        image.write_bytes(b"diff")
        with self.assertRaisesRegex(ValueError, "partition mismatch"):
            ref.checked_image(None, {}, 0, 0, self.work, "boot", ota)

    @patch.object(ref, "notice")
    @patch.object(ref, "hardware")
    @patch.object(ref, "signatures")
    @patch.object(ref, "inspect_reference")
    def test_reference_never_authorizes_flash(self, inspect, signatures, hardware, notice):
        with zipfile.ZipFile(self.path, "w") as archive:
            archive.writestr("payload.bin", b"fixture")
        inspect.return_value = (reference(), {"timestamp_in_release_window": True})
        signatures.return_value = {"whole_file_verified": True, "payload_metadata_verified": True,
                                   "payload_verified": True, "avbtool_verified": True}
        hardware.return_value = {"mismatches": []}
        self.assertTrue(ref.audit(self.path))
        self.assertFalse(notice.call_args.args[1]["flash_allowed"])
        self.assertFalse(notice.call_args.args[1]["installed_release_verified"])
        signatures.return_value["payload_verified"] = False
        self.assertFalse(ref.audit(self.path))
        self.assertEqual(list(self.work.iterdir()), [self.path])

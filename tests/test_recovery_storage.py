"""Small synthetic OTA messages and boot headers, never install packages."""
from copy import deepcopy
import gzip
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipInfo

from test_compare_ota import integer, msg
from tools.recovery_storage import (
    DYNAMIC, FRAMEWORK, check_paths, check_storage_profile, check_update_flags,
    cpio_fstabs, inspect_fstab, inspect_logical_image, payload_storage, ramdisk_fstabs, release_identity,
)


class StorageTests(unittest.TestCase):
    @patch("tools.recovery_storage.Reader")
    def test_build_identity_binds_fingerprint_to_real_android_release(self, reader):
        image = reader.return_value
        fp = "Example/project/peridot:17/BUILD.17/rev1:user/release-keys"
        data = (f"ro.build.fingerprint={fp}\nro.build.version.release=17\n"
                "ro.build.id=BUILD.17\nro.build.version.incremental=rev1\n"
                "ro.build.version.sdk=37\nro.build.version.security_patch=2026-11-05\n"
                "ro.build.date.utc=101\nro.build.type=user\n")
        ota = {"build": fp, "build_incremental": "rev1", "sdk": "37",
               "security_patch": "2026-11-05", "storage": {"max_timestamp": 101}}
        image.read.return_value = data.encode()
        self.assertTrue(release_identity(image, ota)["consistent"])
        for field in ("build", "build_incremental", "sdk", "security_patch"):
            self.assertFalse(release_identity(image, {**ota, field: "other"})["consistent"])
        for old, replacement in ((":17/", ":16/"), ("peridot:", "other:"), ("BUILD.17", "OLD"),
                                 ("rev1", "rev2"), (":user/", ":userdebug/"), ("rev1", "rev1|rev2")):
            changed = fp.replace(old, replacement)
            image.read.return_value = data.replace(fp, changed).encode()
            self.assertFalse(release_identity(image, {**ota, "build": changed})["consistent"])
        for bad in (b"", data.encode()+b"ro.build.id=BUILD.17\n", data.replace("=101", "=102").encode()):
            image.read.return_value = bad
            self.assertFalse(release_identity(image, ota)["consistent"])

    @patch("tools.recovery_preflight.verify_layout")
    def test_pinned_control_cannot_pass_as_candidate_by_identity(self, layout):
        from tools.recovery_preflight import verify_candidate
        base = {}
        for value in ({}, {"consistent": False}, {"consistent": 1}):
            layout.return_value = {"logical_images": {"system": {"release_identity": value}}}
            with self.assertRaisesRegex(ValueError, "build identity"):
                verify_candidate(None, base, base)
        layout.return_value = {"logical_images": {"system": {"release_identity": {"consistent": True}}}}
        self.assertEqual(verify_candidate(None, base, {}), layout.return_value)

    def test_reject_ambiguous_names_and_parallel_installers(self):
        normal = [ZipInfo("payload.bin"), ZipInfo("META-INF/com/android/metadata.pb")]
        check_paths(normal)
        for extra in ("../payload.bin", "Payload.bin", ".//foo", "a\\b", "a/./b", "a/../b",
                      "partitions/product.br", "payload.bin/other", "inner/payload.bin",
                      "META-INF/com/google/android/update-binary", "vendor.img.zst",
                      "META-INF/com/google/android/updater-script", "foo\0hidden"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                check_paths(normal + [ZipInfo(extra)])
        link = ZipInfo("link")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaises(ValueError):
            check_paths(normal + [link])

    def test_consistent_metadata_without_downgrade(self):
        device = msg(1, b"peridot")
        post = (device + msg(2, b"fake-build") + msg(3, b"123") + integer(4, 101)
                + msg(5, b"37") + msg(6, b"2026-11-01"))
        proto = integer(1, 1) + msg(5, device) + msg(6, post)
        meta = {"post-sdk-level": "37", "post-security-patch-level": "2026-11-01",
                "post-timestamp": "101", "post-build": "fake-build", "post-build-incremental": "123"}
        self.assertTrue(check_update_flags(meta, {}, proto))
        self.assertFalse(check_update_flags(meta, {}, None))
        for key in ("ota-wipe", "ota-downgrade", "spl-downgrade", "pre-build", "ota-retrofit-dynamic-partitions"):
            with self.assertRaisesRegex(ValueError, "downgrade"):
                check_update_flags({**meta, key: "yes"}, {}, proto)
        for key in ("POWERWASH", "SPL_DOWNGRADE", "DISABLE_VERITY"):
            with self.assertRaisesRegex(ValueError, "downgrade"):
                check_update_flags(meta, {key: "1"}, proto)
        for field in (2, 3, 7, 9):
            with self.assertRaisesRegex(ValueError, "update flags"):
                check_update_flags(meta, {}, proto + integer(field, 1))
        with self.assertRaisesRegex(ValueError, "postconditions"):
            check_update_flags({**meta, "post-timestamp": "102"}, {}, proto)
        with self.assertRaisesRegex(ValueError, "device"):
            check_update_flags(meta, {}, proto.replace(b"peridot", b"marble1"))
        with self.assertRaisesRegex(ValueError, "streaming tables"):
            check_update_flags(meta, {}, proto + msg(4, msg(1, b"ota-property-files") + msg(2, b"x")))

    def test_check_virtual_ab_separately_from_dynamic_groups(self):
        dynamic = integer(2, 1) + integer(3, 1) + msg(4, b"lz4") + integer(5, 3)
        part = (msg(1, b"system") + integer(2, 1) + msg(3, b"system/bin/otapreopt_script") + msg(4, b"ext4")
                + integer(9, 1) + integer(19, 4096))
        header = msg(13, part) + integer(14, 101) + msg(18, b"2026-11-01")
        meta = {"post-security-patch-level": "2026-11-01", "post-timestamp": "101"}
        data = payload_storage(header + msg(15, dynamic), meta)
        self.assertEqual(data["cow_hint_bytes"], 4096)
        self.assertFalse(data["snapshot_space_verified"])
        self.assertEqual(data["postinstall"]["system"], {"filesystem": "ext4", "optional": True})
        data["protobuf_checked"] = True
        group = {"name": "qti_dynamic_partitions", "max_size": 9122611200, "partitions": sorted(DYNAMIC)}
        baseline = {"storage": data, "layout": {"groups": [group]}}
        check_storage_profile(baseline, baseline)
        for key, value in (("snapshot_enabled", False), ("compression", "gz"),
                           ("cow_version", 2), ("vabc_enabled", False)):
            changed = deepcopy(baseline)
            changed["storage"]["virtual_ab"][key] = value
            with self.assertRaisesRegex(ValueError, "Virtual A/B"):
                check_storage_profile(baseline, changed)
        for key, value in (("max_timestamp", 99), ("protobuf_checked", False), ("payload_spl", "")):
            with self.assertRaises(ValueError):
                check_storage_profile(baseline, {**baseline, "storage": {**data, key: value}})
        for extra in (integer(2, 0), integer(6, 8)):
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                payload_storage(header + msg(15, dynamic + extra), meta)
        with self.assertRaisesRegex(ValueError, "security patch"):
            payload_storage(header, {**meta, "post-security-patch-level": "2026-12-01"})
        with self.assertRaisesRegex(ValueError, "timestamp"):
            payload_storage(header, {**meta, "post-timestamp": "999"})
        with self.assertRaisesRegex(ValueError, "unexpected postinstall"):
            payload_storage(header.replace(b"otapreopt_script", b"otapreopt_hidden"), meta)

    @patch("tools.recovery_storage.Reader")
    def test_require_matching_reconstructed_system(self, reader):
        image = reader.return_value
        image.format = "erofs"
        data = {"/system/build.prop": b"ro.build.version.sdk=37\nro.build.date.utc=101\n"
                b"ro.build.version.security_patch=2026-11-01\n",
                "/system/bin/otapreopt_script": b"fixture"}
        image.read.side_effect = data.get
        storage = {"max_timestamp": 101, "postinstall": {"system": {"filesystem": "erofs"}}}
        ota = {"sdk": "37", "security_patch": "2026-11-01", "storage": storage}
        self.assertTrue(inspect_logical_image(None, "system", ota)["system_version_matches"])
        data["/build.prop"] = b"ro.build.version.security_patch=2026-09-01"
        with self.assertRaisesRegex(ValueError, "contradict"):
            inspect_logical_image(None, "system", ota)
        del data["/system/bin/otapreopt_script"]
        with self.assertRaisesRegex(ValueError, "postinstall program"):
            inspect_logical_image(None, "system", ota)
        storage["postinstall"]["system"]["filesystem"] = "ext4"
        with self.assertRaisesRegex(ValueError, "postinstall filesystem"):
            inspect_logical_image(None, "system", ota)

    def test_first_stage_mounts_and_encryption(self):
        rows = []
        for target in sorted(DYNAMIC):
            avb = "vbmeta_system" if target in FRAMEWORK else "vbmeta"
            rows.append(f"{target} /{target} erofs ro wait,logical,slotselect,first_stage_mount,avb={avb}")
        rows.extend(("/by-name/metadata /metadata f2fs nosuid wait,first_stage_mount",
                     "/by-name/userdata /data f2fs inlinecrypt latemount,checkpoint=fs,"
                     "fileencryption=aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized+wrappedkey_v0,"
                     "keydirectory=/metadata/vold/metadata_encryption,"
                     "metadata_encryption=aes-256-xts:wrappedkey_v0"))
        table = "\n".join(rows)
        report = inspect_fstab(table.encode())
        self.assertTrue(report["fbe_v2"])
        self.assertFalse(report["decryption_tested"])
        for bad in ("slotselect", "metadata_encryption=", "inlinecrypt", "checkpoint=fs",
                    "fileencryption=", "wrappedkey_v0", "avb=vbmeta_system", "first_stage_mount"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                inspect_fstab(table.replace(bad, "absent").encode())
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            inspect_fstab((table+"\n"+rows[-1]).encode())
        with self.assertRaisesRegex(ValueError, "EROFS"):
            inspect_fstab(table.replace("erofs", "ext4").encode())

    def test_fragment_offsets_cpio_and_gzip_recovery(self):
        def align(data, page=4):
            return data + b"\0" * (-len(data) % page)

        def record(path, contents):
            numbers = [1, 0o100644, 0, 0, 1, 1, len(contents), 0, 0, 0, 0, len(path)+1, 0]
            hdr = b"070701"+b"".join(f"{n:08x}".encode() for n in numbers)
            return align(hdr+path+b"\0") + align(contents)

        cpio = record(b"first_stage_ramdisk/fstab.qcom", b"table") + record(b"TRAILER!!!", b"")
        with self.assertRaisesRegex(ValueError, "bounds"):
            list(cpio_fstabs(cpio[:-10]))
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/"fixture"
            header = bytearray(4096)
            struct.pack_into("<8sII", header, 0, b"VNDRBOOT", 4, 4096)
            struct.pack_into("<I", header, 24, len(cpio))
            struct.pack_into("<II", header, 2096, 2128, 24)
            struct.pack_into("<III", header, 2112, 108, 1, 108)
            code = header + align(cpio, 4096) + bytes(4096)
            path.write_bytes(code + struct.pack("<II", len(cpio), 0) + bytes(100))
            self.assertEqual(ramdisk_fstabs(path, "vendor_boot"), [b"table"])
            path.write_bytes(code + struct.pack("<II", len(cpio), 4) + bytes(100))
            with self.assertRaisesRegex(ValueError, "extent"):
                ramdisk_fstabs(path, "vendor_boot")
            compressed = gzip.compress(cpio)
            recovery = bytearray(4096)
            struct.pack_into("<8sII", recovery, 0, b"ANDROID!", 1, len(compressed))
            struct.pack_into("<I", recovery, 40, 4)
            path.write_bytes(recovery + bytes(4096) + compressed)
            self.assertEqual(ramdisk_fstabs(path, "recovery"), [b"table"])

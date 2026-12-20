"""Small synthetic recovery fixtures only, never a package or runnable image."""
import gzip
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_orangefox_audit import entry, boot
from tools import recovery_profile as profile
from tools import orangefox_audit as ramdisk
from tools import trust_audit as trust


def cert_zip(pairs):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, value in pairs:
            archive.writestr(name, value)
    return out.getvalue()


def sample_files(store):
    return {
        profile.STORE: store,
        profile.RECOVERY: b"\x7fELF\0payload.bin payload_properties.txt /system/bin/update_engine_sideload"
                          b" /system/etc/security/otacerts.zip",
        profile.ENGINE: b"\x7fELF\0/system/etc/security/otacerts.zip",
        "system/bin/snapuserd": b"\x7fELF",
        "vendor/bin/hw/android.hardware.boot-service.qti.recovery": b"\x7fELF",
        "prop.default": b"ro.build.type=user\nro.secure=1\nro.debuggable=0\nro.build.ab_update=true\n"
                        b"ro.virtual_ab.enabled=true\nro.test=unknown-private-value\n"
    }


class RecoveryProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pem = trust.openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                                "-x509", "-nodes", "-sha256", "-subj", "/CN=fixture",
                                "-keyout", "/dev/null", "-days", "1", data=b"")
        cls.spki = ramdisk.certificate(cls.pem)["spki_sha256"]
        cls.store = cert_zip([("keys/sample.x509.pem", cls.pem)])

    def test_exact_store_path_and_android_pem_suffix(self):
        issues = set()
        files = sample_files(self.store)
        result = profile._inventory(files, self.spki, issues)
        self.assertTrue(result["ota_key_in_store"])
        self.assertEqual(issues, set())
        self.assertFalse(result["programs"]["bootctl"])
        self.assertNotIn("unknown-private-value", json.dumps(result))
        files["wrong/otacerts.zip"] = files.pop(profile.STORE)
        files[profile.STORE] = cert_zip([("other.pem", self.pem)])
        self.assertIsNone(profile._inventory(files, self.spki, issues)["ota_key_in_store"])
        self.assertIn("no_recovery_x509_pem_entries", issues)
        self.assertNotIn("ota_key_absent_from_recovery_store", issues)

    def test_missing_corrupt_and_mismatched_store_are_distinct(self):
        for data, reason in ((None, "missing_recovery_store"), (b"bad zip", "unreadable_recovery_store"),
                             (cert_zip([("x509.pem", b"")]), "invalid_recovery_certificate_entry")):
            issues = set()
            files = sample_files(data)
            if data is None:
                del files[profile.STORE]
            result = profile._inventory(files, self.spki, issues)
            self.assertIsNone(result["ota_key_count"])
            self.assertIsNone(result["ota_key_in_store"])
            self.assertEqual(issues, {reason, "missing_usable_recovery_keys"})
        issues = set()
        result = profile._inventory(sample_files(self.store), "0"*64, issues)
        self.assertIs(result["ota_key_in_store"], False)
        self.assertEqual(issues, {"ota_key_absent_from_recovery_store"})

    def test_malformed_pem_invalidates_even_a_matching_store(self):
        for other in (b"not a PEM", self.pem+self.pem):
            store = cert_zip([("good.x509.pem", self.pem), ("bad.x509.pem", other)])
            issues = set()
            result = profile._inventory(sample_files(store), self.spki, issues)
            self.assertTrue(result["observed_ota_spki"])
            self.assertIsNone(result["ota_key_in_store"])
            self.assertEqual(issues, {"malformed_recovery_certificate", "missing_usable_recovery_keys"})

    def test_unacceptable_certificate_algorithms_do_not_imply_absent_key(self):
        for curve, digest, reason in (
                ("prime256v1", "-sha384", "unsupported_recovery_certificate_signature"),
                ("secp384r1", "-sha256", "unsupported_recovery_certificate_key")):
            other = trust.openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:"+curve,
                                  "-x509", "-nodes", digest, "-subj", "/CN=fixture",
                                  "-keyout", "/dev/null", "-days", "1", data=b"")
            spki = ramdisk.certificate(other)["spki_sha256"]
            store = cert_zip([("key.x509.pem", other)])
            issues = set()
            result = profile._inventory(sample_files(store), spki, issues)
            self.assertTrue(result["observed_ota_spki"])
            self.assertIsNone(result["ota_key_in_store"])
            self.assertEqual(issues, {reason, "missing_usable_recovery_keys"})

    def test_legacy_digest_cannot_hide_a_public_test_key(self):
        pub = ramdisk.openssl(["x509", "-pubkey", "-noout"], self.pem)
        desc = (b"    Signature Algorithm: sha1WithRSAEncryption\n"
                b"    Public Key Algorithm: rsaEncryption\n"
                b"    Signature Algorithm: sha1WithRSAEncryption\n")
        key = b"Public-Key: (2048 bit)\nExponent: 65537 (0x10001)\n"
        with patch.object(ramdisk, "openssl", side_effect=[desc, pub, key]), \
                patch.object(ramdisk, "public_key_hash", return_value=ramdisk.TEST_SPKI):
            issues = set()
            result = profile._inventory(sample_files(self.store), self.spki, issues)
        self.assertIsNone(result["ota_key_in_store"])
        self.assertIn("legacy_recovery_certificate_signature", issues)
        self.assertIn("public_test_key_in_otacerts", issues)

    def test_signature_skip_marker_in_library_blocks_matching_store(self):
        issues = set()
        files = sample_files(self.store)
        files["system/lib64/libpayload.so"] = b"\x7fELF\0Payload signature verification skipped\0"
        result = profile._inventory(files, self.spki, issues)
        self.assertTrue(result["ota_key_in_store"])
        self.assertIn("payload_verification_skip_marker", issues)

    @patch.object(profile, "_certificates", return_value=({ramdisk.TEST_SPKI}, set()))
    def test_untrusted_certificate_mismatched_paths_and_risky_hooks(self, unused):
        files = sample_files(self.store)
        files["other/update_engine_sideload"] = files.pop(profile.ENGINE)
        files["system/bin/pre_rom_flash.sh"] = b"setprop ro.build.version.security_patch private\n"
        files["system/etc/init/update.rc"] = b"on boot\n    rm /metadata/ota/progress\n"
        files["system/etc/prop.default"] = b"ro.build.type=userdebug\nro.ota.allow_downgrade=true\n"
        files[profile.RECOVERY] += b" pre_rom_flash"
        issues = set()
        result = profile._inventory(files, self.spki, issues)
        self.assertTrue({"custom_rom_hook", "custom_rom_hook_reference", "changes_reported_spl",
                         "removes_ota_metadata", "public_test_key_in_otacerts", "ota_key_absent_from_recovery_store",
                         "unconfirmed_update_engine_sideload", "unconfirmed_ro.build.type",
                         "unsafe_downgrade_setting"} <= issues)
        self.assertNotIn("private", json.dumps(result))

    def test_v4_recovery_ramdisks_and_symlinks(self):
        raw = entry("first", b"sample") + entry("second", b"sample", mode=0o120777) + entry("TRAILER!!!")
        self.assertEqual(profile._files(boot(raw)), {"first": b"sample"})
        for fragment in (raw, gzip.compress(raw)):
            header = bytearray(boot(raw)[:4096])
            struct.pack_into("<I", header, 12, len(fragment))
            self.assertEqual(profile._files(bytes(header)+fragment), {"first": b"sample"})
            with self.assertRaises(ValueError):
                profile._files(bytes(header)+fragment[:-1])

    @patch.object(profile.storage, "inspect_fstab")
    @patch.object(profile.storage, "vendor_fstab", return_value=b"source")
    @patch.object(profile.storage, "ramdisk_fstabs", return_value=[b"source"])
    def test_recovery_fstab_must_match_both_vendor_sources(self, boot_fstab, vendor, inspect_fstab):
        inspect_fstab.return_value = {"fbe_v2": True, "matches_device_tree": True, "metadata_encryption": True,
                                       "checkpoint_fs": True, "wrapped_key_v0": True}
        files = {"system/etc/recovery.fstab": b"source"}
        issues = set()
        self.assertTrue(profile._storage(Path("."), files, issues)["same_as_vendor_and_vendor_boot"])
        self.assertFalse(issues)
        boot_fstab.return_value = [b"different"]
        self.assertFalse(profile._storage(Path("."), files, issues)["same_as_vendor_and_vendor_boot"])
        self.assertIn("fstab_disagreement", issues)
        files["fstab.qcom"] = b"source"
        profile._storage(Path("."), files, issues)
        self.assertIn("unconfirmed_peridot_storage", issues)

    def test_no_result_can_approve_an_installation(self):
        with tempfile.TemporaryDirectory() as work:
            with self.assertRaises(ValueError):
                profile.inspect(work, {"self_consistent": False})
            report = {"self_consistent": True, "avb": {"avbtool_verified": True},
                      "ota_spki_sha256": self.spki}
            result = profile.inspect(work, report)
            self.assertIn("incomplete_recovery_inspection", result["blocking_findings"])
            self.assertIn("avb_verification_incomplete", result["blocking_findings"])
            self.assertFalse(result["flash_allowed"])

    @unittest.skipUnless(shutil.which("avbtool"), "optional AOSP avbtool")
    def test_signed_recovery_chain_and_debug_properties(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            key = root / "test.key"
            pem = trust.openssl("req", "-newkey", "rsa:2048", "-nodes", "-x509", "-sha256",
                                "-subj", "/CN=fixture", "-keyout", key, "-days", "1", data=b"")
            files = sample_files(cert_zip([("sample.x509.pem", pem)]))
            files["prop.default"] += b"ro.debuggable=1\n"
            raw = b"".join(entry(name, content) for name, content in files.items())+entry("TRAILER!!!")
            image = root/"recovery.img"
            image.write_bytes(boot(raw))
            for part in ("vendor", "vendor_boot"):
                (root/(part+".img")).write_bytes(b"fixture")

            def avbtool(*args):
                subprocess.run(["avbtool", *args], cwd=d, capture_output=True, check=True)

            auth = ["--algorithm", "SHA256_RSA2048", "--key", key]
            avbtool("extract_public_key", "--key", key, "--output", "child.pub")
            avbtool("add_hash_footer", "--image", "recovery.img", "--partition_name", "recovery",
                    "--partition_size", "524288", "--hash_algorithm", "sha256", *auth)
            avbtool("make_vbmeta_image", "--output", "vbmeta.img", "--padding_size", "4096",
                    "--chain_partition", "recovery:1:child.pub", "--flags", "3", *auth)
            avbtool("verify_image", "--image", "vbmeta.img", "--follow_chain_partitions")
            raw = image.read_bytes()
            offset, length = struct.unpack_from(">QQ", raw, len(raw)-44)
            root_image = trust.vbmeta((root/"vbmeta.img").read_bytes())[0]
            child = trust.vbmeta(raw[offset:offset+length])[0]
            report = {"self_consistent": True, "ota_spki_sha256": ramdisk.certificate(pem)["spki_sha256"],
                      "avb": {"avbtool_verified": True, "chain_keys_match": True,
                              "images": {"vbmeta": root_image, "recovery": child}}}
            result = profile.inspect(root, report)
            self.assertTrue(result["avb"]["matches_verified_chain"])
            self.assertTrue(result["ota_key_in_store"])
            self.assertIn("nonzero_flags_vbmeta", result["blocking_findings"])
            self.assertIn("unconfirmed_ro.debuggable", result["blocking_findings"])
            self.assertFalse(result["flash_allowed"])
            child["flags"] = 1
            self.assertIn("recovery_avb_link_unconfirmed", profile.inspect(root, report)["blocking_findings"])

"""Synthetic boot images, ramdisks and public certificates only."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from tools import orangefox_audit as fox


def entry(name, content=b"", mode=0o100644):
    path = name.encode() + b"\0"
    fields = [0, mode, 0, 0, 1, 0, len(content), 0, 0, 0, 0, len(path), 0]
    hdr = b"070701" + b"".join(b"%08x" % item for item in fields)
    pad = lambda data: data + b"\0" * (-len(data) % 4)
    return pad(hdr + path) + pad(content)


def boot(raw):
    # A legacy LZ4 frame with a single literal-only block.
    count, end = divmod(len(raw)-15, 255)
    block = b"\xf0" + b"\xff" * count + bytes([end]) + raw
    payload = b"\x02\x21\x4c\x18" + struct.pack("<I", len(block)) + block
    image = bytearray(4096)
    image[:8] = b"ANDROID!"
    struct.pack_into("<4I", image, 8, 0, len(payload), 0, 1584)
    struct.pack_into("<I", image, 40, 4)
    return bytes(image) + payload


class RecoveryInspectionTests(unittest.TestCase):
    def test_metadata_only_from_regular_files(self):
        image = boot(entry("system/bin/recovery", b"\x7fELFsecret payload.bin otacerts.zip")
                     + entry("system/bin/bootctl", b"\x7fELFget-snapshot-merge-status")
                     + entry("system/bin/update_engine", b"\x7fELF", mode=0o120777)
                     + entry("system/etc/recovery.fstab", b"/dev/abc /data f2fs rw fileencryption=x,checkpoint=fs")
                     + entry("script.sh", b"# snapuserd\nsecret /metadata/ota\n")
                     + entry("TRAILER!!!"))
        report = fox.summarize(image)
        self.assertNotIn("secret", json.dumps(report))
        self.assertNotIn("update_engine", report["elf_sha256"])
        self.assertEqual(report["elf_string_hints"]["recovery"], ["otacerts.zip", "payload.bin"])
        self.assertEqual(report["mounts"][0]["rows"], [["/data", "f2fs", ["checkpoint", "fileencryption"]]])
        self.assertEqual(report["script_hints"][0]["markers"], ["/metadata/ota"])
        self.assertFalse(any(report["limits"].values()))

    def test_first_stage_and_recovery_mount_syntax(self):
        rows = fox.fstab_rows(b"# metadata\n/system erofs /dev/x flags=display=System\n"
                              b"vendor /vendor ext4 ro avb=vbmeta,slotselect,logical,first_stage_mount")
        self.assertEqual(rows[0], ["/system", "erofs", []])
        self.assertEqual(rows[1], ["/vendor", "ext4", ["avb", "first_stage_mount", "logical", "slotselect"]])

    def test_pre_and_post_hook_risks_are_static_hints(self):
        test = (b'# mkfs.f2fs /fixture/metadata\nfolder="/metadata/ota"\n'
                b'rm "${folder}/sample"\nsetprop ro.build.version.security_patch TEST\n'
                b'dd if=/fixture/image of="/fixture/recovery${slot}"\n')
        self.assertEqual(fox.script_risks(test),
                         ["changes_reported_spl", "removes_ota_metadata", "writes_recovery"])
        self.assertEqual(fox.script_risks(b"dd if=/fixture/recovery of=/tmp/sample\n"
                                          b"# rm /metadata/ota/example\nrm /tmp/test\n"), [])

    def test_synthetic_password_messages_are_hints_only(self):
        old = b"\x7fELF\0spblob v2 / v3\0"
        new = b"\x7fELF\0spblob v2 / v3 / v4\n"
        single = b"\x7fELF\0spblob v4\0"
        generic = b"\x7fELFSyntheticPassword 4\0spblob v40\nunrelated"
        files = {"one": old, "two": new, "three": single, "four": generic, "unrelated": b"spblob v4\0"}
        result = fox.synthetic_password_hints(files)
        self.assertEqual(result["elf_references"], 4)
        self.assertEqual(result["v4_message_elf_sha256"], sorted([fox.sha(new), fox.sha(single)]))
        self.assertEqual(result["v2_v3_message_elf_sha256"], [fox.sha(old)])
        self.assertEqual(result["v4_support"], "unverified")
        self.assertNotIn("unrelated", json.dumps(result))

    def test_test_key_and_unsafe_hooks_block_even_matching_ota(self):
        report = {"image": {"avb": {"algorithm": 0, "flags": 0}}, "elf_sha256": {},
                  "script_hints": [{"risks": ["writes_recovery"]}],
                  "trust": {"certificates": [{"spki_sha256": fox.TEST_SPKI}], "unparsed": 0}}
        result = fox.review(report, fox.TEST_SPKI)
        self.assertTrue(result["ota_key_in_otacerts"])
        self.assertFalse(result["flash_allowed"])
        self.assertIn("public_test_key_in_otacerts", result["blocking_findings"])
        self.assertIn("writes_recovery", result["blocking_findings"])
        self.assertIn("no_embedded_avb_signature", result["blocking_findings"])
        self.assertIn("ota_key_absent_from_otacerts", fox.review(report, "a"*64)["blocking_findings"])
        self.assertIsNone(fox.review(report)["ota_key_in_otacerts"])
        with self.assertRaises(ValueError):
            fox.review(report, "abcd")

    def test_bad_ramdisk_and_cpio_fail_closed(self):
        image = boot(entry("TRAILER!!!"))
        for bad in (image[:-1], image[:4100] + b"\xff"*4 + image[4104:], b""):
            with self.assertRaises(ValueError):
                fox.ramdisk(bad)
        for raw in (entry("file"), entry("../a"), entry("a") + entry("./a"),
                    entry("TRAILER!!!") + b"second", entry("a", b"contents")[:-4]):
            with self.assertRaises(ValueError):
                fox.regular_files(raw)

    def test_pinned_input_before_zip_processing(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/"sample.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("recovery.img", boot(entry("recovery", b"\x7fELF") + entry("TRAILER!!!")))
            with self.assertRaisesRegex(ValueError, "pin"):
                fox.audit(path)
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            with patch.dict(fox.PINS, {"10": (path.stat().st_size, digest)}):
                result = fox.audit(path, expected_version="10")
                self.assertEqual(result["archive"]["version"], "R12.0_10_crypto-peridot")
                self.assertEqual(result["synthetic_password"]["v4_message_elf_sha256"], [])
                with self.assertRaisesRegex(ValueError, "pin"):
                    fox.audit(path, expected_version="9")
            with patch.dict(fox.PINS, {"9": (path.stat().st_size, digest)}):
                result = fox.audit(path)
                self.assertEqual(result["image"]["boot"]["version"], 4)
                self.assertEqual(result["archive"]["version"], "R12.0_9_crypto-peridot")
                path.write_bytes(b"X" * path.stat().st_size)
                with self.assertRaisesRegex(ValueError, "pin"):
                    fox.audit(path)

    def test_unverified_avb_summary_and_bounds(self):
        vbmeta = bytearray(320)
        vbmeta[:4] = b"AVB0"
        struct.pack_into(">QQI", vbmeta, 12, 0, 64, 1)
        struct.pack_into(">QQ", vbmeta, 64, 0, 3)
        struct.pack_into(">QII", vbmeta, 112, 90, 0, 1)
        vbmeta[256:259] = b"pub"
        footer = struct.pack(">4sIIQQQ28x", b"AVBf", 1, 0, 64, 64, len(vbmeta))
        result = fox.avb_metadata(bytes(64) + vbmeta + footer)
        self.assertEqual(result["public_key_blob_sha256"], fox.sha(b"pub"))
        self.assertEqual(result["rollback_index"], 90)
        with self.assertRaises(ValueError):
            fox.avb_metadata(bytes(64) + vbmeta[:-1] + footer)

    def test_certificate_and_payload_key_compared_as_spki(self):
        # Ephemeral test certificate. Discard its key without writing any file.
        pem = subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt",
                              "ec_paramgen_curve:prime256v1", "-subj", "/CN=fixture",
                              "-x509", "-nodes", "-keyout", "/dev/null", "-days", "1"],
                             check=True, capture_output=True).stdout
        pub = fox.openssl(["x509", "-noout", "-pubkey"], pem)
        store = io.BytesIO()
        with zipfile.ZipFile(store, "w") as archive:
            archive.writestr("fixture.x509.pem", pem)
            archive.writestr("not-a-certificate", b"no")
        result = fox.trust_inventory({"system/etc/security/otacerts.zip": store.getvalue(),
                                      "etc/update-payload-key.pub.pem": pub})
        self.assertEqual(result["unparsed"], 1)
        self.assertEqual(result["payload_spki_sha256"], [result["certificates"][0]["spki_sha256"]])
        self.assertNotIn("BEGIN", json.dumps(result))

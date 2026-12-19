"""Small signed fixtures built with throwaway OpenSSL keys, never device images."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_compare_ota import integer, msg
from tools import trust_audit as trust
from tools.orangefox_audit import certificate


def envelope(raw):
    return msg(1, msg(2, raw) + b"\x1d" + struct.pack("<I", len(raw)))


def partition(name, raw, start):
    info = integer(1, len(raw)) + msg(2, hashlib.sha256(raw).digest())
    extent = integer(1, 0) + integer(2, len(raw) // 4096)
    op = integer(1, 0) + integer(2, start) + integer(3, len(raw)) + msg(6, extent)
    return msg(13, msg(1, name.encode()) + msg(7, info) + msg(8, op))


class TrustAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.key = Path(tmp.name) / "key.pem"
        cls.pem = Path(tmp.name) / "cert.pem"
        trust.openssl("req", "-newkey", "rsa:2048", "-nodes", "-x509", "-subj",
                      "/CN=fixture", "-keyout", cls.key, "-out", cls.pem, "-days", "1", data=b"")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.archive = self.work / "sample.zip"

    def payload(self, parts):
        data = layout = b""
        for name, raw in parts.items():
            layout += partition(name, raw, len(data))
            data += raw
        size = len(envelope(bytes(256)))
        meta = integer(4, len(data)) + integer(5, size) + layout
        header = struct.pack(">4sQQI", b"CrAU", 2, len(meta), size) + meta

        def sign(content):
            return envelope(trust.openssl("dgst", "-sha256", "-sign", self.key, data=content))

        return header + sign(header) + data + sign(header + data)

    def signed_zip(self, payload):
        with zipfile.ZipFile(self.archive, "w") as archive:
            archive.writestr(trust.CERT, self.pem.read_bytes())
            archive.writestr("payload.bin", payload)
        body = self.archive.read_bytes()[:-2]
        cms = trust.openssl("cms", "-sign", "-binary", "-noattr", "-md", "sha256",
                            "-outform", "DER", "-signer", self.pem, "-inkey", self.key, data=body)
        comment = b"signed fixture\0" + cms
        size = len(comment) + 6
        footer = struct.pack("<H2sH", len(cms) + 6, b"\xff\xff", size)
        self.archive.write_bytes(body + struct.pack("<H", size) + comment + footer)
        return hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def test_control_pin_and_trust_scope(self):
        digest = self.signed_zip(self.payload({"boot": bytes(4096)}))
        with self.assertRaisesRegex(ValueError, "SHA mismatch"):
            trust.audit(self.archive, self.work)
        with patch("tools.payload_extract.BASE_SHA", digest):
            report = trust.audit(self.archive, self.work)
        self.assertEqual(report["ota_spki_sha256"], certificate(self.pem.read_bytes())["spki_sha256"])
        for flag in ("whole_file_verified", "payload_metadata_verified", "payload_verified"):
            self.assertTrue(report[flag], report)
        for flag in ("self_consistent", "orangefox_trust_verified", "bootloader_trust_verified",
                     "device_rollback_compatibility_verified", "flash_allowed"):
            self.assertFalse(report[flag])
        self.assertNotIn("BEGIN", json.dumps(report))

    def test_whole_file_rejects_mismatch_and_bad_footer(self):
        self.signed_zip(b"sample")
        trust.ota_key(self.archive, self.work)
        raw = self.archive.read_bytes()
        self.archive.write_bytes(b"X" + raw[1:])
        self.assertFalse(trust.whole_file(self.archive, self.work))
        self.archive.write_bytes(raw[:-6] + bytes(6))
        with self.assertRaises(ValueError):
            trust.whole_file(self.archive, self.work)

    def test_payload_signed_regions_are_distinct(self):
        data = self.payload({"boot": bytes(4096)})
        self.signed_zip(data)
        trust.ota_key(self.archive, self.work)
        payload = self.work / "test.bin"
        n, siglen = struct.unpack_from(">QI", data, 12)
        start = 24 + n + siglen
        payload.write_bytes(data[:start] + b"X" + data[start + 1:])
        self.assertEqual(trust.payload_signatures(payload, self.work), (True, False))
        payload.write_bytes(data.replace(b"boot", b"test"))
        self.assertEqual(trust.payload_signatures(payload, self.work), (False, False))
        payload.write_bytes(data[:-1])
        with self.assertRaises(ValueError):
            trust.payload_signatures(payload, self.work)

    def test_vbmeta_standalone_header_and_bounds(self):
        image = bytearray(256)
        struct.pack_into(">4sI", image, 0, b"AVB0", 1)
        struct.pack_into(">I", image, 28, 2)
        struct.pack_into(">QII", image, 112, 145, 1, 4)
        summary, _, _ = trust.vbmeta(image)
        self.assertEqual(summary["algorithm"], "SHA256_RSA4096")
        self.assertEqual(summary["flags"], 1)
        self.assertEqual(summary["rollback_index"], 145)
        self.assertEqual(summary["rollback_location"], 4)
        struct.pack_into(">Q", image, 104, 8)
        with self.assertRaises(ValueError):
            trust.vbmeta(image)

    @unittest.skipUnless(shutil.which("avbtool"), "optional AOSP avbtool")
    def test_avbtool_signed_chain(self):
        def avbtool(*args):
            subprocess.run(["avbtool", *args], cwd=self.work, check=True, capture_output=True)

        avbtool("extract_public_key", "--key", self.key, "--output", "child.pub")
        args = ["--algorithm", "SHA256_RSA2048", "--key", self.key]
        (self.work / "boot.img").write_bytes(bytes(4096))
        avbtool("add_hash_footer", "--image", "boot.img", "--partition_name", "boot",
                "--partition_size", "524288", "--hash_algorithm", "sha256", *args)
        (self.work / "system.img").write_bytes(bytes(8192))
        avbtool("add_hashtree_footer", "--image", "system.img", "--partition_name", "system",
                "--partition_size", "524288", "--hash_algorithm", "sha256",
                "--do_not_generate_fec", *args)
        avbtool("make_vbmeta_image", "--output", "vbmeta_system.img", "--padding_size", "4096",
                "--include_descriptors_from_image", "system.img", "--rollback_index", "12", *args)
        avbtool("make_vbmeta_image", "--output", "vbmeta.img", "--padding_size", "4096",
                "--chain_partition", "vbmeta_system:2:child.pub",
                "--chain_partition", "boot:3:child.pub", *args)
        images = {path.stem: path.read_bytes() for path in self.work.glob("*.img")}
        digest = self.signed_zip(self.payload(images))
        with tempfile.TemporaryDirectory() as work, patch("tools.payload_extract.BASE_SHA", digest):
            report = trust.audit(self.archive, Path(work))
        self.assertTrue(report["self_consistent"], report)
        self.assertFalse(report["flash_allowed"])
        avb = report["avb"]
        self.assertTrue(avb["chain_keys_match"])
        self.assertTrue(avb["all_vbmeta_flags_zero"])
        self.assertEqual(avb["images"]["boot"]["digest_algorithms"], {"boot": "sha256"})
        self.assertEqual(avb["images"]["vbmeta_system"]["hashtree"], ["system"])
        self.assertEqual(avb["images"]["vbmeta"]["chain"]["vbmeta_system"]["rollback_location"], 2)

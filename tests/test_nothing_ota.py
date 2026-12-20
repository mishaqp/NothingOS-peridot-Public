import copy
from dataclasses import replace
import io
from pathlib import Path
import struct
import tempfile
from unittest import TestCase
from unittest.mock import patch
import zipfile

from tools.compare_ota import inspect, payload_manifest
from tools.nothing_ota import DECEMBER, NOVEMBER, OTA_SPKI, check, read_ota, summarize


def fixture(december):
    release = DECEMBER if december else NOVEMBER
    metadata = {"pre-device": "Asteroids", "post-sdk-level": "37", "ota-type": "AB",
                "post-timestamp": release.timestamp, "post-build-incremental": release.build,
                "post-security-patch-level": release.spl}
    if december:
        metadata["pre-build-incremental"] = NOVEMBER.build
    parts = {}
    for part, (size, digest) in release.framework.items():
        parts[part] = {"size": size, "sha256": digest, "has_old_info": december}
        if december:
            old_size, old_digest = NOVEMBER.framework[part]
            parts[part]["old_info"] = {"size": old_size, "sha256": old_digest}
    data = {"sha256": release.sha256, "archive_bytes": release.size,
            "metadata": metadata, "payload": {"partitions": parts}}
    return dict(summarize(data), verified_zip=True, verified_metadata=True, verified_payload=True,
                ota_spki=OTA_SPKI)


class DeliveryTests(TestCase):
    def test_only_exact_profile_and_no_trust_claim(self):
        for december in (False, True):
            report = fixture(december)
            check(report, december)
            self.assertFalse(report["flash_allowed"])
            self.assertFalse(report["publisher_key_authenticated"])
            self.assertIs(report["matches_december"], december)
            with self.assertRaises(ValueError):
                check(report, not december)
            for field in ("zip_sha256", "bytes", "ota_spki", "verified_zip",
                          "verified_metadata", "verified_payload"):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    check({**report, field: None}, december)
            for key in report["metadata"]:
                metadata = {**report["metadata"], key: "unknown"}
                with self.subTest(key=key), self.assertRaises(ValueError):
                    check({**report, "metadata": metadata}, december)

    def test_partition_targets_and_delta_sources(self):
        for december in (False, True):
            report = fixture(december)
            for partition in report["framework"]:
                for field in ("size", "sha256", "has_old_info"):
                    altered = copy.deepcopy(report)
                    altered["framework"][partition][field] = None
                    with self.subTest(partition=partition, field=field), self.assertRaises(ValueError):
                        check(altered, december)
                missing = copy.deepcopy(report)
                del missing["framework"][partition]
                with self.assertRaises(ValueError):
                    check(missing, december)
                altered = copy.deepcopy(report)
                if december:
                    del altered["framework"][partition]["old_info"]
                else:
                    altered["framework"][partition]["old_info"] = {}
                with self.assertRaises(ValueError):
                    check(altered, december)
                if december:
                    for field in ("size", "sha256"):
                        altered = copy.deepcopy(report)
                        item = altered["framework"][partition]
                        item["old_info"][field] = item[field]
                        with self.assertRaisesRegex(ValueError, "November"):
                            check(altered, True)

    def test_read_source_info_and_reject_duplicate_and_malformed_fields(self):
        def parse(source):
            part = b"\x0a\x06system" + source
            manifest = b"\x6a" + bytes([len(part)]) + part
            header = struct.pack(">4sQQI", b"CrAU", 2, len(manifest), 0)
            return payload_manifest(io.BytesIO(header+manifest))["partitions"]["system"]

        def old(body):
            return b"\x32" + bytes([len(body)]) + body

        size = b"\x08\x80\x20"
        digest = b"\x12\x20" + bytes(32)
        record = old(size+digest)
        self.assertEqual(parse(record)["old_info"], {"size": 4096, "sha256": "00"*32})
        self.assertNotIn("old_info", parse(b""))
        for bad in (record+record, old(size+size), old(digest+digest), old(b"\x12\x01x")):
            with self.assertRaises(ValueError):
                parse(bad)

    def test_wrong_archive_rejected_before_zip_or_signer_parsing(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/"input.zip"
            path.write_bytes(b"not-a-zip")
            with self.assertRaisesRegex(ValueError, "size"):
                read_ota(path)
            small = replace(DECEMBER, size=path.stat().st_size)
            with patch("tools.nothing_ota.DECEMBER", small), self.assertRaisesRegex(ValueError, "SHA-256"):
                read_ota(path, december=True)

    def test_untrusted_or_duplicate_metadata(self):
        data = {"sha256": "a"*64, "archive_bytes": 1000, "metadata": {
            "post-sdk-level": "37", "pre-device": "private\ntext"}, "payload": {"partitions": {}}}
        self.assertNotIn("pre-device", summarize(data)["metadata"])
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/"input.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("META-INF/com/android/metadata", "pre-device=x\npre-device=Asteroids\n")
            with self.assertRaisesRegex(ValueError, "duplicate OTA metadata"):
                inspect(path)

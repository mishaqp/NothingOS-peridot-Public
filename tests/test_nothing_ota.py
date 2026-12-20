from unittest import TestCase

from tools.nothing_ota import FRAMEWORK_HASHES, check, summarize


class DeliveryTests(TestCase):
    def test_strict_comparison(self):
        parts = {k: {"sha256": sha} for k, sha in FRAMEWORK_HASHES.items()}
        data = {"sha256": "a"*64, "archive_bytes": 1000, "metadata": {
            "post-sdk-level": "37", "pre-device": "private\ntext"}, "payload": {"partitions": parts}}
        report = summarize(data)
        self.assertNotIn("pre-device", report["metadata"])
        self.assertFalse(report["flash_allowed"])
        with self.assertRaises(ValueError):
            check(report, True)
        verified = dict(verified_zip=True, verified_metadata=True, verified_payload=True)
        check({**report, **verified}, True)
        del parts["product"]
        with self.assertRaises(ValueError):
            check({**summarize(data), **verified}, True)
        check({**summarize(data), **verified}, False)

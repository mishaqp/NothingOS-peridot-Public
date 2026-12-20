from pathlib import Path
import tempfile
from unittest import TestCase

from tools import migration


class RollbackTests(TestCase):
    def setUp(self):
        self.target = "neoteric-120951"
        self.ref = migration.REFERENCES[self.target]
        self.images = {p: {"rollback_location": 0, "rollback_index": self.ref.chain_index}
                       for p in migration.LOCATIONS}
        self.images["vbmeta"].update(rollback_index=0, chain={
            p: {"rollback_location": i, "flags": 0} for p, i in migration.CHAIN.items()})
        self.report = {"self_consistent": True, "avb": {"images": self.images}}
        self.ota = {"device": "peridot", "sdk": "37", "security_patch": self.ref.spl,
                    "storage": {"protobuf_checked": True, "payload_spl": self.ref.spl,
                                "max_timestamp": self.ref.timestamp}}

    def check(self):
        return migration.candidate_check(self.target, self.ota, self.report)

    def test_equal_floors_do_not_approve_migration(self):
        result = self.check()
        self.assertEqual(result["below_reference"], [])
        self.assertFalse(result["flash_allowed"] or result["installed_release_verified"]
                         or result["hardware_counters_verified"])

    def test_higher_timestamp_cannot_cover_older_indices(self):
        self.ota["storage"]["max_timestamp"] += 5000000
        for partition in migration.CHAIN:
            self.images[partition]["rollback_index"] -= 1
            with self.assertRaisesRegex(ValueError, "rollback_index_"+partition):
                self.check()
            self.images[partition]["rollback_index"] += 1

    def test_distinct_ota_floors_and_noncanonical_values(self):
        for level in ("2026-11-01", "20261105", "2026-11-31"):
            self.ota["security_patch"] = self.ota["storage"]["payload_spl"] = level
            with self.assertRaises(ValueError):
                self.check()
        self.ota["security_patch"] = self.ota["storage"]["payload_spl"] = self.ref.spl
        for value in (True, self.ref.timestamp-1, 2**63):
            self.ota["storage"]["max_timestamp"] = value
            with self.assertRaises(ValueError):
                self.check()

    def test_unverified_or_aliased_locations_rejected(self):
        self.report["self_consistent"] = False
        with self.assertRaises(ValueError):
            self.check()
        self.report["self_consistent"] = True
        self.images["vbmeta"]["chain"]["boot"]["rollback_location"] = 1
        with self.assertRaises(ValueError):
            self.check()

    def test_unrecognized_bytes_are_not_a_reference(self):
        with tempfile.TemporaryDirectory() as d:
            for part in self.images:
                (Path(d)/(part+".img")).write_bytes(b"not signed")
            with self.assertRaisesRegex(ValueError, "unrecognized migration"):
                migration.pinned_images(Path(d), self.target)

from unittest import TestCase

from tools.candidate_trust import blockers, CHAIN, HASHES, TREES, MIN_INDEX


def reference():
    images = {}
    for part in ("vbmeta", "boot", "recovery", "vbmeta_system"):
        hashes, trees = HASHES.get(part, set()), TREES.get(part, set())
        images[part] = {"flags": 0, "rollback_index": MIN_INDEX, "rollback_location": 0,
                        "hash": list(hashes), "hashtree": list(trees),
                        "digest_algorithms": dict.fromkeys(hashes | trees, "sha256")}
    images["vbmeta"]["chain"] = {p: {"rollback_location": i, "flags": 0} for p, i in CHAIN.items()}
    return {"whole_file_verified": True, "payload_metadata_verified": True, "payload_verified": True,
            "avb": {"avbtool_verified": True, "chain_keys_match": True, "images": images}}


class CandidateTests(TestCase):
    def test_strict_avb_even_on_signed_control(self):
        report = reference()
        self.assertEqual(blockers(report), [])
        report["avb"]["images"]["vbmeta"]["flags"] = 3
        self.assertEqual(blockers(report), ["nonzero_flags_vbmeta"])

    def test_require_complete_chain(self):
        self.assertTrue(blockers({}))
        for field in ("whole_file_verified", "payload_metadata_verified", "payload_verified"):
            self.assertTrue(blockers(dict(reference(), **{field: False})))
        report = reference()
        images = report["avb"]["images"]
        images["vbmeta_system"]["hashtree"].remove("system_dlkm")
        images["vbmeta"]["chain"]["boot"]["rollback_location"] = 2
        images["recovery"]["rollback_index"] -= 1
        self.assertEqual(set(blockers(report)), {"descriptor_coverage_vbmeta_system",
                                                 "chain_slot_or_flags", "rollback_below_control_recovery"})

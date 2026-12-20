import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import abi_audit as audit

ABI = "AArch64:64"
HEADER = """  Class: ELF64
  Data: 2's complement, little endian
  Machine: AArch64
  0x1 (NEEDED) Shared library: [libapi.so]
  0x1 (NEEDED) Shared library: [libalt.so]
  0xe (SONAME) Library soname: [libhw.so]
Symbol table '.dynsym' contains 6 entries:
   Num: Value Size Type Bind Vis Ndx Name
     0: 000000 0 NOTYPE LOCAL DEFAULT UND
     1: 000000 0 FUNC GLOBAL DEFAULT UND private_call@V1 (2)
     2: 000000 0 FUNC WEAK DEFAULT UND weak_call
     3: 000001 4 FUNC GLOBAL PROTECTED 10 entry@@API
     4: 000002 4 FUNC GLOBAL DEFAULT 10 entry@LEGACY
     5: 000003 4 FUNC GLOBAL HIDDEN 10 hidden

Version needs section '.gnu.version_r' contains 2 entries:
  000000: Version: 1  File: libapi.so  Cnt: 1
  0x0010:   Name: V1  Flags: none  Version: 2
  0x0020: Version: 1  File: libalt.so  Cnt: 1
  0x0030:   Name: V1  Flags: none  Version: 3
"""


def provider(*exports, abi=ABI, name="libapi.so"):
    return {abi: {name: [{"exports": list(exports), "apex": True}]}}


def review(donor, control=None, retained=None, versioned=True):
    service = audit.parse_elf(HEADER)
    service.pop("exports")
    if not versioned:
        service["imports"] = [("private_call", None)]
    return audit.compare({"/vendor/bin/svc": service}, retained or {},
                         control if control is not None else provider("private_call@V1", "private_call"),
                         donor)


class AbiAuditTests(unittest.TestCase):
    def test_require_complete_version_table_and_absent_verdef(self):
        table = """(VERSYM)
Version symbols section '.gnu.version' contains 6 entries:
  Addr: 0x0000  Offset: 0x0100  Link: 5 (.dynsym)
  000: 0 (*local*) 2 (V1) 3 (V1) 1 (*global*)
  004: 2h(V2) 1 (*global*)
"""
        self.assertEqual(audit.global_indices(table, 6), {3, 5})
        for value in (table+"(VERDEF)", table.replace("004:", "005:"), table[:-13],
                      table.replace("VERSYM", "UNKNOWN")):
            self.assertFalse(audit.global_indices(value, 6))
        elf = audit.parse_elf(HEADER.replace("entry@@API", "plain")+table)
        self.assertEqual(elf["no_verdef_globals"], ["plain"])

    def test_global_evidence_does_not_change_exact_version_verdict(self):
        bare = provider("private_call")
        bare[ABI]["libapi.so"][0]["no_verdef_globals"] = ["private_call"]
        counts = review(bare, control=bare)["counts"]
        self.assertEqual(counts["strict_miss_global_in_both"], 1)
        self.assertEqual(counts["unresolved_in_control"], 1)
        self.assertEqual(review(bare)["counts"]["candidate_losses"], 1)
        self.assertEqual(review({}, control=bare)["counts"]["strict_miss_unexplained"], 1)

    def test_binder_shim_requires_exact_version_and_direct_dependency(self):
        client = {"abi": ABI, "imports": [("fn@VERSION", "libbinder.so")],
                  "needed": ["libbinder.so"], "weak": 0}
        def check(name):
            return audit.compare({"qms": client}, provider(name, name="libbinder_shim.so"), {}, {})["counts"]
        self.assertEqual(check("fn@VERSION")["strict_miss_unexplained"], 1)
        client["needed"].append("libbinder_shim.so")
        self.assertEqual(check("fn")["strict_miss_unexplained"], 1)
        self.assertEqual(check("fn@VERSION")["strict_miss_retained_binder_shim"], 1)

    def test_android_gnu_ifunc_type_does_not_shift_binding_or_version_columns(self):
        expected = audit.parse_elf(HEADER)
        android = HEADER.replace("FUNC", "<OS specific>: 10")
        self.assertEqual(audit.parse_elf(android), expected)
        self.assertEqual(audit.parse_elf(HEADER.replace("FUNC", "IFUNC")), expected)
        hidden = android.replace("PROTECTED 10 entry@@API", "HIDDEN 10 entry@@API")
        self.assertEqual(audit.parse_elf(hidden)["exports"], {"entry@LEGACY"})

    def test_import_owner_from_version_index(self):
        elf = audit.parse_elf(HEADER)
        self.assertEqual(elf["abi"], ABI)
        self.assertEqual(elf["soname"], "libhw.so")
        self.assertEqual(elf["imports"], [("private_call@V1", "libapi.so")])
        self.assertEqual(elf["weak"], 1)
        self.assertEqual(elf["exports"], {"entry", "entry@API", "entry@LEGACY"})
        other = audit.parse_elf(HEADER.replace("V1 (2)", "V1 (3)"))
        self.assertEqual(other["imports"], [("private_call@V1", "libalt.so")])

    def test_reject_incomplete_or_unusable_metadata(self):
        for text in (HEADER.replace("V1 (2)", "V1 (4)"), HEADER.replace("6 entries", "7 entries"),
                     HEADER.replace("little endian", "big endian"),
                     HEADER.replace("[libapi.so]", "[../libapi.so]")):
            with self.assertRaises(ValueError):
                audit.parse_elf(text)

    def test_detect_changed_version_and_keep_symbol_names_private(self):
        result = review(provider("private_call", "private_call@V2"))
        self.assertEqual(result["losses"], [["libapi.so", "version_or_default_changed", 1]])
        self.assertEqual(result["counts"]["control_apex_matches"], 1)
        self.assertNotIn("private_call", json.dumps(result))
        self.assertFalse(result["flash_allowed"])

    def test_other_abi_cannot_mask_loss(self):
        for abi in ("ARM:32", "x86:64"):
            result = review(provider("private_call@V1", abi=abi))
            self.assertEqual(result["losses"][0][1], "other_abi_only")

    def test_versioned_requires_matching_owner(self):
        result = review(provider("private_call@V1", name="libalt.so"))
        self.assertEqual(result["losses"][0][1], "provider_not_seen")
        result = review(provider("private_call", name="libalt.so"), versioned=False)
        self.assertEqual(result["counts"]["alternate_donor_provider"], 1)
        self.assertEqual(result["counts"]["candidate_losses"], 0)

    def test_control_and_retained_hardware(self):
        result = review({}, control={})
        self.assertEqual(result["counts"]["unresolved_in_control"], 1)
        self.assertEqual(result["losses"], [])
        result = review({}, retained=provider("private_call@V1"))
        self.assertEqual(result["counts"]["hardware_match"], 1)
        self.assertEqual(result["losses"], [])

    def test_multiple_providers_and_nondefault_exports(self):
        donor = provider("private_call@V1")
        self.assertEqual(review(donor)["counts"]["preserved"], 1)
        self.assertEqual(review(donor, versioned=False)["losses"][0][1], "version_or_default_changed")
        donor[ABI]["libapi.so"].append({"exports": [], "apex": False})
        self.assertEqual(review(donor)["counts"]["ambiguous_donor"], 1)
        self.assertEqual(review({}, control=donor)["counts"]["ambiguous_control"], 1)

    def test_non_elf_never_invokes_readelf(self):
        with tempfile.TemporaryDirectory() as work, patch.object(audit, "read_policy") as read, \
                patch.object(audit.subprocess, "run") as run:
            read.side_effect = lambda reader, path, dst: dst.write_bytes(b"#!/bin/sh")
            self.assertIsNone(audit.inspect_file(None, "/bin/svc", Path(work)))
            run.assert_not_called()

    def test_failed_pin_keeps_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            archive = work/"source.zip"
            archive.write_bytes(b"bad")
            with self.assertRaisesRegex(ValueError, "SHA mismatch"):
                audit.collect("base", archive, work, consume=True)
            self.assertTrue(archive.exists())
            self.assertFalse((work/"control.json").exists())

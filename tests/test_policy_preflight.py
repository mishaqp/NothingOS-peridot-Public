import tempfile
import unittest
from pathlib import Path
from tools.policy_preflight import select_inputs

class PolicyTests(unittest.TestCase):
    def test_select_and_gate(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            f,t=root/"framework",root/"target"
            def write(root,name,content="policy"):
                p=root/name
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_text(content)
            write(t,"vendor/plat_sepolicy_vers.txt","202604")
            write(t,"vendor/plat_pub_versioned.cil")
            write(t,"vendor/vendor_sepolicy.cil")
            write(f,"system/plat_sepolicy.cil")
            write(f,"system/mapping/202604.cil")
            paths,ver,genfs,extras=select_inputs(f,t)
            self.assertEqual(len(paths),4)
            self.assertEqual((ver,genfs,extras),("202604",202404,[]))
            write(t,"vendor/genfs_labels_version.txt","202604")
            with self.assertRaises(ValueError):
                select_inputs(f,t)
            write(f,"system/plat_sepolicy_genfs_202604.cil")
            write(f,"system_ext/system_ext_sepolicy_oem.cil")
            paths,ver,genfs,extras=select_inputs(f,t)
            self.assertEqual(len(paths),5)
            self.assertEqual(extras,["system_ext/system_ext_sepolicy_oem.cil"])

    def test_aliases_must_be_identical(self):
        from unittest.mock import patch
        from tools.policy_preflight import collect
        with tempfile.TemporaryDirectory() as d:
            output=Path(d)/"out"
            def fake_read(reader, path, destination):
                destination.parent.mkdir(parents=True,exist_ok=True)
                destination.write_bytes(b"identical")
            def different_read(reader, path, destination):
                destination.parent.mkdir(parents=True,exist_ok=True)
                destination.write_bytes(path.encode())
            with patch("tools.policy_preflight.Reader") as reader:
                reader.return_value.list.return_value=["plat_sepolicy.cil"]
                with patch("tools.policy_preflight.read_policy",side_effect=fake_read):
                    collect("image","system",output)
                    self.assertEqual((output/"system/plat_sepolicy.cil").read_bytes(),b"identical")
                with patch("tools.policy_preflight.read_policy",side_effect=different_read):
                    with self.assertRaisesRegex(ValueError,"conflicting policy directory aliases"):
                        collect("image","system",Path(d)/"different")

    def test_diagnostics_do_not_export_source_or_paths(self):
        from tools.policy_preflight import diagnostic_context
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"secret.cil"
            path.write_text("(type private_type)\n(secret private_name)")
            context = diagnostic_context(f"invalid syntax at {path}:1\nsecret at {path}:2".lower(), [path])
            self.assertEqual(context["locations"], [[0, 1, "type"], [0, 2, "other"]])
            self.assertNotIn("secret", str(context))
            self.assertNotIn("private", str(context))

    def test_only_known_platform_capabilities_are_reported(self):
        from tools.policy_preflight import diagnostic_context
        context = diagnostic_context(
            "invalid policycap (memfd_class)\ninvalid policycap (private_identifier)", [])
        self.assertEqual(context["unsupported_caps"], ["memfd_class"])
        self.assertNotIn("private_identifier", str(context))

    def test_reject_empty_compiler_output(self):
        import json
        from subprocess import CompletedProcess
        from unittest.mock import patch
        from tools.policy_preflight import compile_policy

        def fake_run(args, **kwargs):
            self.assertNotIn("-N", args)
            Path(args[args.index("-o") + 1]).touch()
            return CompletedProcess(args, 0, stdout=b"")

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            output = root/"report.json"
            with patch("tools.policy_preflight.select_inputs", return_value=([], "202604", 202604, [])), \
                 patch("tools.policy_preflight.subprocess.run", side_effect=fake_run):
                compile_policy(root, root, root, output)
            self.assertEqual(json.loads(output.read_text())["status"], "compile_failed")

    def test_summary_separates_assertion_sites_from_matching_rules(self):
        from tools.policy_conflicts import assertion_summary
        diagnostic = """neverallow check failed at /a:43
  (neverallow domain protected (file (read)))
    <root>
    allow at /b:11
      (allow service protected (file (read write)))
    allow at /b:13
      (allow client protected (file (read)))
"""
        result = assertion_summary(diagnostic, [Path("/a"), Path("/b")])
        self.assertEqual(result["assertions"], 1)
        self.assertEqual(result["sites"], [[0, 43]])
        self.assertEqual(result["allow_inputs"], {1: 2})
        self.assertEqual(result["classes"], {"file": 2})
        self.assertNotIn("read", str(result))

    def test_limit_to_forbidden_permission_intersection(self):
        from tools.policy_conflicts import restrictions, deny_fragment, assertion_summary
        diag = """neverallow check failed at /a:19 from source.te:5
  (neverallow protected_domain domain (tcp_socket (connect write)))
    <root>
    allow at /b:7 from vendor.te:3
      (allow hw su_202604 (tcp_socket (read connect)))
"""
        result = assertion_summary(diag, [Path("/a"), Path("/b")])
        self.assertEqual(result["sites"], [[0, 19]])
        self.assertEqual(result["allow_inputs"], {1: 1})
        fragment = deny_fragment(restrictions(diag))
        self.assertIn("(and domain su_202604)", fragment)
        self.assertIn("(deny protected_domain peridot_restricted_object_0 (tcp_socket (connect)))", fragment)
        self.assertNotIn("read", fragment)
        self.assertNotIn("write", fragment)
        self.assertNotIn("(allow ", fragment)
        self.assertIsNone(restrictions(diag.replace("su_202604", "other_target")))
        self.assertIsNone(restrictions(diag.replace("read connect", "read")))
        self.assertIsNone(restrictions(diag.replace("protected_domain", "self")))

    def test_pair_counts_do_not_assume_one_class_per_target(self):
        from tools.policy_conflicts import restrictions, assertion_summary, REVIEWED
        data = ""
        for n, (target, cls) in enumerate(sorted(REVIEWED)):
            data += (f"neverallow check failed at /a:{n+1}\n"
                     f"  (neverallow system domain ({cls} (open)))\n"
                     f"     (allow service {target} ({cls} (open read)))\n")
        self.assertEqual(len(restrictions(data)), 6)
        summary = assertion_summary(data, [Path("/a")])
        self.assertEqual(summary["pairs"]["coredump_file_202604:dir"], 1)
        self.assertEqual(summary["pairs"]["coredump_file_202604:file"], 1)
        self.assertEqual(summary["pairs"]["debugfs_tracing_debug_202604:file"], 1)

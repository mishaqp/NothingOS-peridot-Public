"""Synthetic host-tool text only, no donor content."""
import io
from pathlib import Path
import tempfile
import unittest

from tools import nothing_services as audit


class NothingServicesTests(unittest.TestCase):
    def analyze(self, *steps, caller="example.Test.run"):
        lines = [f"000100:     |[000100] {caller}:()V"]
        lines.extend(f"000101: 0000 |{pc:04x}: {s}" for pc, s in enumerate(steps))
        result = {"lookups": []}
        audit.inspect_dump(io.BytesIO("\n".join(lines).encode()), result)
        return result["lookups"]

    def lookup(self, api="waitForDeclaredService", reg="v42"):
        return ('const-string v42, "vendor.noth.hardware.charge.ICharge/default"',
                "invoke-static {" + reg + "}, Landroid/os/ServiceManager;." + api + ":(X)Y")

    def test_string_or_wrong_register_does_not_count(self):
        self.assertEqual(self.analyze(self.lookup()[0]), [])
        self.assertEqual(self.analyze(*self.lookup(reg="v12")), [])

    def test_guard_does_not_hide_unconditional_wait(self):
        calls = self.analyze(*self.lookup("waitForService"), "move-result-object v8",
                             "if-nez v8, 0005", "return-void", "nop")
        self.assertEqual(calls[0]["api"], "waitForService")
        self.assertTrue(calls[0]["null_exit_pattern"])

    def test_other_register_or_throw_is_not_a_null_exit(self):
        for guard, fallthrough in (("if-nez v9, 0005", "return-void"),
                                   ("if-nez v8, 0005", "throw v12")):
            calls = self.analyze(*self.lookup(), "move-result-object v8", guard, fallthrough, "nop")
            self.assertFalse(calls[0]["null_exit_pattern"])

    def test_proxy_is_not_a_client(self):
        call = "invoke-static {}, " + audit.FACE + "()Y"
        self.assertEqual(self.analyze(call, caller="vendor.noth.hardware.face.Test.find"), [])
        self.assertEqual(self.analyze(call)[0]["hal"], "face")

    def test_changed_dump_format_fails(self):
        with self.assertRaises(ValueError):
            audit.inspect_dump([b"noise"], {})

    def test_unpinned_input_fails_before_extraction(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "system.img").write_bytes(b"fixture")
            with self.assertRaisesRegex(ValueError, "unexpected framework image"):
                audit.audit(Path(root))

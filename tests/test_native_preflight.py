import unittest
from tools.native_preflight import readelf,compare,FRAMEWORK,HARDWARE

class NativeTests(unittest.TestCase):
    def test_readelf_parsing(self):
        d=readelf("  Class: ELF64\n  Machine: AArch64\n 0x1 (NEEDED) Shared library: [libfoo.so]\n")
        self.assertEqual(d,{"bits":"64","machine":"AArch64","needed":["libfoo.so"]})
        self.assertIsNone(readelf("not ELF"))
    def test_baseline_specific_loss(self):
        def row(libs=(),services=None):
            return {"libraries":{"32":[],"64":list(libs)},"service_executables":services or {}}
        base={p:row() for p in FRAMEWORK+HARDWARE}
        donor={p:row() for p in FRAMEWORK}
        base["system"]=row(["libold.so","libretained.so"])
        base["vendor"]=row(["libretained.so"],{"/vendor/bin/hw/test":{"status":"parsed","bits":"64","needed":["libold.so","libretained.so","libapex.so"]}})
        r=compare(base,donor)
        self.assertEqual(r["summary"]["observed_library_name_losses"],1)
        self.assertEqual(r["dependency_losses"][0]["needed"],"libold.so")
        self.assertFalse(r["flash_allowed"])

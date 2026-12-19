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

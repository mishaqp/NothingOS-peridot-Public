"""Private end-to-end synthetic compilation. Requires the pinned tools in PATH."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools.policy_adaptation import CAMERA
from tools.policy_conflicts import REVIEWED
from tools.policy_gate import outcome
from tools.policy_labels import CORE
from tools.policy_preflight import compile_policy

FRAME = """(class hwservice_manager (find add))
(class file (read))
(class tcp_socket (connect))
(class dir (search))
(class chr_file (open))
(classorder (hwservice_manager file tcp_socket dir chr_file))
(sid kernel)
(sidorder (kernel))
(sensitivity s0)
(sensitivityorder (s0))
(user u)
(role object_r)
(userrole u object_r)
(userlevel u (s0))
(userrange u ((s0) (s0)))
(type cam_t)
(typeattribute domain)
(typeattributeset domain (cam_t))
(allow cam_t cam_t (hwservice_manager (find)))
(type device)
(type donor)
(roletype object_r device)
(roletype object_r donor)
"""
DEVICE = '(genfscon sysfs "/devices/test" (u object_r device ((s0) (s0))))\n'


def setup_fixture(work, permissive_part):
    base, donor = work/"base", work/"donor"
    (base/"vendor").mkdir(parents=True)
    (base/"vendor/plat_sepolicy_vers.txt").write_text("202604")
    (base/"vendor/plat_pub_versioned.cil").touch()
    extra = "(typepermissive cam_t)\n"
    (base/"vendor/vendor_sepolicy.cil").write_text(DEVICE + (extra if permissive_part=="vendor" else ""))
    for root in (base, donor):
        for part in ("product", "system_ext", "system/mapping"):
            (root/part).mkdir(parents=True)
        (root/"system/mapping/202604.cil").touch()
        (root/"system/plat_sepolicy.cil").write_text(FRAME)
        for kind in CORE:
            for path in (root/"system"/("plat_"+kind), base/"vendor"/("vendor_"+kind)):
                path.write_text("test u:object_r:device:s0\n")
    policy = [FRAME, '(genfscon sysfs "/devices/test" (u object_r donor ((s0) (s0))))',
              "(typeattribute service_group)", "(typeattributeset service_group (not (cam_t)))"]
    if permissive_part == "system":
        policy.append(extra)
    permissions = {"file": "read", "chr_file": "open", "dir": "search",
                   "tcp_socket": "connect", "hwservice_manager": "find"}
    for obj in sorted({obj for obj, _ in REVIEWED} - {CAMERA}):
        policy.append(f"(type {obj})")
    for obj, cls in sorted(REVIEWED):
        permission = permissions[cls]
        policy.append(f"(allow cam_t {obj} ({cls} ({permission})))")
        target = "service_group" if obj == CAMERA else obj
        policy.append(f"(neverallow domain {target} ({cls} ({permission})))")
    (donor/"system/plat_sepolicy.cil").write_text("\n".join(policy)+"\n")
    return base, donor


class CompilerIntegration(unittest.TestCase):
    def exercise(self, permissive_part):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            out = work/"reports"
            out.mkdir()
            base, donor = setup_fixture(work, permissive_part)
            control = compile_policy(base, base, work, out/"control.json")
            self.assertEqual(control["labels"]["permissive"], int(permissive_part=="vendor"))
            hybrid = compile_policy(donor, base, work, out/"hybrid.json")
            self.assertEqual(hybrid["status"], "compile_failed")
            subprocess.run([sys.executable, "-m", "tools.policy_adaptation", work, out, "--private-overlay"],
                           check=True, stdout=subprocess.DEVNULL)
            summary = outcome(out)
            self.assertTrue(summary["compile_passed"])
            self.assertTrue(summary["final_labels"])
            self.assertFalse(summary["flash_allowed"])
            self.assertEqual(summary["labels_passed"], permissive_part=="system")
            self.assertEqual((work/"overlay").exists(), permissive_part=="system")
            camera = json.loads((out/"adaptation.json").read_text())["camera"]
            self.assertEqual(camera["removed_permissive"], {permissive_part: 1})
            self.assertEqual(camera["denials"], len(REVIEWED))
            self.assertEqual(camera["labels"]["permissive"], 0)
            compile_policy(donor, base, work, out/"hybrid.json")
            self.assertEqual(outcome(out)["adapted"], "stale_report")

    def test_strict_framework_overlay(self):
        self.exercise("system")

    def test_block_hardware_policy_edits(self):
        self.exercise("vendor")


if __name__ == "__main__":
    unittest.main()

import unittest
from tools.port_preflight import classify

def doc(kind,typ,hal,fmt,level=None,target=None):
    return {"kind":kind,"type":typ,"level":level,"target_level":target,
            "hals":[{"name":hal,"format":fmt,"optional":None}]}

def part(vintf,services=None):
    return {"vintf":vintf,"selinux":{},"init_services":services or {}}

class PlanTests(unittest.TestCase):
    def test_baseline_delta_and_transport(self):
        d={"system":part({"m.xml":doc("compatibility-matrix","framework","camera","aidl","8")},{"svc":"/system/bin/a"})}
        b={"vendor":part({"v.xml":doc("manifest","device","camera","hidl",target="8")},{"svc":"/vendor/bin/b"})}
        t={"system":part({"m.xml":doc("compatibility-matrix","framework","camera","hidl","8")})}
        r=classify(d,b,t)
        self.assertEqual(r["summary"]["alternate_transport"],1)
        self.assertEqual(r["summary"]["unique_init_name_collisions"],1)
        self.assertEqual(r["summary"]["baseline_missing"],0)
        self.assertEqual(r["interface_review"][0]["baseline_relation"],"donor-only declaration in scanned metadata")
        self.assertIn("HOLD",r["status"])

    def test_shared_missing_not_resolved(self):
        d={"system":part({"m.xml":doc("compatibility-matrix","framework","camera","aidl","8")})}
        b={"vendor":part({"v.xml":doc("manifest","device","audio","hidl",target="8")})}
        r=classify(d,b,d)
        self.assertEqual(r["interface_review"][0]["baseline_relation"],"also absent in baseline name triage")
        self.assertEqual(r["summary"]["names_missing"],1)

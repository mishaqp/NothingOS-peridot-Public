import unittest

from tools.native_preflight import FRAMEWORK, HARDWARE
from tools.stage_review import review_clients


class ClientTests(unittest.TestCase):
    def test_control_requires_same_abi_and_path(self):
        def parts(keys):
            return {k: {"libraries": {"32": [], "64": []}, "service_executables": {}} for k in keys}
        base, donor = parts(FRAMEWORK + HARDWARE), parts(FRAMEWORK)
        base["vendor"]["libraries"]["64"].append("libhw.so")
        base["system"]["libraries"]["64"].append("libold.so")
        path = "/system/bin/test"
        service = dict(status="parsed", bits="64", machine="AArch64",
                       needed=["libhw.so", "libold.so", "libapex.so", "a.b-V1-ndk.so", "axb-V1-ndk.so"])
        donor["system"]["service_executables"][path] = service
        base["system"]["service_executables"][path] = dict(service)
        plan = {"interface_review": [{"name": "a.b", "format": "aidl", "baseline_relation": "donor-only"}]}
        result = review_clients(plan, base, donor)
        self.assertEqual(result["direct_stub_references"], {"a.b-V1-ndk.so": [path]})
        self.assertEqual(len(result["unseen"]), 4)
        self.assertEqual(result["unseen"][0][-1], "baseline_provider_only")
        self.assertEqual(result["unseen"][1][-1], "also_unseen_in_control")
        base["system"]["service_executables"][path]["bits"] = "32"
        self.assertEqual(review_clients(plan, base, donor)["unseen"][1][-1], "unresolved")
        self.assertFalse(result["flash_allowed"])

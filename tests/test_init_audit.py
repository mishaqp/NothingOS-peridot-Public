import io
import json
from contextlib import redirect_stdout
import unittest
from unittest.mock import patch

from tools import init_audit as audit


class MockReader:
    def __init__(self, files):
        self.files = files

    def list(self, path):
        return [name.rsplit("/", 1)[1] for name in self.files if name.rsplit("/", 1)[0] == path] or None

    def read(self, path):
        return self.files.get(path)


def scan(part, files):
    with patch.object(audit, "Reader", return_value=MockReader(files)):
        return json.loads(json.dumps(audit.scan(None, part)))


def compare(control, donor, hardware=None):
    base = {p: scan(p, {}) for p in audit.PARTITIONS}
    base["vendor"] = scan("vendor", hardware or {})
    candidate = {p: base[p] for p in audit.FRAMEWORK}
    base["system"] = scan("system", control)
    candidate["system"] = scan("system", donor)
    with redirect_stdout(io.StringIO()) as output:
        result = audit.compare(base, candidate)
    return result["counts"], output.getvalue()


class InitAuditTests(unittest.TestCase):
    def test_aliases_do_not_create_duplicates(self):
        rc = b"service camera /system/bin/camera\n    critical\n"
        report = scan("system", {"/system/etc/init/camera.rc": rc, "/etc/init/camera.rc": rc})
        self.assertEqual(len(report["services"]), 1)
        self.assertEqual(report["scripts"], 1)
        self.assertTrue(report["services"][0]["critical"])

    def test_lost_hardware_dependencies_vs_baseline(self):
        hw = {
            "/etc/init/camera.rc": b"import /system/etc/init/foo.rc\n"
                b"service camera /system/bin/camera -S /vendor/etc/seccomp_policy/camera.policy\n"
                b"    onrestart start helper\n    critical\n",
            "/etc/seccomp_policy/camera.policy": b"@include /system/etc/seccomp_policy/codec.policy\n",
        }
        original = {
            "/etc/init/foo.rc": b"service helper /system/bin/helper",
            "/bin/camera": b"binary",
            "/bin/helper": b"binary",
            "/etc/seccomp_policy/codec.policy": b"private",
        }
        counts, notices = compare(original, {}, hw)
        for kind in ("service", "import", "executable", "seccomp"):
            self.assertEqual(counts["hardware_lost_"+kind], 1)
        self.assertEqual(counts["critical_executable_unseen"], 1)
        self.assertEqual(counts["hardware_binary_lost"], 1)
        self.assertNotIn("private", notices)

    def test_cross_partition_service_and_lazy_interfaces(self):
        hw = {
            "/etc/init/fingerprint.rc": b"service fp /vendor/bin/hw/fp\n"
                b"    interface aidl android.hardware.IFingerprint/default\n"
                b"    interface android.hardware.fp@2.1::IFp default\n",
            "/bin/hw/fp": b"binary",
        }
        donor = {"/etc/init/hw/init.rc": b"on boot\n    setprop ctl.start fp\n"
                 b"    interface_start aidl/android.hardware.IFingerprint/default\n"
                 b"    setprop ctl.interface_start android.hardware.fp@2.1::IFp/default\n"}
        counts, _ = compare({}, donor, hw)
        self.assertEqual(counts["hardware_services"], 1)
        self.assertEqual(counts["hardware_binary_seen"], 1)
        self.assertEqual(counts["framework_to_hardware_service"], 1)
        self.assertEqual(counts["framework_to_hardware_interface"], 2)

    def test_duplicate_override_and_critical_service(self):
        hw = {"/etc/init/a.rc": b"service foo /vendor/bin/foo\nservice bar /vendor/bin/bar\n"}
        base = {"/etc/init/b.rc": b"service zygote /system/bin/app_process64\n"}
        donor = {"/etc/init/c.rc": b"service foo /system/bin/foo\n    override\n"
                 b"service bar /system/bin/bar\n"}
        counts, _ = compare(base, donor, hw)
        self.assertEqual(counts["duplicates"], 2)
        self.assertEqual(counts["override_review"], 1)
        self.assertEqual(counts["duplicate_review"], 1)
        self.assertEqual(counts["critical_lost"], 1)

    def test_shared_missing_dynamic_and_secret_arguments(self):
        base = {"/etc/init/foo.rc": b"on boot\n    start existing_gap\n"}
        donor = {"/etc/init/foo.rc": b"on boot\n    start existing_gap\n"
                 b"    start ${dynamic}\n    exec_start missing\n"
                 b"    exec /system/bin/command --token=secret\n"}
        counts, notices = compare(base, donor)
        self.assertEqual(counts["shared_unseen_service"], 1)
        self.assertEqual(counts["new_unseen_service"], 1)
        self.assertEqual(counts["unresolved_refs"], 1)
        self.assertNotIn("secret", notices)
        self.assertNotIn("dynamic", notices)

    def test_no_donor_hardware_allowed(self):
        with self.assertRaises(ValueError):
            audit.compare({p: {} for p in audit.PARTITIONS}, {p: {} for p in audit.PARTITIONS})

    def test_loss_of_class_start_can_be_replaced_by_explicit_start(self):
        hw = {"/etc/init/hal.rc": b"service camera /vendor/bin/camera\n    class hal\n"
              b"service sensor /vendor/bin/sensor\n    class hal\n"
              b"service lazy /vendor/bin/lazy\n    class hal\n    disabled\n"}
        base = {"/etc/init/framework.rc": b"on boot\n    class_start hal\n"}
        donor = {"/etc/init/framework.rc": b"on boot\n    start camera\n"}
        counts, _ = compare(base, donor, hw)
        self.assertEqual(counts["hardware_trigger_lost"], 1)
        self.assertEqual(counts["hardware_with_start_trigger"], 1)

    def test_explicit_critical_is_distinct_from_core_priority(self):
        rc = b"service zygote /system/bin/app_process64\n"
        counts, _ = compare({"/etc/init/a.rc": rc + b"    critical\n"}, {"/etc/init/a.rc": rc})
        self.assertEqual(counts["critical_flag_removed"], 1)

    def test_interface_starts_count_and_enable_alone_is_inconclusive(self):
        hw = {"/etc/init/fp.rc": b"service fp /vendor/bin/fp\n    interface aidl hw.IFp/default\n"}
        old = {"/etc/init/a.rc": b"on boot\n    interface_start aidl/hw.IFp/default\n"}
        new = {"/etc/init/a.rc": b"on boot\n    enable fp\n"}
        counts, _ = compare(old, new, hw)
        self.assertEqual(counts["hardware_trigger_lost"], 1)

    def test_onrestart_cannot_restore_a_lost_start(self):
        hardware = {"/etc/init/hal.rc": b"service camera /vendor/bin/camera\n    critical\n"
                    b"    disabled\n    interface aidl hw.Camera/default\n"}
        old = {"/etc/init/init.rc": b"on boot\n    start camera\n"}
        changed = {"/etc/init/init.rc": b"service observer /system/bin/observer\n"
                   b"    onrestart start camera\n    onrestart interface_start aidl/hw.Camera/default\n"}
        counts, _ = compare(old, changed, hardware)
        for key in ("hardware_trigger_lost", "critical_trigger_lost", "hardware_restart_only"):
            self.assertEqual(counts[key], 1)

    def test_starts_guarded_by_properties_remain_distinct_from_events(self):
        files = {"/etc/init/c.rc": b"service sxr /vendor/bin/not-listed\n    disabled\n"
                 b"on property:sys.example=1\n    start sxr\n"}
        counts, notices = compare({}, files)
        self.assertEqual(counts["conditional_missing_binary"], 1)
        self.assertNotIn("sys.example", notices)
        files["/etc/init/c.rc"] += b"on boot\n    start sxr\n"
        counts, _ = compare({}, files)
        self.assertEqual(counts["conditional_missing_binary"], 0)

    def test_only_exact_verified_mount_aliases_extend_inventory(self):
        parts = {p: scan(p, {}) for p in audit.PARTITIONS}
        parts["system_ext"]["files"] = ["/system_ext/bin/tcmd"]
        parts["odm"]["files"] = ["/odm/bin/hw/gnss"]
        parts["system"]["aliases"] = {"/system/system_ext": "/wrong", "/system/vendor": "/vendor"}
        files = audit.inventory(parts)[2]
        self.assertNotIn("/system/system_ext/bin/tcmd", files)
        self.assertNotIn("/system/vendor/odm/bin/hw/gnss", files)
        parts["system"]["aliases"]["/system/system_ext"] = "/system_ext"
        parts["vendor"]["aliases"] = {"/vendor/odm": "/odm"}
        files = audit.inventory(parts)[2]
        self.assertIn("/system/system_ext/bin/tcmd", files)
        self.assertIn("/system/vendor/odm/bin/hw/gnss", files)
        self.assertNotIn("/system/product/bin/tcmd", files)

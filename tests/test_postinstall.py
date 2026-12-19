from unittest import TestCase
from unittest.mock import Mock
from tools.postinstall import configuration


class PostinstallTests(TestCase):
    def setUp(self):
        self.actions = {k: {"filesystem": "ext4", "optional": k == "vendor"} for k in ("vendor", "system")}
        self.mounts = {k: ["ext4", "erofs"] for k in self.actions}
        self.readers = {"vendor": Mock(format="ext4"), "system": Mock(format="erofs")}

    def render(self):
        return configuration(self.actions, self.mounts, self.readers)

    def test_only_adapt_actual_framework_filesystem(self):
        output = self.render()
        self.assertIn("FILESYSTEM_TYPE_system=erofs\n", output)
        self.assertIn("FILESYSTEM_TYPE_vendor=ext4\n", output)
        self.assertIn("POSTINSTALL_OPTIONAL_system=false\n", output)
        self.assertEqual(len(output.splitlines()), 8)
        self.readers["system"].read.assert_called_once_with("/system/bin/otapreopt_script")
        self.readers["vendor"].read.assert_called_once_with("/bin/checkpoint_gc")

    def test_do_not_silently_drop_missing_program(self):
        self.readers["system"].read.return_value = b""
        with self.assertRaises(ValueError):
            self.render()

    def test_hardware_filesystem_change_is_not_allowed(self):
        self.readers["vendor"].format = "erofs"
        with self.assertRaises(ValueError):
            self.render()

    def test_mount_is_required(self):
        self.mounts["system"] = ["ext4"]
        with self.assertRaises(ValueError):
            self.render()

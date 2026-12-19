import hashlib
import tempfile
import unittest
from pathlib import Path
from tools.inventory import inventory

class InventoryTest(unittest.TestCase):
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "system.img").write_bytes(b"test")
            (root / "ignored.txt").write_text("ignore")
            self.assertEqual(inventory(root), [{"path": "system.img", "bytes": 4, "sha256": hashlib.sha256(b"test").hexdigest()}])

if __name__ == "__main__":
    unittest.main()

import ctypes.util
from io import BytesIO
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from tools import partition_labels as x


LABEL = b"u:object_r:vendor_nicmd_exec:s0"


def attr(data):
    raw = struct.pack("<BBH", 7, 6, len(data)) + b"selinux" + data
    return raw + b"\0" * (-len(raw) % 4)


def inode(inline=b"", refs=(), extended=False):
    count = 1 + len(inline)//4 + len(refs)
    header = struct.pack("<HH", int(extended), count).ljust(64 if extended else 32, b"\0")
    return header + struct.pack("<IB7x", 0, len(refs)) + struct.pack("<"+"I"*len(refs), *refs) + inline


class PartitionLabels(unittest.TestCase):
    def test_inline_and_shared(self):
        for raw in (inode(attr(LABEL+b"\0")), inode(refs=(2,), extended=True).ljust(136, b"\0")+attr(LABEL)):
            self.assertEqual(LABEL, x.erofs_label(BytesIO(raw), 0, 128, len(raw)))

    def test_absent_and_corrupt_erofs(self):
        self.assertIsNone(x.erofs_label(BytesIO(bytes(32)), 0, 0, 32))
        for raw in (inode(attr(LABEL)*2), inode(attr(LABEL))[:-1], inode(refs=(1024,)),
                    inode(attr(b"u:object_r:x:s0\0\0")), inode(attr(b"u:r:init:s0"))):
            with self.assertRaises(ValueError):
                x.erofs_label(BytesIO(raw), 0, 128, len(raw))

    def test_ext4_text_hex_and_missing(self):
        prefix = b"security.selinux ("+str(len(LABEL)+1).encode()+b") = "
        self.assertEqual(LABEL, x.ext4_value(prefix+b'"'+LABEL+br'\000"'))
        self.assertEqual(LABEL, x.ext4_value(prefix+(LABEL+b"\0").hex(" ").encode()))
        self.assertIsNone(x.ext4_value(b""))
        for bad in (prefix+b'"'+LABEL+b'"', prefix+b"GG", b"unrecognized"):
            with self.assertRaises(ValueError):
                x.ext4_value(bad)

    def test_unsafe_components(self):
        self.assertEqual(x.child_name(b"/", b"system"), b"/system")
        for value in (b"..", b"/path", b".", b"", b"a\0b"):
            with self.assertRaises(ValueError):
                x.child_name(b"/product", value)

    def test_hardlink_second_path_checked(self):
        def read(image, compare, prefix):
            self.assertEqual(prefix, b"/vendor")
            compare(prefix+b"/a", 0o100755, LABEL)
            compare(prefix+b"/b", 0o100755, LABEL)
            return x.Counter([LABEL])
        row, values = x.check_partition(None, "vendor", read,
                                        lambda path, mode: LABEL if path.endswith(b"/a") else b"other")
        self.assertEqual((row["labeled_inodes"], row["paths"], row["mismatch"]), (1, 2, 1))
        self.assertEqual(values, {LABEL})

    def test_unmatched_missing_and_incomplete(self):
        def read(image, compare, prefix):
            compare(prefix, 0o040000, None)
            return x.Counter([None])
        row, _ = x.check_partition(None, "system", read, lambda *args: None)
        self.assertEqual((row["missing"], row["unmatched"]), (1, 1))
        with self.assertRaises(ValueError):
            x.check_partition(None, "system", lambda *args: x.Counter([LABEL]), None)

    def test_verified_sources_required(self):
        with patch("tools.peridot_pair.images_for", side_effect=ValueError("digest")), \
                patch.object(x, "collect") as collect:
            with self.assertRaisesRegex(ValueError, "digest"):
                x.compare_images(Path("work"))
            collect.assert_not_called()

    @unittest.skipUnless(ctypes.util.find_library("selinux"), "requires host libselinux")
    def test_lookup_constrains_path_and_mode(self):
        with tempfile.TemporaryDirectory() as work:
            contexts = Path(work)/"file_contexts"
            contexts.write_bytes(b"/vendor/bin/svc -- "+LABEL+b"\n")
            with x.resolver([contexts]) as lookup:
                self.assertEqual(LABEL, lookup(b"/vendor/bin/svc", 0o100755))
                self.assertIsNone(lookup(b"/vendor/bin/svc", 0o040755))
                self.assertIsNone(lookup(b"/vendor/bin/other", 0o100755))

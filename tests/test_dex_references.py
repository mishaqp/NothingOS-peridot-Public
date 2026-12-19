import struct
from unittest import TestCase
from tools.dex_references import references


def sample(defined=False):
    desc = b"Lvendor/noth/hardware/charge/IBattery;"
    data = bytearray(160)+bytes([len(desc)])+desc+b"\x00"
    data[:8] = b"dex\n038\0"
    struct.pack_into("<III", data, 32, len(data), 112, 0x12345678)
    struct.pack_into("<IIII", data, 56, 1, 112, 1, 116)
    struct.pack_into("<IIII", data, 88, 1, 120, int(defined), 128)
    struct.pack_into("<I", data, 112, 160)
    return data


class DexTests(TestCase):
    def test_external_method_owner_distinct_from_local_definition(self):
        names = {"vendor.noth.hardware.charge", "vendor.noth.hardware.char"}
        self.assertEqual(references(bytes(sample()), names), ["vendor.noth.hardware.charge"])
        self.assertEqual(references(bytes(sample(True)), names), [])

    def test_bad_offsets_and_unsupported_container_are_unknown(self):
        raw = sample()
        raw[:8] = b"dex\n041\0"
        self.assertIsNone(references(bytes(raw), ["x"]))
        raw = sample()
        struct.pack_into("<I", raw, 112, 0xffffffff)
        self.assertIsNone(references(bytes(raw), ["x"]))

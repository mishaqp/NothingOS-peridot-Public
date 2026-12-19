"""Conservative DEX type and method ID evidence. Never execute, disassemble or export code."""
import re
import struct

LIMIT = 1_000_000


def references(data, markers):
    """Distinguish marker strings from method IDs owned by external classes.

    Intentionally skip DEX 041 containers with shared tables. A method ID
    establishes a reference, never that a particular branch will execute.
    """
    if len(data) < 112 or data[:8] not in {b"dex\n"+v+b"\0" for v in (b"035", b"037", b"038", b"039", b"040")}:
        return None
    if struct.unpack_from("<III", data, 32) != (len(data), 112, 0x12345678):
        return None

    def table(at, stride):
        n, offset = struct.unpack_from("<II", data, at)
        if n > LIMIT or (n and offset < 112) or offset + stride*n > len(data):
            raise ValueError("table bounds")
        return n, offset

    def u32(offset):
        return struct.unpack_from("<I", data, offset)[0]

    try:
        ns, strings = table(56, 4)
        nt, types = table(64, 4)
        nm, methods = table(88, 8)
        nc, classes = table(96, 32)
        if not markers:
            return []
        defined = {u32(classes+32*i) for i in range(nc)}
        if any(i >= nt for i in defined):
            return None
        owners = {struct.unpack_from("<H", data, methods+8*i)[0] for i in range(nm)}
        if any(i >= nt for i in owners):
            return None
        families = {k: k.replace(".", "/").encode() for k in markers}
        found = set()
        for owner in owners - defined:
            index = u32(types+4*owner)
            if index >= ns:
                return None
            start = u32(strings+4*index)
            for _ in range(5):
                if start >= len(data):
                    return None
                start += 1
                if data[start-1] < 128:
                    break
            else:
                return None
            if data[start:start+1] != b"L":
                continue
            end = data.find(b"\0", start, start+1024)
            if end < 0:
                continue
            desc = data[start+1:end]
            for key, name in families.items():
                if b"/" in name:
                    match = desc.startswith(name+b"/")
                else:
                    match = name in desc and re.fullmatch(rb"[A-Za-z0-9_/$]+;", desc)
                if match:
                    found.add(key)
        return sorted(found)
    except (ValueError, struct.error):
        return None

"""Read SELinux xattrs by inode from verified Android 17 inputs, without mounting or extraction."""
import argparse
from collections import Counter
from contextlib import contextmanager
import ctypes
import errno
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from tools.policy_labels import labels
from tools.policy_preflight import FRAMEWORK, HARDWARE, collect

LIMIT = 100000
LABEL = re.compile(rb"u:object_r:[A-Za-z0-9_.-]+:s0")


def normalize(value):
    if value.endswith(b"\0"):
        value = value[:-1]
    if not LABEL.fullmatch(value):
        raise ValueError("unexpected SELinux file label")
    return value


def exact(stream, start, size):
    stream.seek(start)
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("truncated inode or xattr")
    return data


def entry(stream, pos, end):
    size, index, length = struct.unpack("<BBH", exact(stream, pos, 4))
    after = pos + ((4 + size + length + 3) & ~3)
    if after > end or index & 128:
        raise ValueError("invalid or unsupported EROFS attribute")
    value = None
    if index == 6 and exact(stream, pos+4, size) == b"selinux":
        value = normalize(exact(stream, pos+4+size, length))
    return after, value


def erofs_label(stream, pos, shared, limit):
    mode, count = struct.unpack("<HH", exact(stream, pos, 4))
    if not count:
        return None
    header = pos + (64 if mode & 1 else 32)
    end = header + 12 + 4*(count-1)
    refs = exact(stream, header, 12)[4]
    if end > limit or refs >= count:
        raise ValueError("invalid EROFS xattr header")
    fields = struct.unpack("<"+"I"*refs, exact(stream, header+12, refs*4))
    found = []
    for location in fields:
        _, value = entry(stream, shared+location*4, limit)
        if value:
            found.append(value)
    current = header+12+refs*4
    while current < end:
        current, value = entry(stream, current, end)
        if value:
            found.append(value)
    if len(found) > 1:
        raise ValueError("duplicate SELinux xattr")
    return found[0] if found else None


def child_name(parent, name):
    if name in (b"", b".", b"..") or b"/" in name or b"\0" in name:
        raise ValueError("invalid filesystem entry")
    return parent.rstrip(b"/")+b"/"+name


def erofs(image, path_check=None, prefix=b"/"):
    with image.open("rb") as stream:
        sb = exact(stream, 1024, 128)
        if sb[:4] != b"\xe2\xe1\xf5\xe0" or sb[12:14] != b"\x0c\x00":
            raise ValueError("unsupported EROFS layout")
        blocks, meta, shared = struct.unpack_from("<III", sb, 36)
        limit = blocks*4096
        if not limit or limit > image.stat().st_size:
            raise ValueError("unexpected EROFS size")
        root, expected = struct.unpack_from("<HQ", sb, 14)
        if not 0 < expected <= LIMIT:
            raise ValueError("unsupported EROFS inode count")
        pending, visited, nodes = {root}, set(), {root}
        paths = {root: [prefix]}
        while pending:
            nid = pending.pop()
            visited.add(nid)
            raw = subprocess.check_output(["dump.erofs", "--ls", "--nid="+str(nid), image],
                                          stderr=subprocess.DEVNULL, timeout=30)
            rows = re.findall(rb"^[ \t]*(\d+)[ \t]+([0-9]+)[ \t]+(.+)$", raw, re.M)
            if not rows or not any(name == b"." and int(i) == nid for i, _, name in rows):
                raise ValueError("unreadable EROFS directory")
            for number, kind, name in rows:
                if name in (b".", b".."):
                    continue
                child = int(number)
                paths.setdefault(child, []).append(child_name(paths[nid][0], name))
                nodes.add(child)
                if kind == b"2" and child not in visited:
                    pending.add(child)
            if len(nodes) > expected:
                raise ValueError("unexpected EROFS directory entries")
        if len(nodes) != expected:
            raise ValueError("incomplete EROFS inode traversal")
        result = Counter()
        for i in nodes:
            position = meta*4096+32*i
            value = erofs_label(stream, position, shared*4096, limit)
            result[value] += 1
            if path_check:
                mode, = struct.unpack("<H", exact(stream, position+4, 2))
                for path in paths[i]:
                    path_check(path, mode, value)
        return result


def batch(image, commands):
    request = ("\n".join(commands)+"\n").encode()
    output = subprocess.run(["debugfs", "-f", "-", image], input=request,
                            capture_output=True, timeout=120, check=True).stdout
    chunks = output.split(b"debugfs: ")
    if len(chunks) != 1+len(commands) or chunks[0]:
        raise ValueError("unexpected debugfs output")
    for command, item in zip(commands, chunks[1:]):
        name, _, data = item.partition(b"\n")
        if name != command.encode():
            raise ValueError("debugfs response mismatch")
        yield data.strip()


def ext4_value(raw):
    if not raw:
        return None
    m = re.fullmatch(rb'security\.selinux \((\d+)\) = (.*)', raw)
    if not m:
        raise ValueError("unexpected debugfs xattr")
    data = m[2]
    if data.startswith(b'"') and data.endswith(b'"'):
        data = data[1:-1].replace(b"\\000", b"\0")
    else:
        data = bytes.fromhex(data.decode("ascii"))
    if int(m[1]) != len(data):
        raise ValueError("truncated ext4 SELinux xattr")
    return normalize(data)


def ext4(image, path_check=None, prefix=b"/"):
    pending, visited, nodes = {2}, set(), {2}
    paths = {2: [(prefix, 0o040000)]}
    while pending:
        parents = sorted(pending)
        visited.update(parents)
        pending.clear()
        requests = ["ls -p <"+str(n)+">" for n in parents]
        for parent, data in zip(parents, batch(image, requests), strict=True):
            if not data:
                raise ValueError("unreadable ext4 directory")
            for row in data.splitlines():
                parts = row.split(b"/")
                if len(parts) != 8 or not parts[1].isdigit():
                    raise ValueError("unknown ext4 inode")
                child = int(parts[1])
                if not child or parts[5] in (b".", b".."):
                    continue
                path = child_name(paths[parent][0][0], parts[5])
                paths.setdefault(child, []).append((path, int(parts[2], 8)))
                nodes.add(child)
                if parts[2].startswith(b"04") and child not in visited:
                    pending.add(child)
            if len(nodes) > LIMIT:
                raise ValueError("unexpected ext4 inode count")
    result = Counter()
    requests = ["ea_get <"+str(n)+"> security.selinux" for n in sorted(nodes)]
    for inode, raw in zip(sorted(nodes), batch(image, requests), strict=True):
        value = ext4_value(raw)
        result[value] += 1
        if path_check:
            for path, mode in paths[inode]:
                path_check(path, mode, value)
    return result


@contextmanager
def resolver(files):
    """Approximate Android's split-file lookup with host libselinux, without relabeling."""
    class Option(ctypes.Structure):
        _fields_ = [("type", ctypes.c_int), ("value", ctypes.c_char_p)]

    lib = ctypes.CDLL("libselinux.so.1", use_errno=True)
    lib.selabel_open.argtypes = [ctypes.c_uint, ctypes.POINTER(Option), ctypes.c_uint]
    lib.selabel_open.restype = ctypes.c_void_p
    lib.selabel_lookup_raw.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p),
                                       ctypes.c_char_p, ctypes.c_int]
    lib.freecon.argtypes = [ctypes.c_char_p]
    lib.freecon.restype = None
    lib.selabel_close.argtypes = [ctypes.c_void_p]
    lib.selabel_close.restype = None
    with tempfile.TemporaryDirectory() as work:
        contexts = Path(work)/"file_contexts"
        contexts.write_bytes(b"\n".join(f.read_bytes() for f in files))
        # SELABEL_OPT_PATH and SELABEL_OPT_BASEONLY. Do not mix in host overrides.
        options = (Option*2)(Option(3, bytes(contexts)), Option(2, b"1"))
        handle = lib.selabel_open(0, options, 2)
        if not handle:
            raise ValueError("file_contexts lookup initialization failed")

        def lookup(path, mode):
            output = ctypes.c_char_p()
            if lib.selabel_lookup_raw(handle, ctypes.byref(output), path, mode):
                if ctypes.get_errno() == errno.ENOENT:
                    return None
                raise ValueError("file_contexts lookup failed")
            try:
                return output.value
            finally:
                lib.freecon(output)
        try:
            yield lookup
        finally:
            lib.selabel_close(handle)


def check_partition(image, part, read, lookup):
    checks = Counter()

    def compare(path, mode, actual):
        expected = lookup(path, mode)
        checks["paths"] += 1
        if expected is None:
            checks["unmatched"] += 1
        elif actual != expected:
            checks["mismatch"] += 1

    prefix = b"/" if part == "system" else b"/"+part.encode()
    observed = read(image, compare, prefix)
    if not observed or checks["paths"] < sum(observed.values()):
        raise ValueError("incomplete inode path lookup")
    missing = observed.pop(None, 0)
    return {"labeled_inodes": sum(observed.values()), "missing": missing,
            "paths": checks["paths"], "unique_labels": len(observed),
            "unmatched": checks["unmatched"], "mismatch": checks["mismatch"]}, set(observed)


def inspect(base, images, rules):
    parts = FRAMEWORK + HARDWARE
    files = [rules/p/(("plat" if p == "system" else p)+"_file_contexts") for p in parts]
    declared = set()
    for path in files:
        rows = set(labels(path, "file_contexts"))
        # The authenticated odm image contains a zero-length fragment. Its
        # paths must still match concrete rules from the other partitions.
        empty_odm = path.name == "odm_file_contexts" and path.stat().st_size == 0
        if None in rows or (not rows and not empty_odm):
            raise ValueError("malformed file_contexts")
        declared.update(rows)
    counts, all_labels = {}, set()
    with resolver(files) as lookup:
        for part in parts:
            image = (base if part in HARDWARE else images)/(part+".img")
            read = ext4 if part in HARDWARE or images == base else erofs
            counts[part], observed = check_partition(image, part, read, lookup)
            all_labels.update(observed)
    ok = not (all_labels-declared or any(row[k] for row in counts.values()
                                         for k in ("missing", "unmatched", "mismatch")))
    return {"partitions": counts, "distinct_labels": len(all_labels),
            "outside_file_contexts": len(all_labels-declared), "passed": ok,
            "runtime_verified": False, "flash_allowed": False}


def compare_images(work):
    from tools.peridot_pair import images_for
    base, images = images_for(work)
    results = {}
    for name, framework in (("control", base), ("asteroids", images)):
        with tempfile.TemporaryDirectory(dir=work) as fresh:
            rules = Path(fresh)
            for part in FRAMEWORK + HARDWARE:
                root = base if part in HARDWARE else framework
                collect(root/(part+".img"), part, rules)
            results[name] = inspect(base, framework, rules)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    result = compare_images(parser.parse_args().work)
    print(json.dumps(result, sort_keys=True))
    if not all(row["passed"] for row in result.values()):
        raise SystemExit("unreviewed filesystem labels")

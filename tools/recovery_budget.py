"""Read-only, optimistic peridot recovery COW model. Input images must already be verified."""
import argparse
import ctypes
import json
from pathlib import Path
import stat

from tools.recovery_storage import DYNAMIC, FRAMEWORK

SUPER = 9126805504
GROUP = 9122611200
BLOCK = 4096
ZERO = bytes(BLOCK)


def image_size(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= GROUP or info.st_size % BLOCK):
        raise ValueError("expected a regular, block-aligned raw partition image")
    with path.open("rb") as stream:
        if stream.read(4) == bytes.fromhex("3aff26ed"):
            raise ValueError("Android sparse image must be expanded and verified first")
    return info.st_size


def compressor():
    """Match QPR2 Lz4Compressor with independent 4 KiB input blocks."""
    library = ctypes.CDLL("liblz4.so.1")
    library.LZ4_versionNumber.argtypes = []
    library.LZ4_compressBound.argtypes = [ctypes.c_int]
    encode = library.LZ4_compress_default
    encode.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    bound = library.LZ4_compressBound(BLOCK)
    if not BLOCK <= bound <= 2*BLOCK:
        raise ValueError("invalid LZ4 bound")
    buf = ctypes.create_string_buffer(bound)

    def cost(block):
        if len(block) != BLOCK:
            raise ValueError("invalid block length")
        size = encode(block, buf, BLOCK, bound)
        if not 0 < size <= bound:
            raise ValueError("LZ4 compression failed")
        return min(size, BLOCK)

    return library.LZ4_versionNumber(), cost


def changed(source, replacement, overlap, cost):
    """Count only changed nonzero blocks within the original logical size."""
    raw = compressed = 0
    with source.open("rb") as old, replacement.open("rb") as new:
        while overlap:
            count = min(overlap, BLOCK*256)
            a, b = old.read(count), new.read(count)
            if len(a) != count or len(b) != count:
                raise ValueError("short read in verified images")
            for offset in range(0, count, BLOCK):
                block = b[offset:offset+BLOCK]
                if block != ZERO and block != a[offset:offset+BLOCK]:
                    raw += BLOCK
                    compressed += cost(block)
            overlap -= count
    return {"changed_nonzero_bytes": raw, "lz4_data_only_bytes": compressed}


def inspect(base, images):
    """Assess one full replacement model. This never approves snapshots or installation."""
    source = {p: base/(p+".img") for p in DYNAMIC}
    replacements = {p: images/(p+".img") for p in FRAMEWORK}
    sizes = {p: image_size(path) for p, path in source.items()}
    target = sizes | {p: image_size(path) for p, path in replacements.items()}
    current, proposed = sum(sizes.values()), sum(target.values())
    if max(current, proposed) > GROUP:
        raise ValueError("peridot dynamic group exceeded")
    # COW extents must be free in BOTH maps. Ignore LP metadata, alignment and gaps.
    ceiling = SUPER - max(current, proposed)
    version, cost = compressor()
    rows = {p: changed(source[p], replacements[p], min(sizes[p], target[p]), cost)
            for p in sorted(FRAMEWORK)}
    floor = sum(row["lz4_data_only_bytes"] for row in rows.values())
    return {"model": "full_replace_lz4_independent_4k", "lz4_version": version,
            "source_bytes": current, "target_bytes": proposed, "group_remaining_bytes": GROUP-proposed,
            "common_super_free_ceiling_bytes": ceiling, "framework": rows,
            "cow_data_floor_bytes": floor, "shortfall_at_least_bytes": max(0, floor-ceiling),
            "model_result": "insufficient" if floor > ceiling else "inconclusive",
            "device_layout_verified": False, "snapshot_space_verified": False,
            "direct_fallback_allowed": False, "flash_allowed": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("images", type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect(args.base, args.images), sort_keys=True))

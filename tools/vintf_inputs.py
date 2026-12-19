"""Stage private checkvintf inputs from the two pinned ROMs. Never upload DEST."""
import argparse
import hashlib
import json
import re
import tempfile
import zipfile
from pathlib import Path

from tools.interface_research import Reader, SAFE, parse_xml
from tools.payload_extract import extract_partition, manifest, unpack_zip
from tools.policy_preflight import FRAMEWORK, HARDWARE, read_policy
from tools.super_research import extract, merge, read_lp, select

MAX_APEX_BYTES = 512 * 1024**2
MAX_APEX_TOTAL = 3 * 1024**3
MAX_XML_TOTAL = 64 * 1024**2
API_KEYS = {"ro.product.first_api_level", "ro.board.first_api_level", "ro.board.api_level",
            "ro.vendor.api_level", "ro.build.version.sdk", "ro.system.build.version.sdk"}


def listing(reader, path):
    names = reader.list(path or "/")
    if names is not None and any(not SAFE.fullmatch(n) or n in (".", "..") for n in names):
        raise ValueError("unsafe image entry")
    return names


def xml_files(reader, prefix, part):
    # Paths from Android 17 libvintf constants-private.h, including legacy
    # manifest fallbacks and per-SKU declarations.
    files = set()
    main = "etc/vintf"
    names = listing(reader, prefix+"/"+main) or []
    files.update(main+"/"+n for n in names if n.endswith(".xml"))
    for subdir in ("manifest", "compatibility_matrix"):
        if subdir in names:
            relative = main+"/"+subdir
            entries = listing(reader, prefix+"/"+relative)
            if entries is None:
                raise ValueError("unreadable VINTF fragments")
            files.update(relative+"/"+n for n in entries if n.endswith(".xml"))
    if part in ("system", "vendor"):
        files.update({"manifest.xml", "compatibility_matrix.xml"} &
                     set(listing(reader, prefix) or []))
    if part == "odm":
        for name in listing(reader, prefix+"/etc") or []:
            if re.fullmatch(r"manifest(?:_.+)?\.xml", name):
                files.add("etc/"+name)
    return files


def copy_xml(reader, prefixes, part, output):
    hashes = {}
    seen_modern = None
    for prefix in prefixes:
        files = xml_files(reader, prefix, part)
        modern = {name for name in files if name.startswith("etc/vintf/")}
        if modern:
            if seen_modern is not None and seen_modern != modern:
                raise ValueError("conflicting VINTF directory aliases")
            seen_modern = modern
        size = 0
        for name in sorted(files):
            raw = reader.read(prefix+"/"+name)
            if not raw or parse_xml(raw) is None:
                raise ValueError("invalid or unreadable VINTF XML")
            size += len(raw)
            if size > MAX_XML_TOTAL:
                raise ValueError("VINTF XML exceeds limit")
            digest = hashlib.sha256(raw).digest()
            if name in hashes:
                if hashes[name] != digest:
                    raise ValueError("conflicting VINTF file aliases")
                continue
            hashes[name] = digest
            dst = output/name
            dst.parent.mkdir(parents=True, exist_ok=True)
            with dst.open("xb") as f:
                f.write(raw)
    if part in ("system", "vendor") and not hashes:
        raise ValueError("missing VINTF inputs for "+part)
    return len(hashes)


def copy_apex(reader, prefixes, output):
    hashes = {}
    total = 0
    for prefix in prefixes:
        root = prefix+"/apex"
        for name in listing(reader, root) or []:
            if not name.endswith((".apex", ".capex")):
                continue
            if len(hashes) >= 256 and name not in hashes:
                raise ValueError("too many APEX files")
            with tempfile.TemporaryDirectory(dir=output) as temp:
                package = Path(temp)/"package"
                read_policy(reader, root+"/"+name, package, MAX_APEX_BYTES)
                if not zipfile.is_zipfile(package):
                    raise ValueError("invalid APEX container")
                with package.open("rb") as src:
                    digest = hashlib.file_digest(src, "sha256").digest()
                if name in hashes:
                    if hashes[name] != digest:
                        raise ValueError("conflicting APEX aliases")
                    continue
                total += package.stat().st_size
                if total > MAX_APEX_TOTAL:
                    raise ValueError("APEX files exceed limit")
                hashes[name] = digest
                directory = output/"apex"
                directory.mkdir(exist_ok=True)
                package.rename(directory/name)
    return len(hashes)


def api_properties(reader, prefixes):
    props = {}
    for prefix in prefixes:
        for path in ("/build.prop", "/etc/build.prop"):
            raw = reader.read(prefix+path)
            if not raw:
                continue
            for line in raw.decode(errors="replace").splitlines():
                key, sep, value = line.strip().partition("=")
                if sep and key in API_KEYS:
                    if not re.fullmatch("[0-9]{1,8}", value):
                        raise ValueError("invalid API level")
                    if props.setdefault(key, value) != value:
                        raise ValueError("conflicting API levels")
    return props


def stage_partition(image, part, dest, apex):
    if part not in FRAMEWORK + HARDWARE:
        raise ValueError("unexpected partition")
    output = dest/part
    output.mkdir()
    reader = Reader(image)
    if reader.format not in ("ext4", "erofs"):
        raise ValueError("unrecognized filesystem")
    prefixes = ("/system", "") if part == "system" else ("", "/"+part)
    count = copy_xml(reader, prefixes, part, output)
    props = api_properties(reader, prefixes)
    with (output/"build.prop").open("x") as f:
        for key, value in sorted(props.items()):
            print(key+"="+value, file=f)
    packages = copy_apex(reader, prefixes, output) if apex else None
    return {"xml": count, "api_properties": len(props), "apex": packages}


def stage(role, archive, dest, apex=False, consume=False, boot=False):
    if boot and role != "base":
        raise ValueError("boot is only available from the peridot base")
    if role not in ("base", "donor") or archive.is_symlink() or not archive.is_file():
        raise ValueError("expected a regular pinned archive")
    if dest.exists() or dest.is_symlink() or any(p.is_symlink() for p in dest.parents):
        raise ValueError("destination must be a new directory without symlinks")
    # Keep incomplete inputs private, then rename only the completed tree.
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        work = Path(temp)
        tree = work/"tree"
        tree.mkdir(mode=0o700)
        source = work/"source"
        if role == "base":
            unpack_zip(archive, source)
        else:
            merge(archive, source)
        if consume:
            archive.unlink()  # Only after pin verification and successful unpack/merge.
        results = {}
        with source.open("rb") as f:
            if role == "base":
                parts, offset, block = manifest(f)
                required = FRAMEWORK + HARDWARE
            else:
                parts = read_lp(f, source.stat().st_size)["partitions"]
                required = FRAMEWORK
            for part in required:
                image = work/"partition.img"
                if role == "base":
                    extract_partition(f, parts[part], offset, block, image)
                else:
                    key = select(parts, part)
                    if key is None:
                        raise ValueError("missing or ambiguous donor partition "+part)
                    with image.open("xb") as dst:
                        extract(f, parts[key]["extents"], dst)
                results[part] = stage_partition(image, part, tree, apex)
                image.unlink()
            if boot:
                extract_partition(f, parts["boot"], offset, block, tree/"boot.img")
        tree.rename(dest)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("base", "donor"))
    parser.add_argument("archive", type=Path)
    parser.add_argument("dest", type=Path, help="new directory under an existing private parent")
    parser.add_argument("--apex", action="store_true", help="include original packages for apexd_host")
    parser.add_argument("--consume", action="store_true", help="remove temporary ZIP after verified unpack")
    parser.add_argument("--boot", action="store_true", help="include verified boot.img for base only")
    args = parser.parse_args()
    result = stage(args.role, args.archive, args.dest, args.apex, args.consume, args.boot)
    print(f"::notice title=VINTF {args.role} inputs::" + json.dumps(result))


if __name__ == "__main__":
    main()

"""Generate just META/postinstall_config.txt from private framework and peridot reference inputs."""
import argparse
from pathlib import Path
import tempfile

from tools.interface_research import Reader
from tools.payload_extract import extract_partition, manifest, unpack_zip
from tools.recovery_preflight import inspect_ota
from tools.recovery_storage import POSTINSTALL, inspect_fstab, vendor_fstab
from tools.payload_extract import BASE_SHA
from tools.super_research import extract, merge, read_lp, select


def configuration(actions, mounts, readers):
    if set(actions) != set(POSTINSTALL) or set(readers) != set(POSTINSTALL):
        raise ValueError("unexpected postinstall actions")
    lines = []
    for part, program in POSTINSTALL.items():
        reader = readers[part]
        filesystem = reader.format
        if filesystem not in ("erofs", "ext4") or filesystem not in mounts[part]:
            raise ValueError("postinstall filesystem outside peridot fstab")
        if part == "vendor" and actions[part]["filesystem"] != filesystem:
            raise ValueError("unexpected vendor filesystem")
        if not reader.read("/"+program):
            raise ValueError("missing postinstall program for "+part)
        optional = actions[part]["optional"]
        if not isinstance(optional, bool):
            raise ValueError("invalid postinstall optional flag")
        lines.extend([f"RUN_POSTINSTALL_{part}=true", f"POSTINSTALL_PATH_{part}={program}",
                      f"FILESYSTEM_TYPE_{part}={filesystem}", f"POSTINSTALL_OPTIONAL_{part}={str(optional).lower()}"])
    return "\n".join(lines)+"\n"


def derive(base, donor, work):
    ota = inspect_ota(base, BASE_SHA)
    payload = work/"payload.bin"
    unpack_zip(base, payload)
    vendor = work/"vendor.img"
    with payload.open("rb") as stream:
        parts, offset, block = manifest(stream)
        extract_partition(stream, parts["vendor"], offset, block, vendor)
    payload.unlink()
    mounts = inspect_fstab(vendor_fstab(vendor))["logical"]
    raw = work/"super.raw"
    merge(donor, raw)
    system = work/"system.img"
    with raw.open("rb") as stream:
        parts = read_lp(stream, raw.stat().st_size)["partitions"]
        key = select(parts, "system")
        if key is None:
            raise ValueError("missing unambiguous donor system")
        with system.open("xb") as dst:
            extract(stream, parts[key]["extents"], dst)
    return configuration(ota["storage"]["postinstall"], mounts,
                         {"system": Reader(system), "vendor": Reader(vendor)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("donor", type=Path)
    parser.add_argument("--output", type=Path, help="New text file, never an OTA archive")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        result = derive(args.base, args.donor, Path(d))
    if args.output:
        if args.output.name != "postinstall_config.txt":
            parser.error("output must be named postinstall_config.txt")
        with args.output.open("x") as dst:
            dst.write(result)
    print("::notice title=Verified postinstall metadata::"+",".join(result.splitlines()))

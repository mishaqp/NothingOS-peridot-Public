"""Find potential AArch64 APEX providers for the seven unseen stage 8 libraries."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from tools.interface_research import Reader
from tools.native_preflight import readelf
from tools.policy_preflight import read_policy
from tools.super_research import extract, merge, read_lp, select

MODULES = {
    "art": ("libnativeloader.so", "libsigchain.so"),
    "i18n": ("libicu.so",),
    "os.statsd": ("libstatspull.so", "libstatssocket.so"),
    "resolv": ("libnetd_resolv.so",),
    "tethering": ("libnetd_updatable.so",),
}
MAX_BYTES = 512 * 1024**2


def member(package, name, output):
    with zipfile.ZipFile(package) as archive:
        if archive.namelist().count(name) != 1:
            raise ValueError("missing or duplicate APEX member")
        info = archive.getinfo(name)
        if not 0 < info.file_size < MAX_BYTES:
            raise ValueError("unexpected APEX size")
        with archive.open(info) as src, output.open("xb") as dst:
            shutil.copyfileobj(src, dst, 1024**2)
        if output.stat().st_size != info.file_size:
            raise ValueError("short APEX member")


def provider(reader, lib, work):
    with tempfile.TemporaryDirectory(dir=work) as temp:
        file = Path(temp)/"library"
        try:
            read_policy(reader, "/lib64/"+lib, file)
        except ValueError:
            return "unreadable"
        result = subprocess.run(["readelf", "-h", "-d", file], capture_output=True,
                                text=True, errors="replace", timeout=30)
        elf = readelf(result.stdout) if not result.returncode else None
        if not elf or elf["bits"] != "64" or elf["machine"] != "AArch64":
            return "unconfirmed_elf"
        soname = re.findall(r"\(SONAME\).*?\[([^\]]+)\]", result.stdout)
        return "matching_elf" if soname == [lib] else "soname_mismatch"


def inspect(system, work):
    reader = Reader(system)
    reports = {}
    for root in ("/system/apex", "/apex"):
        for package in reader.list(root) or []:
            match = re.fullmatch(r"com\.(?:android|google)\.(.+)\.(c?apex)", package)
            if not match or match[1] not in MODULES or package in reports:
                continue
            with tempfile.TemporaryDirectory(dir=work) as temp:
                directory = Path(temp)
                archive = directory/"package"
                read_policy(reader, root+"/"+package, archive, MAX_BYTES)
                if match[2] == "capex":
                    member(archive, "original_apex", directory/"original")
                    archive = directory/"original"
                payload = directory/"payload"
                member(archive, "apex_payload.img", payload)
                inner = Reader(payload)
                reports[package] = {lib: provider(inner, lib, directory) for lib in MODULES[match[1]]}
    return {"providers": reports, "unconfirmed": sorted(
        lib for libs in MODULES.values() for lib in libs
        if not any(r.get(lib) == "matching_elf" for r in reports.values())),
        "linker_visibility_verified": False, "flash_allowed": False}


def main(archive):
    with tempfile.TemporaryDirectory(dir=archive.parent) as temp:
        work = Path(temp)
        raw = work/"super.raw"
        merge(archive, raw)
        with raw.open("rb") as src:
            parts = read_lp(src, raw.stat().st_size)["partitions"]
            system = work/"system.img"
            with system.open("xb") as dst:
                extract(src, parts[select(parts, "system")]["extents"], dst)
        result = inspect(system, work)
        print("::notice title=APEX providers::" + json.dumps(result))
        if not result["providers"]:
            raise ValueError("no selected APEX packages inspected")


if __name__ == "__main__":
    main(Path(sys.argv[1]))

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

LIBRARIES = {"libnativeloader.so", "libsigchain.so", "libicu.so", "libstatspull.so",
             "libstatssocket.so", "libnetd_resolv.so", "libnetd_updatable.so"}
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


def unpack_payload(archive, directory):
    # Google also ships compressed containers under a plain .apex suffix.
    with zipfile.ZipFile(archive) as outer:
        entries = outer.namelist()
    if "original_apex" in entries:
        if "apex_payload.img" in entries:
            raise ValueError("ambiguous compressed APEX")
        member(archive, "original_apex", directory/"original")
        archive = directory/"original"
    payload = directory/"payload"
    member(archive, "apex_payload.img", payload)
    return payload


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


def inspect(image, work, part="system"):
    reader = Reader(image)
    reports = {}
    seen = set()
    unreadable = []
    for root in ("/"+part+"/apex", "/apex"):
        for package in reader.list(root) or []:
            if not package.endswith((".apex", ".capex")) or package in seen:
                continue
            seen.add(package)
            with tempfile.TemporaryDirectory(dir=work) as temp:
                directory = Path(temp)
                archive = directory/"package"
                try:
                    read_policy(reader, root+"/"+package, archive, MAX_BYTES)
                    payload = unpack_payload(archive, directory)
                    inner = Reader(payload)
                    listing = inner.list("/lib64")
                    if listing is None:
                        unreadable.append(package)
                        continue
                    found = sorted(LIBRARIES.intersection(listing))
                    if found:
                        reports[package] = {lib: provider(inner, lib, directory) for lib in found}
                except (ValueError, zipfile.BadZipFile, subprocess.TimeoutExpired):
                    unreadable.append(package)
    return {"providers": reports, "packages_seen": len(seen), "no_lib64_listing": unreadable}


def main(archive):
    with tempfile.TemporaryDirectory(dir=archive.parent) as temp:
        work = Path(temp)
        raw = work/"super.raw"
        merge(archive, raw)
        confirmed = set()
        with raw.open("rb") as src:
            parts = read_lp(src, raw.stat().st_size)["partitions"]
            for part in ("system", "system_ext", "product"):
                image = work/(part+".img")
                with image.open("xb") as dst:
                    extract(src, parts[select(parts, part)]["extents"], dst)
                result = inspect(image, work, part)
                image.unlink()
                print(f"::notice title=APEX {part}::" + json.dumps(result))
                for libs in result["providers"].values():
                    confirmed.update(lib for lib, state in libs.items() if state == "matching_elf")
        summary = {"unconfirmed": sorted(LIBRARIES - confirmed),
                   "linker_visibility_verified": False, "flash_allowed": False}
        print("::notice title=APEX review::" + json.dumps(summary))
        if not confirmed:
            raise ValueError("no selected APEX providers confirmed")


if __name__ == "__main__":
    main(Path(sys.argv[1]))

"""Compare direct ELF imports of peridot init services and their hardware libraries.
Run base then donor with the same private work directory. Never upload that directory.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import subprocess
import tempfile
import zipfile

from tools.apex_review import MAX_BYTES, unpack_payload
from tools.interface_research import Reader, scan
from tools.native_preflight import FRAMEWORK, HARDWARE, LIBDIRS, LIBNAME, SAFE_PATH, readelf
from tools.payload_extract import extract_partition, manifest, unpack_zip
from tools.policy_preflight import read_policy
from tools.super_research import extract, merge, read_lp, select

OUTPUT_MAX = 32 * 1024**2
READER_ERRORS = (ValueError, subprocess.TimeoutExpired, zipfile.BadZipFile)
LIB_PATHS = LIBDIRS + ("/bionic", "/bootstrap")


def global_indices(text, count):
    """Prove VER_NDX_GLOBAL (1) on an ELF with DT_VERSYM but no DT_VERDEF.

    bionic falls back to this index in find_verdef_version_index. Preserve
    the separate strict name/version comparison even when this applies.
    """
    if ("(VERSYM)" not in text or "(VERDEF" in text or "Version definition section" in text):
        return set()
    header = re.search(r"Version symbols section '\.gnu\.version' contains (\d+) entries:", text)
    if not header or int(header[1]) != count:
        return set()
    indices = set()
    offset = 0
    for line in text[header.end():].splitlines():
        row = re.fullmatch(r"\s*([0-9a-f]+):\s+(.+)", line)
        if not row:
            if offset:
                break
            continue
        if int(row[1], 16) != offset:
            return set()
        entries = re.findall(r"([0-9a-f]+)(h?)\s*\(([^()]*)\)", row[2])
        if not 1 <= len(entries) <= 4 or re.sub(r"[0-9a-f]+h?\s*\([^()]*\)", "", row[2]).strip():
            return set()
        for value, hidden, name in entries:
            if value == "1" and not hidden and name == "*global*":
                indices.add(offset)
            offset += 1
    return indices if offset == count else set()


def parse_elf(text):
    """Use .gnu.version_r indexes to attribute versioned imports to a DT_NEEDED file."""
    header = readelf(text)
    if not header or not re.search(r"^\s*Data:.*little endian", text, re.M):
        raise ValueError("unsupported ELF header")
    libraries = header["needed"]
    sonames = re.findall(r"\(SONAME\).*?\[([^\]]+)\]", text)
    if len(sonames) > 1 or (sonames and not LIBNAME.fullmatch(sonames[0])):
        raise ValueError("invalid SONAME")
    owners = {}
    owner = None
    for line in text.splitlines():
        if "File:" in line and "Cnt:" in line:
            owner = line.split("File:", 1)[1].split()[0]
        if owner and "Name:" in line and "Version:" in line:
            match = re.search(r"Name:\s*(\S+)\s+Flags:.*Version:\s*(\d+)", line)
            if match:
                name, index = match.groups()
                if index in owners or owner not in libraries:
                    raise ValueError("invalid ELF version lookup")
                owners[index] = (name, owner)

    table = re.search(r"Symbol table '\.dynsym' contains (\d+) entr", text)
    if not table:
        raise ValueError("missing dynamic symbol table")
    imports, exports = set(), set()
    globals_ = global_indices(text, int(table[1]))
    unversioned = []
    weak = rows = 0
    for line in text[table.end():].splitlines():
        row = line.split()
        # GNU readelf may spell STT_GNU_IFUNC as three tokens on Android ELF.
        # Normalize the type column only, keeping binding and version indexes intact.
        if row[3:6] == ["<OS", "specific>:", "10"]:
            row[3:6] = ["IFUNC"]
        if not row or not row[0].endswith(":") or not row[0][:-1].isdigit():
            if rows:
                break
            continue
        if int(row[0][:-1]) != rows or len(row) < 7:
            raise ValueError("incomplete dynamic symbol table")
        rows += 1
        binding, visibility, section = row[4:7]
        if binding == "LOCAL" or visibility not in ("DEFAULT", "PROTECTED"):
            continue
        if len(row) < 8 or binding not in ("GLOBAL", "WEAK", "UNIQUE"):
            raise ValueError("unsupported dynamic symbol")
        symbol = row[7]
        if section == "UND":
            if binding == "WEAK":
                weak += 1
                continue
            provider = None
            if "@" in symbol:
                index = row[8].strip("()") if len(row) == 9 else ""
                version, provider = owners.get(index, (None, None))
                if version != symbol.rsplit("@", 1)[1]:
                    raise ValueError("unresolved ELF version index")
            imports.add((symbol, provider))
        else:
            if rows-1 in globals_ and "@" not in symbol:
                unversioned.append(symbol)
            # Foo@@V satisfies Foo and Foo@V; Foo@V alone is not the default.
            exports.add(symbol.replace("@@", "@"))
            if "@@" in symbol:
                exports.add(symbol.split("@@", 1)[0])
    if not rows or rows != int(table[1]):
        raise ValueError("short dynamic symbol table")
    return {"abi": header["machine"]+":"+header["bits"], "needed": libraries,
            "soname": sonames[0] if sonames else None, "imports": sorted(imports),
            "weak": weak, "exports": exports, "no_verdef_globals": unversioned}


def inspect_file(reader, path, work):
    """Only invoke trusted filesystem readers and GNU readelf on private data."""
    def bound():
        resource.setrlimit(resource.RLIMIT_FSIZE, (OUTPUT_MAX, OUTPUT_MAX))

    with tempfile.TemporaryDirectory(dir=work) as temp, tempfile.TemporaryFile(dir=work) as output:
        file = Path(temp)/"input"
        try:
            read_policy(reader, path, file)
            with file.open("rb") as f:
                if f.read(4) != b"\x7fELF":
                    return None
            result = subprocess.run(
                ["readelf", "--wide", "-h", "-d", "--dyn-syms", "--version-info", file],
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                env={**os.environ, "LC_ALL": "C"}, preexec_fn=bound, timeout=45)
            if result.returncode or output.tell() >= OUTPUT_MAX:
                return None
            output.seek(0)
            return parse_elf(output.read().decode("utf-8"))
        except READER_ERRORS:
            return None


def service_inputs(images, work, stats):
    services = {}
    paths = {path for part, image in images.items()
             for path in scan(image, part)["init_services"].values()}
    for path in sorted(paths):
        part = path.split("/")[1]
        if part not in HARDWARE or not SAFE_PATH.fullmatch(path) or ".." in path.split("/"):
            stats["unsupported_paths"] += 1
            continue
        reader = Reader(images[part])
        for candidate in (path[len(part)+1:], path):
            elf = inspect_file(reader, candidate, work)
            if elf:
                elf.pop("exports")
                elf.pop("no_verdef_globals", None)
                services[path] = elf
                break
        else:
            stats["unreadable_services"] += 1
    stats["services"] = len(services)
    return services


def libraries(reader, prefix, wanted, work, stats):
    for directory in ("lib", "lib64"):
        for suffix in LIB_PATHS:
            root = prefix+"/"+directory+suffix
            for name in sorted(wanted.intersection(reader.list(root) or [])):
                elf = inspect_file(reader, root+"/"+name, work)
                if elf is None:
                    stats["unreadable_libraries"] += 1
                elif elf["soname"] != name:
                    stats["unconfirmed_sonames"] += 1
                else:
                    yield root+"/"+name, elf


def providers(image, part, wanted, work, stats):
    reader = Reader(image)
    # Choose one partition root to avoid treating system-as-root aliases as two providers.
    root = "/"+part if reader.list("/"+part+"/lib64") or reader.list("/"+part+"/apex") else ""
    for path, elf in libraries(reader, root, wanted, work, stats):
        yield part+":"+path, elf, False
    for package in reader.list(root+"/apex") or []:
        if not package.endswith((".apex", ".capex")):
            continue
        with tempfile.TemporaryDirectory(dir=work) as temp:
            directory = Path(temp)
            archive = directory/"archive"
            try:
                read_policy(reader, root+"/apex/"+package, archive, MAX_BYTES)
                inner = Reader(unpack_payload(archive, directory))
                if inner.format not in ("erofs", "ext4"):
                    raise ValueError("unsupported APEX filesystem")
                if part in FRAMEWORK:
                    stats["apex_payloads"] += 1
                for path, elf in libraries(inner, "", wanted, work, stats):
                    yield part+":"+package+":"+path, elf, True
            except READER_ERRORS:
                stats["unreadable_apex" if part in FRAMEWORK else "hardware_apex_read_failures"] += 1


def requirements(consumers):
    wanted = defaultdict(set)
    for client in consumers.values():
        for symbol, owner in client["imports"]:
            for name in ([owner] if owner else client["needed"]):
                wanted[name].add(symbol.split("@", 1)[0])
    return wanted


def record(index, elf, apex, wanted):
    name = elf["soname"]
    selected = wanted[name]
    if name == "libbinder_shim.so":
        selected = selected | wanted.get("libbinder.so", set())
    relevant = {s for s in elf["exports"] if s.split("@", 1)[0] in selected}
    index.setdefault(elf["abi"], {}).setdefault(name, []).append(
        {"apex": apex, "exports": sorted(relevant),
         "no_verdef_globals": sorted(relevant.intersection(elf.get("no_verdef_globals", [])))})


def hardware(images, work, stats):
    consumers = service_inputs(images, work, stats)
    if not consumers:
        raise ValueError("no peridot service ELF inputs")
    direct = {(c["abi"], n) for c in consumers.values() for n in c["needed"]}
    needed = {name for _, name in direct}
    found = []
    # Include imports from the first hardware dependency layer, retaining the
    # target's own definitions when comparing both framework choices.
    for part, image in images.items():
        for path, elf, apex in providers(image, part, needed, work, stats):
            found.append((elf, apex))
            if (elf["abi"], elf["soname"]) in direct:
                consumers[path] = {k: v for k, v in elf.items() if k not in ("exports", "no_verdef_globals")}
                stats["hardware_clients"] += 1
    wanted = requirements(consumers)
    retained = {}
    for elf, apex in found:
        record(retained, elf, apex, wanted)
    extra = set(wanted) - needed
    if extra:
        for part, image in images.items():
            for _, elf, apex in providers(image, part, extra, work, stats):
                record(retained, elf, apex, wanted)
    return consumers, retained


def collect(role, archive, work, consume):
    stats = Counter()
    control = work/"control.json"
    if role == "donor":
        data = json.loads(control.read_text())
        consumers = data["consumers"]
    with tempfile.TemporaryDirectory(dir=work) as temp:
        root = Path(temp)
        source = root/"source"
        if role == "base":
            unpack_zip(archive, source)
        else:
            merge(archive, source)
        if consume:
            archive.unlink()
        with source.open("rb") as f:
            if role == "base":
                parts, offset, block = manifest(f)
                images = {p: root/p for p in HARDWARE}
                for part, image in images.items():
                    extract_partition(f, parts[part], offset, block, image)
                consumers, retained = hardware(images, root, stats)
                for image in images.values():
                    image.unlink()
            else:
                parts = read_lp(f, source.stat().st_size)["partitions"]
            wanted = requirements(consumers)
            index = {}
            for part in FRAMEWORK:
                image = root/part
                if role == "base":
                    extract_partition(f, parts[part], offset, block, image)
                else:
                    key = select(parts, part)
                    if key is None:
                        raise ValueError("ambiguous donor partition")
                    with image.open("xb") as dst:
                        extract(f, parts[key]["extents"], dst)
                for _, elf, apex in providers(image, part, set(wanted), root, stats):
                    record(index, elf, apex, wanted)
                    stats["framework_providers"] += 1
                    stats["apex_providers"] += int(apex)
                image.unlink()
    print(f"::notice title=ABI {role} coverage::" + json.dumps(stats))
    if not stats["framework_providers"]:
        raise ValueError("no framework exports inspected")
    if role == "base":
        with control.open("x") as f:
            json.dump(dict(consumers=consumers, retained=retained, original=index), f)
    else:
        return compare(**data, donor=index)


def lookup(index):
    """Index the surviving exports by exact ABI and required SONAME."""
    result = {}
    for abi, libraries in index.items():
        for name, entries in libraries.items():
            exports = [set(entry["exports"]) for entry in entries]
            symbols = set.union(*exports)
            result[abi, name] = {
                "any": symbols, "all": set.intersection(*exports),
                "global": set.intersection(*(set(e.get("no_verdef_globals", [])) & exp
                                             for e, exp in zip(entries, exports))),
                "bare": {s.split("@", 1)[0] for s in symbols},
                "apex": set().union(*(e for e, item in zip(exports, entries) if item["apex"]))}
    return result


def compare(consumers, retained, original, donor):
    """Count only control-resolved imports as loss candidates; never assert runtime binding."""
    hw, base, mixed = map(lookup, (retained, original, donor))
    totals = Counter(candidate_losses=0)
    losses = Counter()
    affected = set()
    tested = set()
    examples = []
    for path, client in sorted(consumers.items()):
        abi = client["abi"]
        totals["weak_imports_skipped"] += client["weak"]
        for symbol, owner in client["imports"]:
            totals["strong_imports"] += 1
            targets = [(abi, n) for n in ([owner] if owner else client["needed"])]
            if any(k in hw and symbol in hw[k]["any"] for k in targets):
                totals["hardware_match"] += 1
                continue
            matched = [k for k in targets if k in base and symbol in base[k]["any"]]
            if not matched:
                totals["unresolved_in_control"] += 1
                # Supplemental evidence for strict misses only. Never excuse
                # a lost export or assume that a linker namespace is visible.
                bare = symbol.split("@", 1)[0]
                shim = (abi, "libbinder_shim.so")
                if (owner == "libbinder.so" and shim[1] in client["needed"] and shim in hw
                        and symbol in hw[shim]["all"]):
                    totals["strict_miss_retained_binder_shim"] += 1
                elif (owner and (abi, owner) in base and (abi, owner) in mixed
                      and bare in base[abi, owner]["global"] and bare in mixed[abi, owner]["global"]):
                    totals["strict_miss_global_in_both"] += 1
                else:
                    totals["strict_miss_unexplained"] += 1
                continue
            if len(matched) != 1 or symbol not in base[matched[0]]["all"]:
                totals["ambiguous_control"] += 1
                continue
            key = matched[0]
            library = key[1]
            totals["framework_matches"] += 1
            tested.add(path)
            if owner:
                totals["versioned_matches"] += 1
            if symbol in base[key]["apex"]:
                totals["control_apex_matches"] += 1
            if key in mixed and symbol in mixed[key]["all"]:
                totals["preserved"] += 1
                if symbol in mixed[key]["apex"]:
                    totals["donor_apex_matches"] += 1
                continue
            elif key in mixed and symbol in mixed[key]["any"]:
                totals["ambiguous_donor"] += 1
                continue
            elif any(k in mixed and symbol in mixed[k]["any"] for k in targets):
                totals["alternate_donor_provider"] += 1
                continue
            elif key not in mixed:
                reason = "other_abi_only" if any(library in libs for libs in donor.values()) else "provider_not_seen"
            elif symbol.split("@", 1)[0] in mixed[key]["bare"]:
                reason = "version_or_default_changed"
            else:
                reason = "symbol_not_seen"
            affected.add(path)
            losses[library, reason] += 1
            totals["candidate_losses"] += 1
            if len(examples) < 10:
                # Keep proprietary symbol text and raw diagnostics out of CI.
                examples.append({"client": Path(path).name[:100], "library": library[:100],
                                 "reason": reason, "versioned": bool(owner),
                                 "symbol_id": hashlib.sha256(symbol.encode()).hexdigest()[:16]})
    totals["tested_services"] = sum(p.startswith("/") for p in tested)
    totals["tested_hardware_libraries"] = len(tested) - totals["tested_services"]
    totals["clients_with_candidates"] = len(affected)
    return {"counts": dict(totals), "losses": [[k[0][:100], k[1], n] for k, n in losses.most_common(12)],
            "examples": examples, "linker_visibility_verified": False, "flash_allowed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("base", "donor"))
    parser.add_argument("archive", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("--consume", action="store_true", help="delete ZIP after verified unpack")
    args = parser.parse_args()
    if args.archive.is_symlink() or not args.archive.is_file() or args.work.is_symlink():
        parser.error("expected a regular archive and private work directory")
    if args.role == "base":
        args.work.mkdir(mode=0o700)
    result = collect(args.role, args.archive, args.work, args.consume)
    if result is not None:
        examples = result.pop("examples")
        print("::notice title=ABI control comparison::" + json.dumps(result).replace("%", "%25"))
        if examples:
            print("::notice title=ABI loss candidates::" + json.dumps(examples).replace("%", "%25"))
        if not result["counts"].get("framework_matches"):
            raise SystemExit("No imported symbols resolved in control")


if __name__ == "__main__":
    main()

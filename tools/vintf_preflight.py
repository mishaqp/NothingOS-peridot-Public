"""Check framework and peridot compatibility using the pinned AOSP host tools."""
import argparse
import itertools
import json
from pathlib import Path
import re
import resource
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib

from tools.compare_ota import values
from tools.policy_preflight import FRAMEWORK, HARDWARE
from tools.interface_research import parse_xml

MAX_KERNEL = 256 * 1024**2
MAX_CONFIG = 4 * 1024**2


def gunzip(data, limit):
    codec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    decoded = codec.decompress(data, limit+1)
    if not codec.eof or len(decoded) > limit:
        raise ValueError("invalid or oversized gzip stream")
    return decoded


def kernel_metadata(boot):
    """Read the Android v3/v4 boot kernel and its built-in config, never the ramdisk."""
    with boot.open("rb") as src:
        header = src.read(4096)
        if len(header) != 4096 or header[:8] != b"ANDROID!" or struct.unpack_from("<I", header, 40)[0] not in (3, 4):
            raise ValueError("unsupported Android boot header")
        size = struct.unpack_from("<I", header, 8)[0]
        if not 0 < size <= MAX_KERNEL:
            raise ValueError("invalid kernel size")
        data = src.read(size)
        if len(data) != size:
            raise ValueError("short kernel")
    if data.startswith(b"\x1f\x8b"):
        data = gunzip(data, MAX_KERNEL)
    elif data.startswith((b"\x02\x21\x4c\x18", b"\x04\x22\x4d\x18")):
        def limit():
            resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_KERNEL, MAX_KERNEL))
        with tempfile.TemporaryFile() as output:
            subprocess.run(["lz4", "-dc"], input=data, stdout=output, check=True,
                           stderr=subprocess.DEVNULL, timeout=60, preexec_fn=limit)
            output.seek(0)
            data = output.read(MAX_KERNEL)
    releases = set(re.findall(rb"Linux version ([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9_.+-]{0,160}) \(", data))
    start = data.find(b"IKCFG_ST\x1f\x8b")
    if len(releases) != 1 or start < 0:
        raise ValueError("missing or ambiguous kernel release or config")
    config = gunzip(data[start+8:start+8+MAX_CONFIG], MAX_CONFIG)
    if b"CONFIG_ARM64=y" not in config.splitlines():
        raise ValueError("unexpected kernel configuration")
    return releases.pop().decode("ascii"), config


def validate_apex(path):
    # apexd_host uses the manifest name as an extraction directory.
    with zipfile.ZipFile(path) as archive:
        name = "apex_manifest.pb"
        if archive.namelist().count(name) != 1 or archive.getinfo(name).file_size > 1024**2:
            raise ValueError("missing or ambiguous APEX manifest")
        names = values(archive.read(name), 1, 2)
        if len(names) != 1 or not re.fullmatch(rb"[A-Za-z0-9_][A-Za-z0-9_.-]{0,199}", names[0]):
            raise ValueError("invalid APEX name")
        return names[0]


def activate(tools, dirs, apex):
    packages = {validate_apex(p) for root in dirs.values() for p in (root/"apex").glob("*")
                if p.suffix in (".apex", ".capex")}
    if not packages:
        raise ValueError("missing APEX inputs")
    apex.mkdir()
    cmd = [tools/"bin/apexd_host", "--tool_path", tools, "--apex_path", apex]
    for part, root in dirs.items():
        cmd.extend(["--"+part+"_path", root])
    process = subprocess.run(cmd, capture_output=True, timeout=600)
    if process.returncode or not (apex/"apex-info-list.xml").is_file():
        raise ValueError("APEX activation failed")
    if any(not (apex/name.decode()).is_dir() for name in packages):
        raise ValueError("incomplete APEX activation")
    return len(packages)


def skus(partition):
    files = list((partition/"etc/vintf").glob("manifest_*.xml"))
    if partition.name == "odm":
        files.extend((partition/"etc").glob("manifest_*.xml"))
    return [""] + sorted({p.stem[len("manifest_"):] for p in files})


def verdict(process):
    lines = process.stdout.strip().splitlines()
    final = lines[-1] if lines else ""
    if process.returncode == 0 and final == "COMPATIBLE":
        return "compatible"
    if process.returncode == 65 and final == "INCOMPATIBLE":
        return "incompatible"
    return "checker_error"


def check(tools, dirs, kernel, work):
    cmd = [tools/"bin/checkvintf", "--check-compat"]
    if kernel:
        cmd.extend(["--kernel", kernel])
    props = (dirs["vendor"]/"build.prop").read_text()
    api = re.findall(r"^ro\.product\.first_api_level=([0-9]+)$", props, re.M)
    if len(api) == 1:
        cmd.extend(["--property", "ro.product.first_api_level="+api[0]])
    with tempfile.TemporaryDirectory(dir=work) as temp:
        apex = Path(temp)/"apex"
        try:
            count = activate(tools, dirs, apex)
        except (OSError, ValueError, zipfile.BadZipFile, subprocess.TimeoutExpired) as e:
            print("::warning::Incomplete APEX coverage ("+type(e).__name__+")")
            apex = Path(temp)/"empty"
            apex.mkdir()
            count = 0
        for part, root in {**dirs, "apex": apex}.items():
            cmd.extend(["--dirmap", f"/{part}:{root}"])
        variants = list(itertools.product(skus(dirs["odm"]), skus(dirs["vendor"])))
        if len(variants) > 64:
            raise ValueError("too many SKU combinations")
        results = []
        for odm, vendor in variants:
            run = subprocess.run(cmd + ["--property", "ro.boot.product.hardware.sku="+odm,
                                        "--property", "ro.boot.product.vendor.sku="+vendor],
                                 capture_output=True, text=True, errors="replace", timeout=120)
            errors = run.stderr.split("ERROR:")[-1].split("Suggested fix:")[0] if run.returncode else ""
            interfaces = re.findall(r"\b(?:[a-zA-Z_][\w]*\.)+[\w]+(?:@[0-9.]+::[\w]+)?/[\w.-]+", errors)
            categories = [phrase for phrase in ("incompatible", "not specified", "not declared",
                          "missing", "deprecated", "kernel", "cannot parse", "not found", "conflict",
                          "not compatible", "not satisfied", "failed to load") if phrase in errors.lower()]
            results.append(dict(odm=odm, vendor=vendor, status=verdict(run), code=run.returncode,
                                issues=categories, interfaces=sorted(set(interfaces))[:40]))
    return {"first_api_level": api[0] if len(api)==1 else None, "apex_modules": count,
            "kernel_checked": bool(kernel), "variants": results, "flash_allowed": False}


MATRIX = Path(__file__).resolve().parents[1]/"port/system/etc/vintf/compatibility_matrix.peridot.xml"


def aidl_instances(doc):
    for hal in doc["hals"]:
        if hal["format"] != "aidl":
            continue
        for version in hal["versions"] or ["1"]:
            for instance in hal["fqnames"]:
                yield (hal["name"]+"."+instance, version)
            for interface in hal["interfaces"]:
                for instance in interface["instances"]:
                    yield (hal["name"]+"."+interface["name"]+"/"+instance, version)


def stage_extension(base, donor, destination, observed):
    """Add the peridot instance matrix only to a private copy of the framework."""
    patch = parse_xml(MATRIX.read_bytes())
    requested = set(aidl_instances(patch))
    if {name for name, _ in requested} != observed:
        raise ValueError("unexpected set of missing HAL instances")
    supplied = set()
    for part in HARDWARE:
        for path in (base/part).rglob("*.xml"):
            doc = parse_xml(path.read_bytes())
            if doc and doc["kind"] == "manifest" and doc["type"] == "device":
                supplied.update(aidl_instances(doc))
    if not requested <= supplied:
        raise ValueError("peridot manifest does not supply the requested AIDL instances")
    shutil.copytree(donor/"system", destination)
    with (destination/"etc/vintf"/MATRIX.name).open("xb") as out:
        out.write(MATRIX.read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("tools", type=Path)
    args = parser.parse_args()
    base = args.work/"base"
    try:
        version, config = kernel_metadata(base/"boot.img")
        (args.work/"kernel.config").write_bytes(config)
        kernel = version+":"+str(args.work/"kernel.config")
        print("::notice title=Peridot kernel::"+version)
    except (OSError, ValueError, zlib.error, subprocess.SubprocessError) as e:
        print("::warning::Kernel coverage unavailable ("+type(e).__name__+")")
        kernel = None
    failed = False
    for role in ("base", "donor"):
        dirs = {p: base/p for p in HARDWARE}
        dirs.update({p: args.work/role/p for p in FRAMEWORK})
        result = check(args.tools, dirs, kernel, args.work)
        print(f"::notice title=VINTF {role}::" + json.dumps(result)[:5000].replace("%", "%25"), flush=True)
        if not result["apex_modules"] or not result["kernel_checked"] or not result["first_api_level"]:
            failed = True
        if any(v["status"] == "checker_error" or (role=="base" and v["status"]!="compatible")
               for v in result["variants"]):
            failed = True
    if failed:
        raise SystemExit("VINTF control or coverage incomplete")
    if any(v["status"] == "incompatible" for v in result["variants"]):
        missing = {i for v in result["variants"] if "not specified" in v["issues"] for i in v["interfaces"]}
        with tempfile.TemporaryDirectory(dir=args.work) as temp:
            dirs["system"] = Path(temp)/"system"
            stage_extension(base, args.work/"donor", dirs["system"], missing)
            adapted = check(args.tools, dirs, kernel, args.work)
            print("::notice title=VINTF adapted::" + json.dumps(adapted).replace("%", "%25"))
            if adapted["apex_modules"] != result["apex_modules"] or any(
                    v["status"] != "compatible" for v in adapted["variants"]):
                raise SystemExit("peridot matrix did not resolve VINTF incompatibility")


if __name__ == "__main__":
    main()

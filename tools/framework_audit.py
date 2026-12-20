"""Private, read-only framework and device integration checks for the pinned ROMs."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import resource
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile

from tools import init_audit, device_config, dex_references, privapp_audit, java_providers
from tools.interface_research import Reader
from tools.payload_extract import extract_partition, manifest, unpack_zip
from tools.policy_preflight import FRAMEWORK, HARDWARE
from tools.super_research import extract, merge, read_lp, select

MIB = 1024**2
IDENT = re.compile(r"[A-Za-z0-9._+-]{1,160}")
MARKERS = ["com.nothing.camera.postproc", "vendor.cnce.hardware.facsvc", "vendor.cnce.hardware.facsvc2",
           "vendor.goodix.hardware.biometrics.fingerprint", "vendor.nxp.nxpnfc",
           "GlyphManager", "GlyphService", "GlyphMatrix", "GlyphInterface", "GlyphHardware",
           "NothingLed", "GlyphLight", "EssentialKey", "TelephonyBaseUtilsStub",
           "com.android.nfc_extras", "com.qualcomm.qti.lpa", "com.qualcomm.qti.telephonyservice"] + [
    "vendor.noth.hardware."+name for name in ("camera", "face", "sensor.sensor_extension", "charge",
                                            "security.cryptoeng", "stability", "thermal",
                                            "wifi.hostapd", "wifi.supplicant")]
PROPS = {"ro.product.device", "ro.product.mod_device", "ro.media.xml_variant.profiles", "ro.zygote",
         "ro.mediaserver.64b.enable", "ro.mediaserver.64bit", "ro.build.version.sdk", "ro.build.version.incremental",
         "vendor.media.target_variant", "ro.vendor.qti.va_aosp.support", "ro.bluetooth.leaudio_offload.supported",
         "persist.bluetooth.leaudio_offload.disabled", "ro.vendor.localhbm.enable", "ro.build.type",
         "ro.build.version.security_patch", "ro.vendor.build.security_patch", "ro.control_privapp_permissions",
         "ro.product.system.device", "ro.product.product.device", "ro.product.system_ext.device",
         "ro.product.vendor.device", "ro.product.odm.device", "ro.hardware.egl", "ro.hardware.vulkan"}
KEY_PACKAGES = {"android", "com.android.systemui", "com.android.phone", "com.android.settings",
                "com.qualcomm.qti.uimGbaApp", "vendor.qti.iwlan", "org.codeaurora.ims", "vendor.qti.imsrcs"}
BROADCASTS = {"org.codeaurora.intent.action.RADIO_POWER_STATE", "org.codeaurora.intent.action.ESSENTIAL_RECORDS_LOADED"}
FILES = re.compile(r"telephony|qcril|\.ims\.|^ims\.|^uim|^wfd|qccsys|qspa|Nfc|SecureElement|"
                   r"Peridot|libims|libimscamera|libprocessgroup_shim|libbinder_shim|libaudioroute-v34|"
                   r"libtinyxml2-v34|^otapreopt_script$|^FrameworksUtilsSysService", re.I)


def notice(name, data):
    text = json.dumps(data, separators=(",", ":")).replace("%", "%25")
    chunks = [text[i:i+5000] for i in range(0, len(text), 5000)]
    for i, chunk in enumerate(chunks, 1):
        suffix = "" if len(chunks) == 1 else f" {i}/{len(chunks)}"
        print("::notice title="+name+suffix+"::"+chunk, flush=True)


def bounded(args, limit=32*MIB, output=None):
    def restrict():
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    with tempfile.TemporaryFile() if output is None else output.open("xb") as dst:
        r = subprocess.run(args, stdout=dst, stderr=subprocess.DEVNULL, timeout=60, preexec_fn=restrict)
        if r.returncode or dst.tell() >= limit:
            raise ValueError("host reader rejected input or reached bound")
        if output is None:
            dst.seek(0)
            return dst.read().decode(errors="replace")


def copy_file(reader, path, output):
    if reader.format == "erofs":
        args = ["dump.erofs", "--cat", "--path="+path, reader.img]
    elif reader.format == "ext4":
        args = ["debugfs", "-R", "cat "+path, reader.img]
    else:
        raise ValueError("unsupported file system")
    bounded(args, 480*MIB, output)


def manifest_summary(text):
    """Parse only named fields from Android SDK aapt dump xmltree output."""
    sections = []
    for line in text.splitlines():
        element = re.match(r"\s*E: ([\w-]+)", line)
        if element:
            sections.append((element[1], {}))
            continue
        attr = re.match(r'\s*A: (?:android:)?([\w]+)(?:\(0x[0-9a-fA-F]+\))?=(.*)', line)
        if attr and sections:
            sections[-1][1][attr[1]] = attr[2].split(" (Raw:", 1)[0].strip('"')
    if not sections or sections[0][0] != "manifest":
        raise ValueError("missing manifest")
    def field(attrs, name):
        value = attrs.get(name, "")
        return value if IDENT.fullmatch(value) else ""
    pkg = field(sections[0][1], "package")
    if not pkg:
        raise ValueError("missing package")
    result = {"pkg": pkg, "uid": field(sections[0][1], "sharedUserId"),
              "target": "", "required": [], "optional": [], "broadcasts": [], "provided": [],
              "privileged": [], "requested": [], "unparsed_flags": 0, "sdk_excluded": [], "sdk_unknown": 0}
    for kind, attrs in sections:
        name = field(attrs, "name")
        if name and kind in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            privapp_audit.request(result, name, attrs)
        if pkg == "android" and kind == "permission" and name:
            flag = privapp_audit.privileged(attrs.get("protectionLevel", "0"))
            if flag is None:
                result["unparsed_flags"] += 1
            elif flag:
                result["privileged"].append(name)
        if kind == "overlay":
            result["target"] = field(attrs, "targetPackage")
            if attrs.get("requiredSystemPropertyName") and attrs.get("requiredSystemPropertyValue"):
                result["conditional_overlay"] = True
        if kind == "protected-broadcast" and name in BROADCASTS:
            result["broadcasts"].append(name)
        if kind == "library" and name:
            result["provided"].append(name)
        if kind == "uses-library" and name and not re.fullmatch(r"(?:false|(?:\(type 0x12\))?0x0+)", attrs.get("required", "")):
            result["required"].append(name)
        elif kind == "uses-library" and name:
            result["optional"].append(name)
    return result


SIGNER = re.compile(
    r"(?:V(?:1|2|3\.[01]) )?Signer(?: #\d+)?:?"
    r"(?: \(minSdkVersion=(\d+)(?: \(dev release=true\))?, maxSdkVersion=(\d+)\))?"
    r" certificate SHA-256 digest: ([0-9a-fA-F]{64})")


def signer_digests(output, sdk=37):
    # apksigner 36 and 37 have different prefixes. Do not compare the source
    # stamp or historical signers outside the device's SDK range.
    result = set()
    for line in output.splitlines():
        if line.startswith("V3.2") and "certificate SHA-256 digest" in line:
            return []
        match = SIGNER.fullmatch(line.strip())
        if match and (not match[1] or int(match[1]) <= sdk <= int(match[2])):
            result.add(match[3].lower())
    return sorted(result)


def signatures(path):
    out = bounded(["apksigner", "verify", "--min-sdk-version", "37", "--max-sdk-version", "37",
                   "--print-certs", path], 2*MIB)
    return signer_digests(out)


def dex_markers(path, inspect_types=False):
    seen, methods = set(), set()
    skipped = 0
    size = 0
    count = 0
    with zipfile.ZipFile(path) as archive:
        for entry in archive.infolist():
            if not re.fullmatch(r"classes[0-9]*\.dex", entry.filename):
                continue
            size += entry.file_size
            if size > 200*MIB or count >= 64:
                raise ValueError("DEX budget exceeded")
            raw = archive.read(entry)
            if not raw.startswith(b"dex\n"):
                raise ValueError("bad DEX")
            count += 1
            for key in MARKERS:
                for value in (key, key.replace(".", "/")):
                    if value.encode() in raw and (not key.endswith("facsvc") or
                            re.search(re.escape(value.encode())+rb"(?!2)", raw)):
                        seen.add(key)
            if inspect_types:
                external = dex_references.references(raw, seen)
                if external is None:
                    skipped += 1
                else:
                    methods.update(external)
    result = {"dex": count, "markers": sorted(seen)}
    if inspect_types:
        result.update(external=sorted(methods), tables_skipped=skipped)
    return result


def inspect_archive(reader, relative, prefix, part, work):
    with tempfile.TemporaryDirectory(dir=work) as d:
        path = Path(d)/("input"+Path(relative).suffix)
        copy_file(reader, prefix+"/"+relative, path)
        row = {}
        if relative.endswith(".apk"):
            row = manifest_summary(bounded(["aapt", "dump", "xmltree", path, "AndroidManifest.xml"]))
            if (row["uid"] or row["pkg"] in KEY_PACKAGES) and not row["target"]:
                try:
                    row["signers"] = signatures(path)
                    if not row["signers"]:
                        row["signature_error"] = "verified_unparsed"
                except (ValueError, subprocess.TimeoutExpired) as exc:
                    row["signers"] = []
                    row["signature_error"] = "timeout" if isinstance(exc, subprocess.TimeoutExpired) else "verify_failed"
            if row["pkg"] in ("android", "com.android.systemui") or (part in HARDWARE and row["target"]):
                try:
                    info = bounded(["aapt2", "dump", "resources", "--no-values", path])
                    row["resources"] = sorted(set(re.findall(
                        r"resource 0x[\da-fA-F]+ (?:[\w.]+:)?([a-z]+/[\w.]+)", info)))
                except (ValueError, subprocess.TimeoutExpired):
                    row["resources"] = []
        if not row.get("target"):
            try:
                row.update(dex_markers(path, inspect_types=True))
            except (ValueError, RuntimeError, zipfile.BadZipFile):
                row.update(dex=-1, markers=[])
            if relative.startswith("framework/") and relative.endswith(".jar"):
                row["java_dex"] = java_providers.dex_info(path)
        return row


def xml_info(data, entries=None, libraries=None):
    if not data or b"<!DOCTYPE" in data.upper() or b"<!ENTITY" in data.upper():
        raise ValueError("bad system config")
    root = ET.fromstring(data)
    if entries is not None:
        privapp_audit.collect(root, entries)
    if libraries is None:
        libraries = {}
    for element in root.findall("library"):
        name, path = element.get("name", ""), element.get("file")
        if IDENT.fullmatch(name) and path:
            if name in libraries and libraries[name] != path:
                libraries[name] = None  # Conflict, including across XML files on one partition.
            else:
                libraries[name] = path
    return libraries


def scan(image, part, work):
    reader = Reader(image)
    prefixes = ("/system", "") if part == "system" else ("", "/"+part)
    prefix = next((p for p in prefixes if reader.list(p+"/etc")), None)
    if prefix is None:
        raise ValueError("partition root not found")
    props, archives, libraries = {}, {}, {}
    failed, files, entries, java = [], [], [], []
    def listing(rel):
        return reader.list(prefix+"/"+rel) or []
    for rel in ("build.prop", "etc/build.prop"):
        data = reader.read(prefix+"/"+rel) or b""
        for line in data.decode(errors="replace").splitlines():
            key, _, val = line.partition("=")
            if (key in PROPS or key.startswith("bluetooth.profile.")) and IDENT.fullmatch(val):
                props[key] = val
    for folder in ("app", "priv-app", "overlay", "framework", "bin", "lib64", "etc/permissions",
                   "etc/init", "etc/sysconfig", "etc/seccomp_policy"):
        names = listing(folder)
        for name in names:
            relative = folder+"/"+name
            if folder in ("etc/permissions", "etc/sysconfig") and name.endswith(".xml"):
                try:
                    raw = reader.read(prefix+"/"+relative)
                    xml_info(raw, entries, libraries)
                    java.extend(java_providers.collect(raw, relative))
                except (ET.ParseError, ValueError):
                    failed.append(relative)
            paths = [relative]
            if folder in ("app", "priv-app", "overlay") and not name.endswith(".apk"):
                paths = [relative+"/"+p for p in listing(relative) if p.endswith(".apk")]
            for rel in paths:
                files.append("/"+part+"/"+rel)
                if rel.endswith((".apk", ".jar")):
                    try:
                        archives[rel] = inspect_archive(reader, rel, prefix, part, work)
                    except (ValueError, zipfile.BadZipFile, subprocess.TimeoutExpired):
                        failed.append(rel)
    if not files:
        raise ValueError("no inventory for "+part)
    return {"archives": archives, "failed": failed, "files": files, "props": props, "libraries": libraries,
            "init": init_audit.scan(image, part), "privapp_entries": entries,
            "java_aliases": java_providers.aliases(reader, prefix) if part == "system" else {},
            "java": java, "framework_listed": reader.list(prefix+"/framework") is not None}


def packages(tree):
    return [(part, Path(path).name, row) for part, data in tree.items() for path, row in data["archives"].items()]


def view(tree):
    rows = packages(tree)
    libs = {name for data in tree.values() for name in data["libraries"]}
    libs.update(name for _, _, row in rows for name in row.get("provided", []))
    files = {path for data in tree.values() for path in data["files"]}
    ids = {row["pkg"] for _, _, row in rows if "pkg" in row}
    unresolved = {(row["pkg"], lib) for _, _, row in rows for lib in row.get("required", []) if lib not in libs}
    missing = {lib for data in tree.values() for lib, path in data["libraries"].items()
               if path is None or (re.fullmatch(r"/(?:system|system_ext|product)/framework/[^/]+\.jar", path)
                                   and path not in files)}
    uids = defaultdict(dict)
    for _, _, row in rows:
        if row.get("uid") and row.get("signers"):
            uids[row["uid"]][row["pkg"]] = tuple(row["signers"])
    conflicts = {uid: sorted(members) for uid, members in uids.items() if len(set(members.values())) > 1}
    return files, ids, unresolved, missing, conflicts


def signer_comparison(base, mixed):
    """Compare visible current signer sets. No claim about signing lineages or /data."""
    def signers(tree):
        index = defaultdict(set)
        for part, _, row in packages(tree):
            if "signers" in row:
                index[row["pkg"]].add(tuple(row["signers"]))
        return index
    before, after = signers(base), signers(mixed)
    changed, unchanged, ambiguous = [], [], []
    for package in sorted(before.keys() & after.keys()):
        if any(len(side) != 1 or () in side for side in (before[package], after[package])):
            ambiguous.append(package)
        elif before[package] != after[package]:
            changed.append(package)
        else:
            unchanged.append(package)
    return {"changed": len(changed), "unchanged": len(unchanged), "incomplete": len(ambiguous),
            "core_changed": sorted(KEY_PACKAGES.intersection(changed)), "examples": changed[:10],
            "core_incomplete": sorted(KEY_PACKAGES.intersection(ambiguous))}


def compare(base, donor, property_output=None, *, source="marble"):
    hardware = {p: base[p] for p in HARDWARE}
    mixed = {**donor, **hardware}
    control, ids, old, absent, conflicts = view(base)
    proposed, newids, new, missing, problems = view(mixed)
    init_audit.compare({p: d["init"] for p, d in base.items()}, {p: d["init"] for p, d in donor.items()})
    coverage, overlays = {}, {}
    for kind, tree in (("base", base), ("mixed", mixed)):
        rows = packages(tree)
        core = {r["pkg"]: r["signers"] for _, _, r in rows if r.get("pkg") in KEY_PACKAGES and r.get("signers")}
        notices = {"packages": sum("pkg" in r for _, _, r in rows), "dex": sum(r.get("dex", 0)>0 for _, _, r in rows),
                   "dex_errors": sum(r.get("dex")==-1 for _, _, r in rows),
                   "failed_scans": {p: len(d["failed"]) for p, d in tree.items()},
                   "verified_signer_sets": sum(bool(r.get("signers")) for _, _, r in rows),
                   "unverified": [n for _, n, r in rows if r.get("signers") == []][:15],
                   "same_key_as_android": sorted(k for k, v in core.items() if v == core.get("android")),
                   "qti_broadcasts": sorted({b for _, _, r in rows for b in r.get("broadcasts", [])}),
                   "key_packages_missing": sorted(KEY_PACKAGES-set(r.get("pkg") for _, _, r in rows))}
        coverage[kind] = notices
        notices["signature_errors"] = {kind: sum(r.get("signature_error")==kind for _, _, r in rows)
                                       for kind in ("timeout", "verified_unparsed", "verify_failed")}
        notices["errors_sample"] = [Path(path).name for d in tree.values() for path in d["failed"]][:5]
        for component in ("android", "com.android.systemui"):
            if component not in {r.get("pkg") for _, _, r in rows}:
                notice(kind+" incomplete inventory", notices)
                raise ValueError("core APK inventory incomplete")
        targets = {r["pkg"]: set(r["resources"]) for _, _, r in rows if r.get("resources")}
        rros = {}
        for part, name, r in rows:
            if part in HARDWARE and r.get("target") in targets and r.get("resources"):
                overlay = {x for x in r["resources"] if not x.startswith(("xml/", "drawable/"))}
                unknown = sorted(overlay-targets[r["target"]])
                rros[name] = [len(overlay), len(unknown), unknown[:5]]
        overlays[kind] = {"compared": len(rros),
                          "missing_tables": sum(r.get("resources")==[] for _, _, r in rows),
                          "visible_targets": sorted({"android", "com.android.systemui"} & targets.keys()),
                          "examples": dict(list(rros.items())[:14])}
    coverage["signer_comparison"] = signer_comparison(base, mixed)
    notice("APK coverage and current signer changes", coverage)
    notice("Retained overlay resource names", overlays)
    path = Path(property_output).with_name("java-plan") if property_output else None
    providers = java_providers.resolve(base, mixed, output=path)
    notice("Java package deltas", {"providers": providers, "new_required_library_gaps": sorted(new-old)[:18],
            "raw_jar_gaps_before_alias_resolution": sorted(missing-absent)[:15],
            "distinct_xml_paths_by_partition": {part: sorted(k for k, v in data["libraries"].items()
                                                            if v is None)[:15] for part, data in mixed.items()},
            "changed_shared_uid_signer_groups": {u: p[:12] for u, p in problems.items() if conflicts.get(u)!=p},
            "new_missing_overlay_targets": sorted({r["target"] for _, _, r in packages(hardware)
                if r.get("target") in ids-newids})[:15], "flash_allowed": False})
    tracked = [path for path in control if FILES.search(Path(path).name)]
    notice("Peridot component paths", {"tracked": len(tracked), "missing_paths": sorted(set(tracked)-proposed)[:45],
            "donor_otapreopt": "/system/bin/otapreopt_script" in proposed})
    hits, refs = defaultdict(list), defaultdict(list)
    skipped = 0
    for _, name, row in packages(donor):
        for key in row.get("markers", []):
            hits[key].append(name)
        for key in row.get("external", []):
            refs[key].append(name)
        skipped += row.get("tables_skipped", 0)
    notice("Donor DEX references", {"strings": {k: len(v) for k, v in hits.items()},
            "method_ids_external_to_dex": {k: [len(v), sorted(v)[:10]] for k, v in sorted(refs.items())},
            "skipped_dex_tables": skipped})
    deltas = {}
    for part in FRAMEWORK:
        a, b = base[part]["props"], donor[part]["props"]
        deltas[part] = {key: [a.get(key), b.get(key)] for key in sorted(set(a)|set(b))
                        if a.get(key) != b.get(key)}
    notice("Hardware related properties", {"differences": deltas,
            "retained": {part: hardware[part]["props"] for part in HARDWARE},
            "zygote": {p: d["props"].get("ro.zygote") for p, d in mixed.items()},
            "mediaserver": {p: d["props"].get("ro.mediaserver.64b.enable") for p, d in mixed.items()}})
    notice("Platform privileged permissions XML coverage", privapp_audit.compare(base, mixed))
    config = device_config.plan(base, donor, source=source)
    notice("Peridot config correction", config)
    if property_output:
        device_config.stage_properties(config, property_output)
    return config


def run(role, archive, state, consume, property_output=None):
    if role == "base":
        state.mkdir(mode=0o700)
    elif not state.is_dir() or state.is_symlink():
        raise ValueError("missing private control")
    report = {}
    with tempfile.TemporaryDirectory(dir=state) as d:
        work = Path(d)
        source = work/"source"
        if role == "base":
            unpack_zip(archive, source)
        else:
            merge(archive, source)
        if consume:
            archive.unlink()
        with source.open("rb") as stream:
            if role == "base":
                parts, offset, block = manifest(stream)
            else:
                parts = read_lp(stream, source.stat().st_size)["partitions"]
            for part in FRAMEWORK + (HARDWARE if role=="base" else ()):
                image = work/"partition.img"
                if role == "base":
                    extract_partition(stream, parts[part], offset, block, image)
                else:
                    key = select(parts, part)
                    if key is None:
                        raise ValueError("missing donor framework")
                    with image.open("xb") as dst:
                        extract(stream, parts[key]["extents"], dst)
                report[part] = scan(image, part, work)
                print("Inspected", part, len(report[part]["archives"]), flush=True)
                image.unlink()
    if role == "base":
        with (state/"control.json").open("x") as out:
            json.dump(report, out)
    else:
        compare(json.loads((state/"control.json").read_text()), report, property_output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("base", "donor"))
    parser.add_argument("archive", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("--consume", action="store_true", help="delete private ZIP after verified unpack")
    parser.add_argument("--property-output", type=Path, help="Stage private property replacements after donor analysis")
    args = parser.parse_args()
    if args.property_output and args.role != "donor":
        parser.error("--property-output applies to the donor comparison")
    run(args.role, args.archive, args.state, args.consume, args.property_output)

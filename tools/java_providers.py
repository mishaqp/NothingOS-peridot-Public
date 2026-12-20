"""Resolve the four reviewed SystemConfig libraries on SDK 37 in private inventories."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
import zipfile
import zlib

from tools.device_config import LPA, NFC
from tools.interface_research import command

NAMES = (NFC, LPA, "com.qti.location.sdk", "com.qualcomm.qmapbridge")
PARTS = {"system", "system_ext", "product", "vendor", "odm"}
SDK = 37
NFC_ODM_XML_SHA256 = "6c955a65915f4c92395fa482cdcf85c477427cf9581617fc3d65df5e1c746a79"
NFC_CLASSES = {b"Lcom/android/nfc_extras/" + name.encode() + b";" for name in (
    "EeAlreadyOpenException", "EeExternalFieldException", "EeIOException", "EeInitializationException",
    "EeListenModeException", "EeNfcDisabledException", "NfcAdapterExtras", "NfcExecutionEnvironment")}
SOURCE = re.compile(r"etc/(?:permissions|sysconfig)/[A-Za-z0-9._+-]{1,180}\.xml")
JAR = re.compile(r"/(system|system_ext|product|vendor|odm)/(framework/[A-Za-z0-9._+-]{1,180}\.jar)")


def link_matches(reader, path, target):
    """Verify link type and literal absolute target in the image. Never follow links."""
    roots = {"/system_ext": "/system", "/product": "/system", "/vendor": "/system", "/odm": "/vendor"}
    if target not in roots or path not in (target, roots[target]+target):
        return False
    expected = target.encode()
    if reader.format == "erofs":
        info = command(["dump.erofs", "--path="+path, reader.img]) or b""
        matched = re.search(rb"^Size:\s+(\d+)\s+On-disk size:[^\n]*\bsymlink file\s*$", info, re.M)
        return bool(matched and matched[1] == str(len(expected)).encode() and reader.read(path) == expected)
    if reader.format == "ext4":
        info = command(["debugfs", "-R", "stat "+path, reader.img]) or b""
        return bool(re.search(rb"^Inode:\s+\d+\s+Type:\s+symlink\b", info, re.M)
                    and re.findall(rb'^Fast link dest:\s+"([^"]+)"\s*$', info, re.M) == [expected])
    return False


def aliases(reader, prefix):
    """Prove only fixed absolute framework links from the system image."""
    if prefix not in ("", "/system"):
        raise ValueError("unexpected system root")
    return {"/system"+target: target for target in ("/system_ext", "/product")
            if link_matches(reader, prefix+target, target)}


def _canonical(tree, name):
    for part in ("system_ext", "product"):
        source = "/system/"+part
        if (name.startswith(source+"/framework/")
                and tree["system"].get("java_aliases", {}).get(source) == "/"+part):
            return name[len("/system"):]
    return name


def collect(raw, relative):
    """Keep declarations separate, including their SDK and boot class path constraints."""
    if (not raw or len(raw) > 2 * 1024**2 or b"\0" in raw
            or b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper()):
        raise ValueError("invalid library XML")
    root = ET.fromstring(raw)
    if root.tag not in ("permissions", "config"):
        return []
    digest = hashlib.sha256(raw).hexdigest()
    result = []
    for index, node in enumerate(root):
        if node.tag in ("library", "apex-library") and node.get("name") in NAMES:
            result.append({"source": relative, "index": index, "sha256": digest,
                           "tag": node.tag, "attrs": dict(node.attrib)})
    return result


def _classes(data, nfc_classes):
    """Require a standard DEX header and class definitions referencing descriptor strings."""
    if len(data) < 112 or data[:8] not in {b"dex\n"+v+b"\0" for v in (b"035", b"037", b"038", b"039", b"040")}:
        raise ValueError("unsupported DEX header")
    if (struct.unpack_from("<III", data, 32) != (len(data), 112, 0x12345678)
            or struct.unpack_from("<I", data, 8)[0] != zlib.adler32(data[12:])
            or data[12:32] != hashlib.sha1(data[32:]).digest()):
        raise ValueError("invalid DEX header")

    def table(pos, width):
        count, start = struct.unpack_from("<II", data, pos)
        if (count > 1_000_000 or start < 112 or start % 4 or start+count*width > len(data)):
            raise ValueError("invalid table bounds")
        return count, start

    ns, strings = table(56, 4)
    nt, types = table(64, 4)
    nc, classes = table(96, 32)
    if not 0 < nc <= nt <= 65535:
        raise ValueError("invalid class count")
    seen = set()
    for i in range(nc):
        typ = struct.unpack_from("<I", data, classes + i*32)[0]
        if typ >= nt or typ in seen:
            raise ValueError("invalid class")
        seen.add(typ)
        string = struct.unpack_from("<I", data, types + typ*4)[0]
        if string >= ns:
            raise ValueError("invalid descriptor index")
        start = struct.unpack_from("<I", data, strings + string*4)[0]
        # Skip the ULEB128 length and examine the descriptor envelope only.
        if start < 112 or start >= len(data):
            raise ValueError("invalid descriptor offset")
        for _ in range(5):
            if start >= len(data):
                raise ValueError("truncated descriptor")
            start += 1
            if data[start-1] < 128:
                break
        else:
            raise ValueError("bad ULEB128")
        end = data.find(b"\0", start, start + 4096)
        if end < start+3 or data[start:start+1] != b"L" or data[end-1:end] != b";":
            raise ValueError("invalid class descriptor")
        if data[start:end] in NFC_CLASSES:
            nfc_classes.add(data[start:end])
    return nc


def dex_info(path):
    """Bound work on framework JARs. No code, extracted paths or descriptors are returned."""
    try:
        with zipfile.ZipFile(path) as archive:
            entries = [e for e in archive.infolist() if re.fullmatch(r"classes[0-9]*\.dex", e.filename)]
            if not entries:
                return {"state": "no_dex"}
            if len(entries) > 64 or sum(e.file_size for e in entries) > 200 * 1024**2:
                return {"state": "budget"}
            expected = {"classes.dex"} | {"classes%d.dex" % i for i in range(2, len(entries)+1)}
            if {e.filename for e in entries} != expected:
                return {"state": "bad_multidex"}
            nfc = set()
            classes = sum(_classes(archive.read(e), nfc) for e in entries)
        return {"state": "class_defs", "classes": classes, "nfc_matches": len(nfc)}
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, struct.error, zlib.error):
        return {"state": "unverified_dex"}


def _candidate(tree, entry):
    attrs = entry["attrs"]
    low, high = attrs.get("min-device-sdk", "0"), attrs.get("max-device-sdk", "2147483647")
    if not all(re.fullmatch(r"[0-9]{1,10}", s) for s in (low, high)) or not int(low) <= int(high) <= 2147483647:
        return "unknown_sdk"
    if not int(low) <= SDK <= int(high):
        return "excluded"
    filename = _canonical(tree, attrs.get("file", ""))
    match = JAR.fullmatch(filename)
    if not match:
        return "unknown_path"
    owner, path = match.groups()
    part = tree[owner]
    if filename not in part["files"]:
        return "missing" if part.get("framework_listed") is True else "unknown_directory"
    info = part["archives"].get(path, {}).get("java_dex", {})
    if info.get("state") != "class_defs" or not info.get("classes", 0) > 0:
        return "unknown_dex"
    return "found" if filename == attrs["file"] else "verified_alias"


def _select(tree, name):
    declarations = [dict(row, partition=part) for part, data in tree.items() for row in data["java"]
                    if row["attrs"]["name"] == name]
    entries = [dict(entry, state=_candidate(tree, entry)) for entry in declarations]
    active = [entry for entry in entries if entry["state"] in ("found", "verified_alias")]
    identities = {(e["tag"], tuple(sorted({**e["attrs"], "file": _canonical(tree, e["attrs"]["file"])}.items())))
                  for e in active}
    states = Counter(entry["state"] for entry in entries)
    clients = Counter()
    for part in tree.values():
        for apk in part["archives"].values():
            for kind in ("provided", "required", "optional"):
                if name in apk.get(kind, []):
                    clients[kind] += 1
                    if apk.get("conditional_overlay"):
                        clients["conditional_"+kind] += 1
    status = "single" if active else "absent"
    if not entries:
        status = "undeclared"
    elif states["excluded"] == len(entries):
        status = "inactive"
    elif len(identities) > 1:
        status = "ambiguous"
    if any(s.startswith("unknown_") for s in states) or clients["provided"]:
        status = "unresolved"
    if any(part["failed"] for part in tree.values()):
        status = "incomplete"
    return {"status": status, "counts": dict(states), "clients": dict(clients)}, entries


def _replacements(entries):
    """Normalize a stale or alias path only to its already declared and selected equivalent."""
    winner = next((e for e in entries if e["state"] == "found"), None)
    if winner is None:
        return []
    attrs = winner["attrs"]
    if (winner["tag"] != "library" or not SOURCE.fullmatch(winner["source"])
            or winner["partition"] not in {"system", "system_ext", "product"}
            or set(attrs) - {"name", "file", "min-device-sdk", "max-device-sdk"}):
        return []
    changes = []
    for entry in entries:
        if entry["state"] not in ("missing", "verified_alias"):
            continue
        if (entry["partition"] != winner["partition"] or entry["tag"] != winner["tag"]
                or not SOURCE.fullmatch(entry["source"])
                or {**entry["attrs"], "file": attrs["file"]} != attrs):
            return []
        changes.append({"partition": entry["partition"], "source": entry["source"], "index": entry["index"],
                        "sha256": entry["sha256"], "expected": entry["attrs"], "replace_file": attrs["file"]})
    return changes


def rewrite(raw, relative, partition, mixed):
    """Recompute a file's edits from fresh inventories, patch bytes in memory, verify readback."""
    if set(mixed) != PARTS or partition not in {"system", "system_ext", "product"} or not SOURCE.fullmatch(relative):
        raise ValueError("outside framework XML scope")
    actual = collect(raw, relative)
    if not actual or actual != [e for e in mixed[partition]["java"] if e["source"] == relative]:
        raise ValueError("source changed since inventory")
    edits = {}
    for name in NAMES:
        selected, entries = _select(mixed, name)
        if selected["status"] == "single":
            for item in _replacements(entries):
                if (item["partition"], item["source"]) == (partition, relative):
                    edits[item["index"]] = item
    if not edits:
        raise ValueError("no unambiguous replacements")

    # Avoid serializing the XML tree: preserve comments, unrelated permission rules
    # and every original byte except the literal file attribute values.
    parser = expat.ParserCreate()
    starts = []
    depth = 0

    def start(tag, attrs):
        nonlocal depth
        if depth == 1:
            starts.append(parser.CurrentByteIndex)
        depth += 1

    def end(tag):
        nonlocal depth
        depth -= 1

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.Parse(raw, True)
    expected = ET.fromstring(raw)
    for index in sorted(edits, reverse=True):
        item = edits[index]
        old, replacement = item["expected"]["file"], item["replace_file"]
        at = starts[index]
        tag_end = raw.index(b">", at)
        pattern = rb"""\sfile\s*=\s*(["'])(""" + re.escape(old.encode()) + rb""")\1"""
        matches = list(re.finditer(pattern, raw[at:tag_end]))
        if len(matches) != 1:
            raise ValueError("expected literal file attribute")
        a, b = matches[0].span(2)
        raw = raw[:at+a] + replacement.encode() + raw[at+b:]
        expected[index].set("file", replacement)
    if ET.tostring(ET.fromstring(raw)) != ET.tostring(expected):
        raise ValueError("unexpected changes during XML readback")
    return raw


def _nfc_source(base, mixed, result):
    """Keep the peridot source module when replacing system drops its JAR. Never link to another JAR."""
    if result["control"] != "single" or result["status"] != "absent":
        return False
    expected = {"name": NFC, "file": "/system/framework/com.android.nfc_extras.jar"}
    for data in (base, mixed):
        if data["vendor"].get("props", {}).get("ro.product.vendor.device") != "peridot":
            return False
        _, items = _select(data, NFC)
        if not items or any(e["tag"] != "library" or e["attrs"] != expected for e in items):
            return False
        odm = [e for e in items if e["partition"] == "odm"]
        if len(odm) != 1 or odm[0]["sha256"] != NFC_ODM_XML_SHA256:
            return False
    control = base["system"]["archives"]["framework/com.android.nfc_extras.jar"]["java_dex"]
    return control.get("nfc_matches") == len(NFC_CLASSES)


def resolve(base, mixed, output=None):
    """Return bounded aggregate evidence. An optional private directory receives only a JSON plan."""
    for tree in (base, mixed):
        if set(tree) != PARTS:
            raise ValueError("expected five partition inventories")
    result = {"sdk": SDK, "flash_allowed": False, "runtime_verified": False}
    plan = {}
    for name in NAMES:
        before, _ = _select(base, name)
        current, entries = _select(mixed, name)
        changes = _replacements(entries) if current["status"] == "single" else []
        result[name] = dict(current, control=before["status"], replacements=len(changes))
        if changes:
            plan[name] = changes
    result[NFC]["retain_source_module"] = _nfc_source(base, mixed, result[NFC])
    if output is not None:
        directory = Path(output)
        if directory.is_symlink() or directory.resolve().is_relative_to(Path(__file__).resolve().parents[1]):
            raise ValueError("require a new private directory outside the checkout")
        directory.mkdir(mode=0o700)
        with (directory/"java-paths.json").open("x") as dest:
            json.dump({"sdk": SDK, "changes": plan, "flash_allowed": False}, dest, sort_keys=True, indent=2)
        if result[NFC]["retain_source_module"]:
            with (directory/"peridot-nfc.mk").open("x") as dest:
                dest.write("# Include only in a peridot Android 17 product with the reviewed nfc-extras module.\n"
                           "ifeq ($(filter com.android.nfc_extras,$(PRODUCT_PACKAGES)),)\n"
                           "PRODUCT_PACKAGES += com.android.nfc_extras\n"
                           "endif\n")
    return result

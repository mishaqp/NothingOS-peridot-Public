"""Recognize two init import selectors without executing init or expanding arbitrary properties."""
from collections import deque
import re
import struct

MEDIA = "ro.mediaserver.64b.enable"
ZYGOTE = "ro.zygote"
VALUES = {MEDIA: {"true", "false"}, ZYGOTE: {"zygote32", "zygote64", "zygote32_64", "zygote64_32"}}
MEDIA_IMPORT = re.compile(r"/system/etc/init/hw/mediaserver\.64bit_\$\{ro\.mediaserver\.64b\.enable(?::-(true|false))?\}\.rc")
ZYGOTE_IMPORT = "/system/etc/init/hw/init.${ro.zygote}.rc"
MEDIA_SOURCE = "/system/etc/init/mediaserver_dynamic.rc"
ZYGOTE_SOURCE = "/system/etc/init/hw/init.rc"
MEDIA_EXEC = {"false": "/system/bin/mediaserver32", "true": "/system/bin/mediaserver64"}
TEST_IMPORTS = {
    "system": (ZYGOTE_SOURCE, "/system/etc/init/hw/init.boringssl.${ro.zygote}.rc"),
    "vendor": ("/vendor/etc/init/boringssl_self_test.rc", "/vendor/etc/boringssl_self_test.${ro.zygote}.rc"),
}


def properties(reader, part, root, *, allowed=VALUES):
    """Retain only allowlisted selector values. Reject ambiguity rather than infer runtime priority."""
    values = {key: [] for key in allowed}
    files = set()
    complete = True
    paths = deque(["/build.prop", "/etc/build.prop", "/default.prop"])
    variants = set()
    while paths:
        path = paths.popleft()
        raw = reader.read(root + path)
        if not raw:
            if path.startswith("/etc/odm_"):
                complete = False
            continue
        files.add(path)
        for line in raw.decode(errors="replace").splitlines():
            action = line.partition("#")[0].split()
            if action[:1] == ["import"]:
                # Check all three peridot HWC variants. Never expand a filesystem path from a property.
                if (part != "odm" or path != "/etc/build.prop" or
                        action != ["import", "/odm/etc/odm_${ro.boot.hwc}.prop"] or variants):
                    complete = False
                    continue
                variants = {name for name in reader.list(root + "/etc") or []
                            if name.startswith("odm_") and name.endswith(".prop")}
                if variants != {"odm_CN.prop", "odm_GL.prop", "odm_IN.prop"}:
                    complete = False
                    continue
                paths.extend("/etc/" + name for name in sorted(variants))
            key, _, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if key in allowed:
                values[key].append(value if value in allowed[key] else "unknown")
    canonical = "/build.prop" if part in ("system", "vendor") else "/etc/build.prop"
    return {"build_prop_read": canonical in files, "imports_checked": complete,
            "values": values, "imports": []}


def import_selector(info, source, target):
    if source == MEDIA_SOURCE and (match := MEDIA_IMPORT.fullmatch(target)):
        info["imports"].append([MEDIA, match[1]])
    elif source == ZYGOTE_SOURCE and target == ZYGOTE_IMPORT:
        info["imports"].append([ZYGOTE, None])
    elif (source, target) in TEST_IMPORTS.values():
        info["self_test_import"] = True
    elif "mediaserver.64bit_" in target:
        info["imports_checked"] = False


def self_tests(reader, part, root):
    """Track only exec_start names in the zygote64 self-test branch."""
    location = TEST_IMPORTS[part][1].replace("${ro.zygote}", "zygote64")
    data = reader.read(root + location.removeprefix("/"+part)) or b""
    return sorted(set(re.findall(r"^\s*exec_start\s+(boringssl_self_test(?:_apex)?(?:32|64)(?:_vendor)?)\b",
                                 data.decode(errors="replace"), re.M)))


def media_inputs(reader, root):
    """Validate the actual AArch64 executable header and exact boolean property declaration."""
    binary = reader.read(root + "/bin/mediaserver64") or b""
    context = reader.read(root + "/etc/selinux/plat_property_contexts") or b""
    declarations = [line.split(b"#", 1)[0].split() for line in context.splitlines()
                    if line.split()[:1] == [MEDIA.encode()]]
    return {
        "elf64_arm": (len(binary) >= 64 and binary[:7] == b"\x7fELF\x02\x01\x01"
                      and struct.unpack_from("<HH", binary, 16) in ((2, 183), (3, 183))),
        "exact_bool": len(declarations) == 1 and len(declarations[0]) == 4
                      and declarations[0][2:] == [b"exact", b"bool"],
    }


def choices(parts):
    """Describe the selected rc branch under visible static inputs, never assert runtime startup."""
    system = parts["system"]
    info = system.get("selectors", {})
    results = {}
    for key, name in ((MEDIA, "media"), (ZYGOTE, "zygote")):
        imports = [default for prop, default in info.get("imports", []) if prop == key]
        if not imports:
            continue
        values = {item for part in parts.values()
                  for item in part.get("selectors", {}).get("values", {}).get(key, [])}
        data = results[name] = {"origin": "unresolved"}
        if (len(imports) != 1 or len(values) > 1
                or any(not part.get("selectors", {}).get("imports_checked", True) for part in parts.values())):
            continue
        selected = next(iter(values), imports[0])
        if selected not in VALUES[key]:
            continue
        source = ("mediaserver.64bit_" + selected if key == MEDIA else "init." + selected) + ".rc"
        filename = "/system/etc/init/hw/" + source
        entries = [item for item in system["services"]
                   if item["name"] == name and item["rc_path"] == filename]
        data.update(origin="property" if values else "fallback", selected=selected,
                    single_declaration=len(entries) == 1)
        if len(entries) == 1:
            executable = entries[0]["executable"]
            listed = executable in system["files"]
            if key == MEDIA:
                data["expected_path"] = executable == MEDIA_EXEC[selected]
            data["executable_listed"] = listed
        if key == ZYGOTE and selected == "zygote64":
            data["self_tests"] = {part: report["self_tests"] for part, report in parts.items()
                                  if "self_tests" in report}
    return results


def media_override(base, donor):
    """Propose one private build property only when the exact registered donor would select a gap."""
    from tools.nothing_ota import FRAMEWORK_HASHES

    if ({part: info.get("verified_sha256") for part, info in donor.items()} != FRAMEWORK_HASHES or
            base.get("vendor", {}).get("props", {}).get("ro.product.vendor.device") != "peridot"):
        return {}
    mixed = {**donor, "vendor": base["vendor"], "odm": base.get("odm", {})}
    parts = {part: report.get("init", {}) for part, report in mixed.items()}
    for part, report in parts.items():
        selectors = report.get("selectors", {})
        if (report.get("unreadable") != 0 or not selectors.get("build_prop_read") or
                not selectors.get("imports_checked") or selectors.get("values", {}).get(MEDIA) != [] or
                MEDIA in mixed[part].get("props", {})):
            return {}
    system = parts["system"]
    if system.get("media_inputs") != {"elf64_arm": True, "exact_bool": True}:
        return {}
    definitions = [(part, item) for part, report in parts.items()
                   for item in report["services"] if item["name"] == "media"]
    if (len(definitions) != 2 or "main" not in system["class_starts"]
            or any(part != "system" or s["disabled"] or s["override"] or s["classes"] != ["main"]
                   for part, s in definitions)):
        return {}
    before = choices(parts)
    if (before.get("zygote", {}).get("selected") != "zygote64" or
            not before["zygote"].get("executable_listed") or
            before.get("media") != {"origin": "fallback", "selected": "false", "single_declaration": True,
                                    "expected_path": True, "executable_listed": False}):
        return {}
    # Replay the same import against a fresh view. Never change the scanned facts.
    selectors = system["selectors"]
    staged = {**selectors, "values": {**selectors["values"], MEDIA: ["true"]}}
    after = choices({**parts, "system": {**system, "selectors": staged}})
    if after.get("media") != {"origin": "property", "selected": "true", "single_declaration": True,
                              "expected_path": True, "executable_listed": True}:
        return {}
    return {MEDIA: "true"}

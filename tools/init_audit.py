"""Static init dependency comparison. No rc commands or extracted programs run."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import shlex

from tools import init_pair
from tools.interface_research import Reader, SAFE
from tools.java_providers import aliases, link_matches
from tools.policy_preflight import FRAMEWORK, HARDWARE

PARTITIONS = FRAMEWORK + HARDWARE
DIRECTORIES = ("etc/init", "etc/init/hw", "etc/seccomp_policy", "etc/seccomp",
               "bin", "bin/hw", "bin/bootstrap", "xbin")
CORE = {"apexd", "servicemanager", "hwservicemanager", "vndservicemanager",
        "zygote", "zygote_secondary", "surfaceflinger", "netd", "vold", "keystore2"}
COMMANDS = {"start", "restart", "stop", "enable", "exec_start"}
INTERFACE = re.compile(r"[A-Za-z0-9_.@:-]+/[A-Za-z0-9_.@+-]+(?:/[A-Za-z0-9_.@+-]+)?\Z")


def reference(result, kind, value):
    if kind == "service":
        valid = SAFE.fullmatch(value)
    elif kind == "interface":
        valid = INTERFACE.fullmatch(value)
    else:
        components = value.split("/")
        valid = (value.startswith("/") and len(components) >= 3 and components[1] in PARTITIONS
                 and all(SAFE.fullmatch(p) and p not in (".", "..") for p in components[2:]))
    if valid:
        result["refs"].append([kind, value])
    else:
        result["unresolved"] += 1


def parse_rc(raw, result, source=None):
    current = None
    guarded = False
    for line in raw.decode(errors="replace").replace("\\\n", " ").splitlines():
        try:
            words = shlex.split(line, comments=True)
        except ValueError:
            result["unresolved"] += 1
            continue
        if not words:
            continue
        command, *args = words
        if command in ("on", "import", "service"):
            current = None
            guarded = command == "on" and any(word.startswith("property:") for word in args)
        if command == "import" and args:
            reference(result, "import", args[0])
            if source and len(args) == 1:
                init_pair.import_selector(result["selectors"], source, args[0])
        if command == "service" and len(args) >= 2:
            if not SAFE.fullmatch(args[0]):
                result["unresolved"] += 1
                continue
            current = {"name": args[0], "executable": args[1], "interfaces": [],
                       "override": False, "critical": args[0] in CORE, "failure_actions": [],
                       "classes": ["default"], "disabled": False}
            result["services"].append(current)
            reference(result, "executable", args[1])
        if current:
            if command in ("critical", "reboot_on_failure"):
                current["critical"] = True
                current["failure_actions"].append(command)
            if command in ("override", "disabled"):
                current[command] = True
            if command == "class" and args:
                current["classes"] = [c for c in args if SAFE.fullmatch(c)]
            if command == "interface" and len(args) == 2:
                key = "/".join(args)
                if INTERFACE.fullmatch(key):
                    current["interfaces"].append(key)
                else:
                    result["unresolved"] += 1
        onrestart = command == "onrestart"
        if onrestart and args:
            command, *args = args
        if command == "setprop" and args and args[0] in init_pair.VALUES and source:
            result["selectors"]["imports_checked"] = False
        if command == "setprop" and args and args[0].startswith("ctl."):
            command, args = args[0][4:], args[1:]
        if command in ("start", "restart", "exec_start") and args and SAFE.fullmatch(args[0]):
            if onrestart:
                result["restart_actions"].append(args[0])
            else:
                result["starts"].append(args[0])
                if guarded:
                    result["guarded_starts"].append(args[0])
                else:
                    result["event_starts"].append(args[0])
        if command == "class_start" and not onrestart and args and SAFE.fullmatch(args[0]):
            result["class_starts"].append(args[0])
        if command in COMMANDS and args:
            reference(result, "service", args[0])
        if command in ("interface_start", "interface_restart", "interface_stop") and args:
            reference(result, "interface", args[0])
            if not onrestart and command != "interface_stop" and INTERFACE.fullmatch(args[0]):
                result["interface_starts"].append(args[0])
        for arg in args:
            path = arg.split("=", 1)[-1]
            if "/seccomp" in path and path.endswith(".policy"):
                reference(result, "seccomp", path)


def scan(image: Path, part: str) -> dict:
    if part not in PARTITIONS:
        raise ValueError("unexpected init partition")
    reader = Reader(image)
    result = {"services": [], "refs": [], "starts": [], "interface_starts": [], "class_starts": [],
              "aliases": {}, "restart_actions": [], "guarded_starts": [], "event_starts": [],
              "unresolved": 0, "files": [],
              "scripts": 0, "unreadable": 0, "listed": []}
    # System-as-root aliases must never turn one declaration into a duplicate.
    roots = ("/system", "") if part == "system" else ("", "/"+part)
    for directory in DIRECTORIES:
        relative = "/"+directory
        for root in roots:
            names = reader.list(root+relative)
            if names is not None:
                break
        if names is None:
            continue
        if directory.startswith("etc/init") and "selectors" not in result:
            result["selectors"] = init_pair.properties(reader, part, root)
            if part == "system":
                result["media_inputs"] = init_pair.media_inputs(reader, root)
                if getattr(reader, "format", None):
                    result["aliases"] = aliases(reader, root)
                    if link_matches(reader, root+"/vendor", "/vendor"):
                        result["aliases"]["/system/vendor"] = "/vendor"
            if part == "vendor" and getattr(reader, "format", None) and link_matches(reader, root+"/odm", "/odm"):
                result["aliases"]["/vendor/odm"] = "/odm"
        result["listed"].append("/"+part+relative)
        for name in names:
            if not SAFE.fullmatch(name) or name in (".", ".."):
                continue
            path = relative+"/"+name
            result["files"].append("/"+part+path)
            is_rc = directory.startswith("etc/init") and name.endswith(".rc")
            is_policy = directory.startswith("etc/seccomp") and name.endswith(".policy")
            if not (is_rc or is_policy):
                continue
            raw = reader.read(root+path)
            if not raw:
                result["unreadable"] += 1
            elif is_rc:
                first = len(result["services"])
                parse_rc(raw, result, "/"+part+path)
                for item in result["services"][first:]:
                    item["source"] = name
                    item["rc_path"] = "/"+part+path
                result["scripts"] += 1
            else:
                for target in re.findall(rb"^\s*@include\s+(\S+)", raw, re.M):
                    reference(result, "seccomp", target.decode(errors="replace"))
    if part in init_pair.TEST_IMPORTS and result.get("selectors", {}).get("self_test_import"):
        root = next(r for r in roots if reader.list(r+"/etc/init") is not None)
        result["self_tests"] = init_pair.self_tests(reader, part, root)
    result["refs"] = [list(r) for r in sorted(set(map(tuple, result["refs"])))]
    return result


def inventory(parts):
    services = defaultdict(list)
    interfaces = defaultdict(set)
    files = set()
    refs = set()
    for part, report in parts.items():
        files.update(report["files"])
        files.update(report["listed"])
        refs.update((part, kind, key) for kind, key in report["refs"])
        for item in report["services"]:
            services[item["name"]].append((part, item))
            for key in item["interfaces"]:
                interfaces[key].add(part)
    # Only mount links proven by filesystem metadata and literal target. Check
    # /vendor/odm first in case a reference traverses /system/vendor as well.
    if parts["vendor"].get("aliases", {}).get("/vendor/odm") == "/odm":
        files.update({"/vendor"+path for path in files if path.startswith("/odm/")})
    links = parts["system"].get("aliases", {})
    for part in ("system_ext", "product", "vendor"):
        if links.get("/system/"+part) == "/"+part:
            files.update({"/system"+path for path in files if path.startswith("/"+part+"/")})
    return services, interfaces, files, refs


def compare(base: dict, donor: dict) -> dict:
    if set(base) != set(PARTITIONS) or set(donor) != set(FRAMEWORK):
        raise ValueError("init comparison requires peridot hardware and both frameworks")
    mixed = {**base, **donor}
    before = inventory(base)
    after = inventory(mixed)
    services, interfaces, _, refs = after

    def available(view, kind, key):
        return key in view[0 if kind == "service" else 1 if kind == "interface" else 2]

    counts = Counter()
    examples = defaultdict(set)
    for part, kind, key in sorted(refs):
        if available(after, kind, key):
            counts[kind+"_seen"] += 1
            if part in FRAMEWORK and kind == "service" and any(p in HARDWARE for p, _ in services[key]):
                counts["framework_to_hardware_service"] += 1
            if part in FRAMEWORK and kind == "interface" and interfaces[key].intersection(HARDWARE):
                counts["framework_to_hardware_interface"] += 1
            continue
        if available(before, kind, key):
            label = "hardware_lost_" if part in HARDWARE else "framework_lost_"
        elif (part, kind, key) not in before[3]:
            label = "new_unseen_"
        else:
            label = "shared_unseen_"
        counts[label+kind] += 1
        if label != "shared_unseen_":
            examples[label+kind].add(key)

    def critical(view):
        return {name for name, entries in view[0].items() if any(item["critical"] for _, item in entries)}

    def duplicates(view):
        return {name for name, entries in view[0].items() if len(entries) > 1}

    def unavailable(view, scope, critical_only=False):
        result = set()
        for name, entries in view[0].items():
            for part, item in entries:
                if part in scope and (not critical_only or item["critical"]):
                    if item["executable"] not in view[2]:
                        result.add(name)
        return result

    hardware = {name for name, entries in services.items() if any(p in HARDWARE for p, _ in entries)}
    # Compare explicit and class triggers. Lazy activation and property conditions
    # are not inferred from declarations alone.
    def start_targets(parts):
        commands = {name for report in parts.values() for name in report["starts"]}
        classes = {name for report in parts.values() for name in report["class_starts"]}
        by_interface = {key for report in parts.values() for key in report["interface_starts"]}
        return commands | {item["name"] for report in parts.values() for item in report["services"]
                           if by_interface.intersection(item["interfaces"]) or
                           (not item["disabled"] and classes.intersection(item["classes"]))}

    triggered = start_targets(mixed)
    before_triggers = start_targets(base)
    examples["hardware_trigger_lost"] = (hardware & before_triggers) - triggered
    examples["critical_trigger_lost"] = (critical(before) & before_triggers) - triggered
    guarded = {name for report in mixed.values() for name in report.get("guarded_starts", [])}
    event = {name for report in mixed.values() for name in report.get("event_starts", [])}
    onrestart = {name for report in mixed.values() for name in report.get("restart_actions", [])}
    examples["hardware_restart_only"] = hardware & (onrestart - triggered)
    examples["conditional_missing_binary"] = (guarded - event) & unavailable(after, PARTITIONS)
    counts["hardware_with_start_trigger"] = len(hardware & triggered)
    counts["hardware_services"] = len(hardware)
    counts["hardware_binary_seen"] = len(hardware - unavailable(after, HARDWARE))
    counts["hardware_interfaces"] = sum(bool(owners.intersection(HARDWARE)) for owners in interfaces.values())
    counts["duplicates"] = len(duplicates(after))
    counts["rc_read"] = sum(r["scripts"] for r in mixed.values())
    counts["unresolved_refs"] = sum(r["unresolved"] for r in mixed.values())
    counts["unreadable_inputs"] = sum(r["unreadable"] for r in mixed.values())
    examples["critical_lost"] = critical(before) - services.keys()
    def actions(view, name):
        return {action for _, item in view[0][name] for action in item["failure_actions"]}
    examples["critical_flag_removed"] = {name for name in critical(before) & services.keys()
                                         if actions(before, name) - actions(after, name)}
    examples["critical_executable_unseen"] = (unavailable(after, PARTITIONS, True)
                                               - unavailable(before, PARTITIONS, True))
    examples["hardware_binary_lost"] = unavailable(after, HARDWARE) - unavailable(before, HARDWARE)
    for name in duplicates(after):
        if services[name] != before[0].get(name):
            override = any(item["override"] for _, item in services[name])
            examples["override_review" if override else "duplicate_review"].add(name)
    for label in ("critical_lost", "critical_flag_removed", "critical_executable_unseen", "hardware_binary_lost",
                  "override_review", "duplicate_review", "hardware_trigger_lost", "critical_trigger_lost",
                  "hardware_restart_only", "conditional_missing_binary"):
        counts[label] = len(examples[label])
    # Restrict notices to identifiers, never include rc text, arguments, or paths.
    summary = {"counts": dict(counts), "selectors": init_pair.choices(mixed),
               "runtime_verified": False, "flash_allowed": False}
    print("::notice title=Init static comparison::" + json.dumps(summary, sort_keys=True))
    identifiers = {}
    for label, keys in sorted(examples.items()):
        if keys:
            names = {key.rsplit("/", 1)[-1] for key in keys}
            identifiers[label] = [name[:70] for name in sorted(names) if SAFE.fullmatch(name)][:8]
    for name in sorted(examples["duplicate_review"])[:5]:
        identifiers["definitions_"+name] = [[part, item["source"], Path(item["executable"]).name]
                                             for part, item in services[name][:5]
                                             if SAFE.fullmatch(Path(item["executable"]).name)]
    if identifiers:
        print("::notice title=Init review identifiers::" + json.dumps(identifiers))
    return summary

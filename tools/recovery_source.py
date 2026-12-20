"""Read-only pre-build source checks for a peridot OTA recovery. No code from the tree runs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import xml.etree.ElementTree as ET

# Exact Android 17 references. Pin source contents as well as a locked manifest
# revision, since local modifications do not change the manifest commit.
EXTENSIONS = {".cpp", ".cc", ".c", ".h", ".hpp", ".bp", ".mk", ".rc", ".py", ".aidl",
              ".rs", ".inc", ".xml", ".sh", ".proto"}
PINS = {
    "bootable/recovery": {
        "e22a98009c3411d2abb521998a75b09aeb223ba1": (
            "c020541c419a7604adcaa60918192e5703fa47bccf7a1d7f6fbf77636986c3c1", ()),
        "080f671785c84ae1ac38797fe1fa7364d158fab4": (
            "c54f43e67f166becc2da49ecd27b4a26368e79a28800527febc76ea8882935f1",
            ("pre_qpr2_recovery_baseline",)),
        "c1ccd0b4a17557f97ed864b96f160674609c1c54": (
            "5abd8090ccdb4d98915d66df923db5718f3e5b12eb309c03b7b5b050f525b562",
            ("conditional_recovery_approval_path",)),
    },
    "system/update_engine": {
        "84e8caedd50d942d657fcf1a94285a40d0461df6": (
            "99e1554d09e5b04bffc3050c39a0e8383f4938059bcf42a42d14761b67784801", ()),
        "4591637f51644f5429f9e2fe589ab22b92f61842": (
            "2ac22216081b890d7fb1ec17e89472e3c6e252a6b3a73adc123eb6773ac30c9b",
            ("pre_qpr2_engine_baseline",)),
        "b12fb307bb2f96c06370d143e38c3630f14044e0": (
            "6f7ecaddc76eb71b13aff9258ae0bc6a4ea076b2ed1308022f1f29c0994a7040",
            ("incomplete_recovery_payload_checks",)),
        "ae2176902e6052345baaba4d123b8d7a7122e552": (
            "5d0d1bb76f0fcdf033a00d8322ca610c97a6a157c6f05f91dcbb104b85c23c6d",
            ("incomplete_recovery_payload_checks", "payload_verifier_disabled", "downgrade_policy_disabled")),
    },
    "system/fs/fs_mgr": {
        "82b935c429852ae74506089ce83c32ccaa2ad57f": (
            "6cbafbd0677bd5cd82d32eaeef0eb2cb299d11a0516ea4114b985fa4806eeb58", ()),
    },
    "external/avb": {
        "d0168f0691745c7e74c1c2ac6d644feb2f23a63c": (
            "ee8456919443f24da41e8daf51412a6acd70659c62ed6acba9853c475af1b08a", ()),
        "082dd18c0797ce5cca71e045bec3dd509d1c819a": (
            "9075db3cf78e14e62340c650f28f98bbda551032fcece23970d019379fa1c6f6",
            ("missing_avb_chain_fix",)),
        "ba2dec4b035b0a3b61c5f8f8a74d86bcd450b1ee": (
            "fa0179d61dba7891115e9f4559d7eaf58ff00321e356abdfe19aaa07ce97da29",
            ("missing_avb_chain_fix", "missing_avb_allocation_error_fix")),
        "01ecfc9c3df4fbe3e785185742f3313252e70a18": (
            "d81c7d19da3e2973c8a33003e167951c6e9a0458de21e3678f5b65b541dc6115",
            ("missing_avb_chain_fix",)),
    },
}

# Whole project digests after applying only tools.recovery_snapshots to the
# reviewed base. No other changes to the measured files are accepted.
GUARDED = {
    ("system/update_engine", "84e8caedd50d942d657fcf1a94285a40d0461df6"):
        "a4656af3b14e25a8d5ea04cf0c90eed5cbd635b892cf758049bfb9cbeda6976a",
    ("system/fs/fs_mgr", "82b935c429852ae74506089ce83c32ccaa2ad57f"):
        "fc2e658f6f62de4c647932ffc7b33660846f0dce04ad75736705a3e3b6009074",
}


def _read(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 4*1024**2:
        raise ValueError("unreadable source input")
    return path.read_bytes()


def _direct(root, path):
    current = root
    for item in Path(path).parts:
        current = current/item
        if current.is_symlink():
            raise ValueError("unexpected project symlink")
    return current


def fingerprint(directory):
    """Frame sorted mode, relative name and content hash. Never dereference tree links."""
    files = {}

    def walk(folder, depth):
        if depth > 24:
            raise ValueError("excessive source tree depth")
        for path in folder.iterdir():
            if path.name == ".git":
                continue
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                walk(path, depth+1)
            elif path.suffix in EXTENSIONS:
                if stat.S_ISLNK(mode):
                    data = os.fsencode(os.readlink(path))
                    kind = b"120000"
                else:
                    data = _read(path)
                    kind = b"100755" if mode & stat.S_IXUSR else b"100644"
                files[os.fsencode(path.relative_to(directory))] = (kind, hashlib.sha256(data).digest())
                if len(files) > 4096:
                    raise ValueError("unexpected source tree size")

    walk(directory, 0)
    digest = hashlib.sha256()
    for path, (kind, value) in sorted(files.items()):
        digest.update(kind+b"\0"+path+b"\0"+value)
    return digest.hexdigest(), len(files)


def locked_projects(data):
    if b"<!" in data.replace(b"<!--", b"") or b"\0" in data:
        raise ValueError("unsupported manifest syntax")
    root = ET.fromstring(data)
    if root.tag != "manifest":
        raise ValueError("invalid root")
    if any(item.tag in ("include", "extend-project", "remove-project", "submanifest")
           for item in root.iter()):
        raise ValueError("flattened manifest required")
    result = {}
    for item in root.iter("project"):
        path = item.get("path", item.get("name", ""))
        if path not in PINS:
            continue
        if path in result or item not in root:
            raise ValueError("ambiguous recovery source project")
        result[path] = item.get("revision")
    return result


def board_issues(raw):
    """Detect direct BoardConfig choices. Make expansion and target-files need separate checks."""
    issues = set()
    enabled = []
    for line in raw.decode().replace("\\\n", " ").splitlines():
        content = line.partition("#")[0].strip()
        match = re.fullmatch(r"(BOARD_AVB_\w+)\s*[:+?]?=\s*(.*)", content)
        if not match:
            continue
        key, value = match.groups()
        if key == "BOARD_AVB_ENABLE":
            enabled.append(value)
        if key.endswith("_KEY_PATH") and re.search(r"test(?:key|/data)|devkey", value, re.I):
            issues.add("board_test_key_path")
        if key.endswith("_ARGS"):
            if re.search(r"--(?:disable|set_hashtree_disabled_flag|do_not_use_ab)", value):
                issues.add("board_unsafe_avb_argument")
            if "--flags" in value and not re.fullmatch(r"--flags(?:=|\s+)0", value):
                issues.add("board_unreviewed_avb_flags")
    if enabled != ["true"]:
        issues.add("board_avb_enable_unconfirmed")
    return issues


def inspect(root, lock):
    issues = set()
    projects = {}
    try:
        revisions = locked_projects(_read(Path(lock)))
    except (OSError, ValueError, ET.ParseError, LookupError):
        revisions = {}
        issues.add("invalid_locked_manifest")
    for project, pins in PINS.items():
        revision = revisions.get(project)
        if revision not in pins:
            issues.add("unreviewed_revision_"+project)
            continue
        expected, blocked = pins[revision]
        issues.update(blocked)
        try:
            actual, count = fingerprint(_direct(Path(root), project))
        except (ValueError, OSError):
            issues.add("unreadable_"+project)
            continue
        guarded = GUARDED.get((project, revision))
        target = guarded or expected
        projects[project] = {"revision": revision, "source_files": count, "matches_pin": target == actual}
        if guarded and actual == expected:
            issues.add("unprotected_snapshot_fallback_"+project)
        elif actual != target:
            issues.add("source_digest_mismatch_"+project)
    try:
        board = _direct(Path(root), "device/xiaomi/peridot/BoardConfig.mk")
        issues.update(board_issues(_read(board)))
    except (OSError, ValueError):
        issues.add("unreadable_peridot_board")
    return {"projects": projects, "blocking_findings": sorted(issues), "source_check_passed": not issues,
            "expanded_make_verified": False, "runtime_verified": False,
            "snapshot_space_verified": False, "flash_allowed": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("manifest", type=Path, help="Flattened, revision-locked repo manifest XML")
    args = parser.parse_args()
    result = inspect(args.checkout, args.manifest)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["source_check_passed"] else 1)

"""Prepare pinned TE replacements for a private peridot user source build."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from tools.policy_sources import PUBLIC

ROOT = Path(__file__).resolve().parents[1]
PROJECTS = {
    "platform": ("crdroidandroid/android_system_sepolicy",
                 "7b39d96034a43483e677206a40eb39ce774cb27b", "system/sepolicy"),
    "device": ("crdroidandroid/android_device_crdroid_sepolicy",
               "b5b91f8e77e99a310109a630b40153eeb35083d7", "device/lineage/sepolicy"),
    "qssi": ("LineageOS/android_device_qcom_sepolicy",
             "a8385f33b31aac5ba7f001413f4d67c7c9bf632e", "device/qcom/sepolicy"),
    "vendor": ("LineageOS/android_device_qcom_sepolicy_vndr",
               "3d37d21988dcc27bacefc37bb469b628d5790322", "device/qcom/sepolicy_vndr/sm8650"),
}
# The path, full file hash and expected domain must all agree. Recovery-only
# and historical API files are intentionally outside the normal-boot scope.
SOURCES = (
    ("platform", "private/su.te", "su",
     "cfeeaa3cc87b3fb8df82a958aa0984ce3adbf1922c39932235a43906afdc005e"),
    ("device", "common/private/backuptool.te", "backuptool",
     "6ca72b5bf144227a2fd7088013ca34fb4369f51148f2e22a584186b2854a4133"),
    ("qssi", "generic/private/qti-testscripts.te", "qti-testscripts",
     "368f324c923e6c6b5922cfe7b8594d087d387172ed235dd4a73a592417a94a3a"),
    ("vendor", "generic/vendor/test/pdt_app.te", "vendor_pdt_app",
     "831fbf6cd45b9e52285bbcf54eaf69e7bd0357d3d9446b9be420e3e6aaf458c8"),
    ("vendor", "generic/vendor/test/vendor-qti-testscripts.te", "vendor-qti-testscripts",
     "74fafb14bfa39af6b7fa326e9aa633f1741864ca43e3f6f25c9db24c72cb3050"),
    ("vendor", "qva/vendor/test/aoncameraservice_app.te", "aoncameraservice_app",
     "b0593cfd2446db1c5931c18d6f72d66cd607b9c5da2e4a7797ef0f1b38f02b8d"),
    ("vendor", "qva/vendor/test/hal_debugutils_default.te", "vendor_hal_debugutils_default",
     "a0ef374bd8a4e6c504a31413f5eb526d8d7f1c1677283b3dd2f673719e3d8e08"),
    ("vendor", "qva/vendor/test/vendor_cta_app.te", "vendor_cta_app",
     "5a184ddf2dc529a2261ddb9a4f724c90cb4562028f478d03bfbe1777c93787dd"),
    ("vendor", "qva/vendor/test/vendor_logkit_app.te", "vendor_logkit_app",
     "b6e313423e550630650c993b39b8b9a0d11f9d2327e8e087fac1480104742e49"),
)
DECL = re.compile(rb"^[ \t]*permissive[ \t]+([a-zA-Z_][\w.-]*);[ \t]*$", re.M)


def fetch_sources(cache):
    if cache.exists() and any(cache.iterdir()):
        raise ValueError("fetch needs a fresh repository cache")
    cache.mkdir(mode=0o700, exist_ok=True)
    for slug, revision, _ in PROJECTS.values():
        repo = cache / Path(slug).name
        subprocess.run(["git", "init", "--quiet", repo], check=True)
        subprocess.run(["git", "-C", repo, "fetch", "--quiet", "--depth=1", "--no-tags",
                        "https://github.com/" + slug + ".git", revision], check=True, timeout=300)


def read(cache, project, name, digest):
    slug, revision, _ = PROJECTS[project]
    repo = cache / Path(slug).name
    git = ["git", "--no-replace-objects", "-C", repo]
    entry = subprocess.check_output(git + ["ls-tree", revision, "--", name])
    if not entry.startswith(b"100644 blob ") or not entry.endswith(b"\t" + name.encode() + b"\n"):
        raise ValueError("expected tracked regular file")
    data = subprocess.check_output(git + ["cat-file", "blob", revision + ":" + name])
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("unexpected source digest")
    return data


def tighten(data, domain):
    if DECL.findall(data) != [domain.encode()]:
        raise ValueError("expected exactly one reviewed declaration")
    return DECL.sub(b"", data)


def expand(command, data):
    # Only content-pinned Make and M4 inputs reach this isolated host probe.
    with tempfile.TemporaryDirectory() as work:
        return subprocess.check_output(command, input=data, timeout=30, cwd=work,
                                       env={"PATH": os.environ["PATH"], "LC_ALL": "C"},
                                       stderr=subprocess.DEVNULL)


def probe(cache, changes):
    macros = read(cache, "platform", "public/te_macros",
                  "9825ba9b9bd742070683f21ad636e930ec24c73e3ec9dcb22b85e2dcb9b0367d")
    vendor = read(cache, "vendor", "SEPolicy.mk",
                  "c20448b66ade5069428a6bc8c8efcd0801fb9033a3d9a95a875cb373e081c7c5")
    device = read(cache, "device", "common/sepolicy.mk",
                  "83c07e591f3394943144cebdcff286e735da8ebef92fdd84fd29d563e366539e")
    # Inspect the directory selection in both makefiles without building any target.
    makefile = b"\n".join((vendor, device, b"$(info $(BOARD_VENDOR_SEPOLICY_DIRS) $(SYSTEM_EXT_PRIVATE_SEPOLICY_DIRS))",
                           b"all:;\n"))
    result = {}
    for variant in ("user", "userdebug", "eng"):
        selected = expand(["make", "-rRs", "-f", "-", "TARGET_BOARD_PLATFORM=pineapple",
                           "TARGET_BUILD_VARIANT=" + variant], makefile).decode().split()
        groups = [[], []]
        for path, pair in changes.items():
            if not path.startswith("system/") and str(Path(path).parent) not in selected:
                continue
            for group, content in zip(groups, pair):
                group.append(content)
        m4 = ["m4", "--fatal-warnings", "-Dtarget_build_variant=" + variant, "-Dtarget_recovery=false"]
        before, after = [expand(m4, b"\n".join([macros, *group])) for group in groups]
        found = [n.decode() for n in DECL.findall(before)]
        expected = PUBLIC["system"] if variant == "user" else set().union(*PUBLIC.values())
        if (len(groups[0]) != (3 if variant == "user" else 9) or Counter(found) != Counter(expected)
                or DECL.findall(after) or DECL.sub(b"", before) != after):
            raise ValueError("unexpected policy expansion or unrelated change")
        result[variant] = {"files": len(groups[0]), "before": len(found), "after": 0}
    return result


def stage(cache, output, variant, fetch=False):
    if variant != "user" or os.environ.get("TARGET_BUILD_VARIANT", "user") != "user":
        raise ValueError("only a user build can be staged")
    if (output.exists() or output.is_symlink() or output.resolve().is_relative_to(ROOT)
            or output.resolve().is_relative_to(cache.resolve()) or cache.resolve().is_relative_to(ROOT)
            or cache.resolve().is_relative_to(output.resolve())):
        raise ValueError("use separate private directories outside the checkout")
    if fetch:
        fetch_sources(cache)
    changes = {}
    for project, name, domain, digest in SOURCES:
        source = read(cache, project, name, digest)
        path = PROJECTS[project][2] + "/" + name
        changes[path] = source, tighten(source, domain)
    variants = probe(cache, changes)
    hashes = {}
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        tree = Path(work) / "tree"
        tree.mkdir(mode=0o700)
        for name, (_, content) in changes.items():
            dest = tree / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
            if dest.read_bytes() != content:
                raise ValueError("read-back failed")
            hashes[name] = hashlib.sha256(content).hexdigest()
        tree.rename(output)
    return {"build_variant": variant, "variant_probes": variants, "files_sha256": hashes,
            "compiled": False, "runtime_verified": False, "flash_allowed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repos", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--variant", choices=["user"], required=True)
    parser.add_argument("--fetch", action="store_true", help="fetch the pinned Git commits into a fresh cache")
    args = parser.parse_args()
    print(json.dumps(stage(args.repos, args.output, args.variant, args.fetch), sort_keys=True))


if __name__ == "__main__":
    main()

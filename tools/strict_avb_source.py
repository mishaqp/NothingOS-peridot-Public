"""Stage pinned peridot BoardConfig AVB changes privately. No key material or images."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
DEST = Path("device/xiaomi/peridot/BoardConfig.mk")
COMMON = "6c95f4e94d94985e6301cde9ee4f29924f2a8fb8039c2466290a78c83f34398c"
PINS = {
    "crdroid": ("crdroidandroid/android_device_xiaomi_peridot",
                "c3000231e21c0a8da00cd08a8583fa3d9617baf6", COMMON),
    "lineage": ("LineageOS/android_device_xiaomi_peridot",
                "d06df5534d003efc0d8a98fe030ae509c685eac5", COMMON),
    "pixelos": ("PixelOS-Devices/android_device_xiaomi_peridot",
                "82275f0d5880e1cad8aab93eed2373347d17e99b",
                "9f451586735c0b289100d1baa2e6f1a0c70b37bdbd21080ef793d3832f0c3609"),
}
ROLES = {"": "vbmeta", "BOOT_": "boot", "RECOVERY_": "recovery", "VBMETA_SYSTEM_": "vbmeta_system"}
SLOTS = {"BOOT": "3", "RECOVERY": "1", "VBMETA_SYSTEM": "2"}
EXTRA = ("ODM", "PRODUCT", "SYSTEM", "SYSTEM_EXT")
TREES = (*EXTRA, "VENDOR", "VENDOR_DLKM", "SYSTEM_DLKM")
TEST_KEY = "external/avb/test/data/testkey_rsa2048.pem"
FLAGS = "BOARD_AVB_MAKE_VBMETA_IMAGE_ARGS += --flags 3\n"
KEY_DIR = "$(PERIDOT_AVB_KEY_DIR)"
START = "# Verified Boot\n"
END = "# WiFi\n"
MARKER = "# Peridot AVB checks after device includes\n"
# LineageOS/android_build 90d006387398ae6899145e6531a304500cfa0f70, core/Makefile.
CORE_SHA256 = "9eb413b3ac0eea5f111698495c8ea8d9631f76f5e6f5a8fe99647ee17d071be2"
# Android 17.0.0_r1 Linux prebuilts. Run only a private copy with its pinned libraries.
KATI = {
    "bin/ckati": "bbf4cfea5a8a685a45df776c88058478726a1a037f1f7901cc742a530bc111a3",
    "lib64/libc++.so": "613fd08cc473b0a3ebbe51550cf5166c1c7561af7d8562051e10910335cd35f4",
    "lib64/libjemalloc5.so": "5f820b4d829c5b437ce8e2a2dab72c84db340db50c88b0bcfbecf9b6fa3decbd",
}


def read(repo, source, fetch):
    slug, ref, digest = PINS[source]
    if fetch:
        repo.mkdir(mode=0o700, exist_ok=False)
        subprocess.run(["git", "init", "--quiet", repo], check=True)
        subprocess.run(["git", "-C", repo, "fetch", "--quiet", "--depth=1", "--no-tags",
                        "https://github.com/" + slug + ".git", ref], check=True, timeout=300)
    git = ["git", "--no-replace-objects", "-C", repo]
    entry = subprocess.check_output(git + ["ls-tree", ref, "--", DEST.name])
    if not entry.startswith(b"100644 blob ") or not entry.endswith(b"\tBoardConfig.mk\n"):
        raise ValueError("expected tracked regular BoardConfig")
    data = subprocess.check_output(git + ["cat-file", "blob", ref + ":" + DEST.name])
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("unrecognized BoardConfig")
    return data


def guards():
    # Key paths are a build input. No fallback to a key in the checkout.
    output = [MARKER, """ifneq ($(TARGET_BUILD_VARIANT),user)
$(error Peridot requires a user build)
endif
ifeq ($(filter /%,$(PERIDOT_AVB_KEY_DIR)),)
$(error PERIDOT_AVB_KEY_DIR must be an absolute private directory)
endif
ifneq ($(words $(PERIDOT_AVB_KEY_DIR)),1)
$(error Ambiguous AVB key location)
endif
ifneq ($(realpath $(PERIDOT_AVB_KEY_DIR)),$(PERIDOT_AVB_KEY_DIR))
$(error Noncanonical AVB key location)
endif
ifneq ($(filter $(CURDIR) $(CURDIR)/%,$(PERIDOT_AVB_KEY_DIR)),)
$(error Keep signing inputs outside the source checkout)
endif
ifeq ($(filter-out 0,$(PLATFORM_SECURITY_PATCH_TIMESTAMP)),)
$(error Missing platform security patch timestamp)
endif
"""]
    expected = {"BOARD_AVB_ENABLE": "true", "BOARD_AVB_MAKE_VBMETA_IMAGE_ARGS": "",
                "BOARD_AVB_MAKE_VBMETA_SYSTEM_IMAGE_ARGS": "",
                "BOARD_AVB_VBMETA_SYSTEM": "system system_dlkm system_ext product"}
    for prefix, role in ROLES.items():
        path = KEY_DIR + "/" + role + ".pem"
        expected["BOARD_AVB_"+prefix+"KEY_PATH"] = path
        expected["BOARD_AVB_"+prefix+"ALGORITHM"] = "SHA256_RSA2048"
        output.append(f"""ifneq ($(realpath {path}),{path})
$(error Missing or indirect peridot {role} signing input)
endif
ifneq ($(wildcard {path}/.),)
$(error Peridot {role} signing input cannot be a directory)
endif
""")
    for node, slot in SLOTS.items():
        expected[f"BOARD_AVB_{node}_ROLLBACK_INDEX_LOCATION"] = slot
        expected[f"BOARD_AVB_{node}_ROLLBACK_INDEX"] = "$(PLATFORM_SECURITY_PATCH_TIMESTAMP)"
    for part in TREES:
        expected[f"BOARD_AVB_{part}_ADD_HASHTREE_FOOTER_ARGS"] = "--hash_algorithm sha256"
    for variable, value in expected.items():
        output.append(f"ifneq ($(strip $({variable})),{value})\n$(error Unexpected {variable})\nendif\n")
    return "".join(output)


def render(data, source):
    if hashlib.sha256(data).hexdigest() != PINS[source][2]:
        raise ValueError("source changed before transformation")
    original = data.decode()
    head, rest = original.split(START)
    block, tail = rest.split(END)
    if block.count(FLAGS) != 1 or block.count(TEST_KEY) != len(ROLES):
        raise ValueError("unexpected AVB defaults")
    block = block.replace(FLAGS, "")
    for prefix, role in ROLES.items():
        name = "BOARD_AVB_"+prefix+"KEY_PATH := "
        block = block.replace(name+TEST_KEY+"\n", name+KEY_DIR+"/"+role+".pem\n")
    for part in EXTRA:
        block += f"BOARD_AVB_{part}_ADD_HASHTREE_FOOTER_ARGS += --hash_algorithm sha256\n"
    text = head + START + block + "\n" + END + tail + "\n" + guards()
    if TEST_KEY in text or "--flags" in text:
        raise ValueError("AVB defaults retained")
    return text.encode()


def copy_kati(path, directory):
    if not path.is_absolute() or path.parts[-2:] != ("bin", "ckati"):
        raise ValueError("specify an absolute Android 17 bin/ckati path")
    for relative, expected in KATI.items():
        src = path.parent.parent/relative
        if src.is_symlink() or not src.is_file() or src.stat().st_size > 2*1024**2:
            raise ValueError("invalid Android 17 build tool")
        raw = src.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError("unrecognized Android 17 build tool")
        dest = directory/relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
    binary = directory/"bin/ckati"
    binary.chmod(0o700)
    return binary


def core_checks(path, board):
    """Evaluate pinned A/B descriptor rules only, without invoking build recipes."""
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024**2:
        raise ValueError("invalid core/Makefile")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != CORE_SHA256:
        raise ValueError("unrecognized core/Makefile")
    lines = data.decode().splitlines(keepends=True)
    # images-for-partitions, root key, chained partition list, chain and argument rules.
    # Skip system_other and Microdroid recipes. There is no physical image target.
    parts = ("boot", "dtbo", "init_boot", "odm", "product", "recovery", "system", "system_dlkm",
             "system_ext", "vbmeta", "vbmeta_system", "vendor", "vendor_boot", "vendor_dlkm")
    config = board.split("# A/B\n")[1].split("# Architecture\n")[0]
    script = [config, "TARGET_OTA_ALLOW_NON_AB := false\nTARGET_OUT_INTERMEDIATES := out\n",
              "to-upper = $(upper_$(1))\n"]
    for name in parts:
        suffix = "INIT_BOOT_" if name == "init_boot" else name.upper()
        script.append(f"upper_{name} := {name.upper()}\nINSTALLED_{suffix}IMAGE_TARGET := {name}.img\n")
    for start, end in ((4733, 4738), (4801, 4812), (4839, 4858), (5010, 5202)):
        script.extend(lines[start-1:end])
    script.append("endif\n")  # BOARD_AVB_ENABLE
    expected = {
        "AB_OTA_UPDATER": "true", "AB_OTA_PARTITIONS": " ".join(parts),
        "BOARD_AVB_KEY_PATH": KEY_DIR+"/vbmeta.pem",
        "INTERNAL_AVB_PARTITIONS_IN_CHAINED_VBMETA_IMAGES": "system system_dlkm system_ext product",
        "INTERNAL_AVB_MAKE_VBMETA_IMAGE_ARGS": (
            "--chain_partition boot:3:out/avb_chain_keys/boot.avbpubkey "
            "--include_descriptors_from_image init_boot.img --include_descriptors_from_image vendor_boot.img "
            "--include_descriptors_from_image vendor.img --include_descriptors_from_image odm.img "
            "--include_descriptors_from_image vendor_dlkm.img --include_descriptors_from_image dtbo.img "
            "--chain_partition recovery:1:out/avb_chain_keys/recovery.avbpubkey "
            "--chain_partition vbmeta_system:2:out/avb_chain_keys/vbmeta_system.avbpubkey"),
        "BOARD_AVB_MAKE_VBMETA_IMAGE_ARGS": "--padding_size 4096",
        "BOARD_AVB_MAKE_VBMETA_SYSTEM_IMAGE_ARGS": "--padding_size 4096 --rollback_index 1793491200",
    }
    for node in SLOTS:
        expected[f"INTERNAL_AVB_{node}_SIGNING_ARGS"] = (
            "--algorithm SHA256_RSA2048 --key "+KEY_DIR+"/"+node.lower()+".pem")
        if node != "VBMETA_SYSTEM":
            expected[f"BOARD_AVB_{node}_ADD_HASH_FOOTER_ARGS"] = "--rollback_index 1793491200"
    for variable, value in expected.items():
        script.append(f"ifneq ($(strip $({variable})),{value})\n$(error Unexpected final {variable})\nendif\n")
    return "".join(script)


def probe(data, ckati=None, core=None):
    """Expand pinned configuration and optional A/B rules with inert, empty placeholders."""
    text = data.decode()
    block = text.split(START)[1].split(END)[0]
    checks = text.split(MARKER)[1]
    if core is not None:
        checks += core_checks(core, text)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        src, keys = root/"src", root/"private"
        src.mkdir()
        keys.mkdir()
        tool = copy_kati(ckati, root/"tools") if ckati else None

        def run(*, variant="user", directory=keys, extra=""):
            setup = f"TARGET_BUILD_VARIANT := {variant}\nPLATFORM_SECURITY_PATCH_TIMESTAMP := 1793491200\n"
            if directory is not None:
                setup += f"PERIDOT_AVB_KEY_DIR := {directory}\n"
            makefile = setup + block + extra + "\n" + checks + "all:;\n"
            (src/"check.mk").write_text(makefile)
            command = [tool] if tool else ["make", "-rRs"]
            result = subprocess.run([*command, "-f", "check.mk"], cwd=src, text=True,
                                    env={"PATH": os.environ["PATH"], "LC_ALL": "C"},
                                    capture_output=True, timeout=15)
            return result.returncode == 0

        if run(directory=None):
            raise ValueError("missing key directory accepted")
        placeholders = [keys/(role+".pem") for role in ROLES.values()]
        for path in placeholders:
            path.touch()
        if not run():
            raise ValueError("isolated AVB make probe failed")
        for path in placeholders:
            path.unlink()
            if run():
                raise ValueError("missing key path accepted")
            path.touch()
        link = root/"indirect"
        link.symlink_to(keys, target_is_directory=True)
        if run(directory=link):
            raise ValueError("indirect key directory accepted")
        local = src/"inputs"
        local.mkdir()
        for path in placeholders:
            (local/path.name).touch()
        if run(directory=local):
            raise ValueError("key inputs inside checkout accepted")
        if run(variant="userdebug") or run(variant="eng"):
            raise ValueError("debug make probe accepted")
        for override in ("BOARD_AVB_ENABLE := false", FLAGS,
                         "PLATFORM_SECURITY_PATCH_TIMESTAMP :=",
                         "BOARD_AVB_MAKE_VBMETA_SYSTEM_IMAGE_ARGS += --set_hashtree_disabled_flag",
                         "BOARD_AVB_BOOT_ROLLBACK_INDEX_LOCATION := 0",
                         "BOARD_AVB_RECOVERY_ROLLBACK_INDEX := 0",
                         "BOARD_AVB_KEY_PATH := "+TEST_KEY,
                         "BOARD_AVB_VBMETA_SYSTEM := system product",
                         "BOARD_AVB_ODM_ADD_HASHTREE_FOOTER_ARGS := --hash_algorithm sha1"):
            if run(extra=override):
                raise ValueError("incompatible AVB override accepted")
        if core is not None:
            for override in ("BOARD_AVB_VBMETA_VENDOR := system", "BOARD_AVB_SYSTEM_KEY_PATH := stale",
                             "BOARD_AVB_ROLLBACK_INDEX := 0"):
                if run(extra=override):
                    raise ValueError("unexpected A/B descriptor or rollback setting accepted")


def stage(repo, source, output, fetch=False, ckati=None, core=None):
    if source not in PINS or os.getenv("TARGET_BUILD_VARIANT", "user") != "user":
        raise ValueError("requires reviewed source and user build")
    if (output.exists() or output.is_symlink() or output.resolve().is_relative_to(ROOT)
            or repo.resolve().is_relative_to(ROOT) or output.resolve().is_relative_to(repo.resolve())
            or repo.resolve().is_relative_to(output.resolve())):
        raise ValueError("choose a new private destination outside the checkout and cache")
    data = render(read(repo, source, fetch), source)
    probe(data, core=core)
    if ckati is not None:
        probe(data, ckati, core)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        private = Path(temp)/"stage"
        private.mkdir(mode=0o700)
        path = private/DEST
        path.parent.mkdir(parents=True)
        path.write_bytes(data)
        if path.read_bytes() != data:
            raise ValueError("read-back failed")
        private.rename(output)
    return {"source": source, "revision": PINS[source][1], "source_sha256": PINS[source][2],
            "board_sha256": hashlib.sha256(data).hexdigest(), "isolated_make_passed": True,
            "isolated_ckati_passed": True if ckati is not None else None,
            "isolated_core_rules_passed": True if core is not None else None,
            "keys_verified": False, "built": False, "flash_allowed": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, choices=PINS)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fetch", action="store_true", help="fetch the pinned revision into a new directory")
    parser.add_argument("--ckati", type=Path, help="also check with pinned Android 17 Linux bin/ckati")
    parser.add_argument("--core-makefile", type=Path, help="also expand pinned Android A/B AVB rules")
    args = parser.parse_args()
    print(json.dumps(stage(args.repo, args.source, args.output, args.fetch, args.ckati, args.core_makefile),
                     sort_keys=True))

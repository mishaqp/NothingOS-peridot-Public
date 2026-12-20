"""Read-only, SDK 37 dexdump diagnostics for the pinned Nothing OS framework."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import tempfile
import zipfile

from tools.framework_audit import MIB, Reader, bounded, copy_file
from tools.nothing_ota import DECEMBER
from tools.resumable_download import sha256

ARCHIVES = {"system": ("/system/framework/services.jar", "/system/framework/nt-services.jar"),
            "system_ext": ("/priv-app/SystemUI/SystemUI.apk",)}
MARKERS = (b"EssentialKey",) + tuple(
    name.encode() for hal in ("charge", "face", "stability")
    for name in (f"vendor.noth.hardware.{hal}", f"vendor/noth/hardware/{hal}"))
HEADER = re.compile(rb"^[0-9a-f]+: +\|\[[0-9a-f]+\] ([^:]+):\(")
OP = re.compile(rb"^[0-9a-f]+: [0-9a-f ]+\|([0-9a-f]+): (.*)")
SERVICE = re.compile(r'const-string(?:/jumbo)? (v\d+), "vendor\.noth\.hardware\.(charge\.ICharge|stability\.IStability)/default"')
MANAGER = re.compile(r"invoke-static \{(v\d+)\}, Landroid/os/ServiceManager;\.(waitForDeclaredService|waitForService|getService|checkService):")
FACE = "Lvendor/noth/hardware/face/V1_0/IBiometricsFace;.getService:"
HAL = re.compile(r"invoke-interface(?:/range)? .*?, Lvendor/noth/hardware/(charge|face|stability)/")


def null_exit(code, lookup):
    """Match only the donor's narrow result -> optional store/reload -> null return pattern."""
    positions = {pc: n for n, (pc, _) in enumerate(code)}
    i = lookup + 1
    reg = field = None
    for _ in range(10):
        if not 0 <= i < len(code):
            return False
        op = code[i][1]
        if reg is None:
            result = re.fullmatch(r"move-result-object (v\d+)", op)
            if not result:
                return False
            reg = result[1]
        elif op.startswith("invoke-static {" + reg + "}, Landroid/os/Binder;.allowBlocking:"):
            reg = None
        elif op.startswith(("iput-object " + reg + ", ", "sput-object " + reg + ", ")):
            field = op.partition(" ")[2]
        elif op.startswith(("iget-object ", "sget-object ")) and op.partition(" ")[2] == field:
            pass
        elif jump := re.fullmatch(r"goto(?:/\d+)? ([0-9a-f]+)", op):
            i = positions.get(int(jump[1], 16), -1)
            continue
        elif guard := re.fullmatch(r"if-nez " + reg + ", ([0-9a-f]+)", op):
            target = positions.get(int(guard[1], 16), -1)
            if target <= i:
                return False
            for _, step in code[i+1:min(i+9, target)]:
                if step.startswith("return"):
                    return True
                if not step.startswith(("const", "nop")) and not re.match(
                        r"invoke-static .*?, L(android/util/(Slog|Log)|com/nothing/systemui/util/NTLogUtil);\.[ew]:",
                        step):
                    return False
            return False
        else:
            return False
        i += 1
    return False


def inspect_method(name, code, result):
    if name.startswith("vendor.noth.hardware."):
        return  # Don't count AIDL/HIDL generated proxy calls as client lookups.
    essential = "EssentialKey" in name
    for i, (pc, op) in enumerate(code):
        if call := HAL.match(op):
            result["interface_calls"][call[1]] += 1
        if essential and op.startswith("invoke-"):
            if "Landroid/os/ServiceManager;." in op:
                result["essential"]["manager_calls"] += 1
            if "Landroid/hardware/SensorManager;.registerListener:" in op:
                result["essential"]["registration_calls"] += 1
                for j, (_, prev) in enumerate(code[:i]):
                    flag = re.fullmatch(r"sget-boolean (v\d+), Lcom/android/server/wm/NtEssentialKeyImpl;\.f0:Z", prev)
                    if flag:
                        branch = re.fullmatch(r"if-eqz " + flag[1] + ", ([0-9a-f]+)", code[j+1][1])
                        if branch and int(branch[1], 16) > pc:
                            result["essential"]["feature_branch_over_registration"] += 1
                            break
        if name.startswith("com.android.server.charge.NtCharge."):
            if name.endswith((".I0", ".K0", ".l0", ".o0")) and "Landroid/os/Handler;.postDelayed:" in op:
                result["charge_retry_handlers"].append(name.split(".")[-1])
            node = re.fullmatch(r'const-string(?:/jumbo)? v\d+, "/sys/class/qcom-battery/(\w+)"', op)
            if node:
                result["charge_node_literals"][node[1]] += 1
        if i and (api := MANAGER.match(op)):
            literal = SERVICE.fullmatch(code[i-1][1])
            if not literal or api[1] != literal[1]:
                continue
            service, method = literal[2].split(".")[0], api[2]
        elif op.startswith("invoke-static {}, " + FACE):
            service, method = "face", "getService()"
        else:
            continue
        if not re.fullmatch(r"[a-zA-Z0-9.$_<>]{1,200}", name):
            raise ValueError("unexpected method identifier")
        result["lookups"].append({"caller": name, "hal": service, "api": method,
                                  "null_exit_pattern": null_exit(code, i)})


def inspect_dump(stream, result):
    name = None
    body = []
    count = 0

    def flush():
        raw = b"".join(body)
        if name and ("EssentialKey" in name or ".NtCharge." in name or
                     any(marker in raw for marker in MARKERS[1:])):
            code = [(int(m[1], 16), m[2].split(b" //", 1)[0].decode(errors="replace").strip())
                    for line in body if (m := OP.match(line))]
            inspect_method(name, code, result)

    for line in stream:
        if b"|[" in line and (header := HEADER.match(line)):
            flush()
            count += 1
            name = header[1].decode(errors="replace")
            body = []
        elif name and b"|" in line:
            body.append(line)
    flush()
    if not count:
        raise ValueError("unrecognized or empty dexdump output")


def inspect_archive(archive, work):
    result = {"dex": 0, "selected": 0, "lookups": [], "interface_calls": Counter(),
              "essential": Counter(manager_calls=0), "charge_retry_handlers": [], "charge_node_literals": Counter()}
    with zipfile.ZipFile(archive) as z:
        files = [item for item in z.infolist() if re.fullmatch(r"classes\d*\.dex", item.filename)]
        if (not 0 < len(files) <= 64 or len({f.filename for f in files}) != len(files)
                or sum(f.file_size for f in files) > 512*MIB):
            raise ValueError("invalid DEX inventory")
        result["dex"] = len(files)
        for member in files:
            if not 0 < member.file_size <= 64*MIB:
                raise ValueError("invalid DEX size")
            data = z.read(member)
            if not any(marker in data for marker in MARKERS):
                continue
            result["selected"] += 1
            dex = work / "scan.dex"
            dump = work / "private.txt"
            dex.write_bytes(data)
            bounded(["dexdump", "-d", "-n", str(dex)], 640*MIB, dump)
            with dump.open("rb") as stream:
                inspect_dump(stream, result)
            dump.unlink()
            dex.unlink()
    expected = {"services.jar": ["face", "stability"], "nt-services.jar": ["charge", "stability"],
                "SystemUI.apk": ["charge"]}
    if sorted(row["hal"] for row in result["lookups"]) != expected[archive.name]:
        raise ValueError("unexpected Nothing service lookup inventory")
    return result


def audit(images):
    report = {}
    with tempfile.TemporaryDirectory(prefix="nothing-services-") as tmp:
        work = Path(tmp)
        for part, paths in ARCHIVES.items():
            image = images / (part + ".img")
            if (image.stat().st_size, sha256(image)) != DECEMBER.framework[part]:
                raise ValueError("unexpected framework image")
            for path in paths:
                archive = work / Path(path).name
                copy_file(Reader(image), path, archive)
                report[archive.name] = inspect_archive(archive, work)
                archive.unlink()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("images", type=Path)
    print(json.dumps(audit(parser.parse_args().images), sort_keys=True))

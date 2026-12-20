"""Read-only checks for the peridot A/B OTA, fstab and snapshot metadata."""
import hashlib
import re
import resource
import stat
import struct
import subprocess
import tempfile

from tools.compare_ota import fields, name, values
from tools.interface_research import Reader

PROTO = "META-INF/com/android/metadata.pb"
FRAMEWORK = {"product", "system", "system_ext"}
DYNAMIC = FRAMEWORK | {"odm", "system_dlkm", "vendor", "vendor_dlkm"}
SOURCE_FSTAB = "1ce04368552e228242ffc4b30c93b45d0712c65e8d17084bf64ec1cb0ebbd0a1"
POSTINSTALL = {"system": "system/bin/otapreopt_script", "vendor": "bin/checkpoint_gc"}


def check_paths(entries):
    """Reject alternate installers, ambiguous paths and special files before parsing."""
    if len(entries) > 1024:
        raise ValueError("unexpectedly large A/B OTA directory")
    seen, regular = set(), set()
    for entry in entries:
        path = entry.filename
        key = path.removesuffix("/").lower()
        parts = key.split("/")
        if (path != entry.orig_filename or key in seen or len(parts) > 16 or len(path) > 512
                or not re.fullmatch(r"[a-z0-9._+/@-]+", key)
                or any(component in ("", ".", "..") for component in parts)
                or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR)):
            raise ValueError("ambiguous or unsafe OTA ZIP path")
        if ("partitions" in parts or parts[-1] in {"update-binary", "updater-script"}
                or re.search(r"\.img(?:\.|$)", parts[-1])):
            raise ValueError("mixed OTA and raw recovery installer")
        if len(parts) != 1 and parts[-1] in ("payload.bin", "payload_properties.txt"):
            raise ValueError("ambiguous nested OTA payload")
        seen.add(key)
        if not entry.is_dir():
            regular.add(key)
    if any("/".join(path.split("/")[:i]) in regular for path in seen
           for i in range(1, len(path.split("/")))):
        raise ValueError("conflicting OTA file and directory paths")


def scalar(data, field, wire=0, default=None):
    matches = [(w, value) for number, w, value in fields(data) if number == field]
    if len(matches) > 1 or (matches and matches[0][0] != wire):
        raise ValueError("ambiguous OTA protobuf field")
    return matches[0][1] if matches else default


def flag(data, field):
    value = scalar(data, field, default=0)
    if value not in (0, 1):
        raise ValueError("invalid OTA flag")
    return bool(value)


def check_update_flags(meta, props, proto):
    for entries, rejected in (
        (meta, {"ota-wipe", "ota-downgrade", "spl-downgrade", "ota-retrofit-dynamic-partitions",
                "pre-build", "pre-build-incremental"}),
        (props, {"powerwash", "spl_downgrade", "downgrade", "disable_verity"})):
        if any(key.strip().lower() in rejected for key in entries):
            raise ValueError("wipe, downgrade, incremental or retrofit OTA directive")
    if proto is None:
        return False
    if scalar(proto, 1) != 1 or any(flag(proto, n) for n in (2, 3, 7, 9)):
        raise ValueError("incompatible OTA protobuf type or update flags")
    pre, post = (scalar(proto, n, 2, b"") for n in (5, 6))
    if (values(pre, 1, 2) != [b"peridot"] or values(post, 1, 2) != [b"peridot"]
            or any(n in (2, 3, 4, 7) for n, _, _ in fields(pre))):
        raise ValueError("unexpected OTA protobuf device or source constraints")
    expected = {"post-sdk-level": scalar(post, 5, 2, b"").decode(),
                "post-security-patch-level": scalar(post, 6, 2, b"").decode(),
                "post-timestamp": str(scalar(post, 4)),
                "post-build": b"|".join(values(post, 2, 2)).decode(),
                "post-build-incremental": scalar(post, 3, 2, b"").decode()}
    if any(not value or meta.get(key) != value for key, value in expected.items()):
        raise ValueError("OTA text and protobuf postconditions differ")
    tables = {}
    for pair in values(proto, 4, 2):
        key = scalar(pair, 1, 2, b"").decode()
        if key in tables:
            raise ValueError("ambiguous protobuf streaming table")
        tables[key] = scalar(pair, 2, 2, b"").decode().strip()
    if tables != {key: meta[key] for key in ("ota-property-files", "ota-streaming-property-files") if key in meta}:
        raise ValueError("OTA text and protobuf streaming tables differ")
    return True


def payload_storage(manifest, meta):
    dynamic = scalar(manifest, 15, 2, b"")
    codec = scalar(dynamic, 4, 2, b"").decode("ascii")
    if not re.fullmatch(r"[a-z0-9_,.-]{0,40}", codec):
        raise ValueError("invalid VABC compression parameter")
    spl = scalar(manifest, 18, 2, b"").decode("ascii")
    timestamp = scalar(manifest, 14)
    if spl and spl != meta.get("post-security-patch-level"):
        raise ValueError("payload security patch differs from OTA metadata")
    if timestamp is not None and (timestamp >= 2**63 or str(timestamp) != meta.get("post-timestamp")):
        raise ValueError("payload timestamp differs from OTA metadata")
    features = scalar(dynamic, 6, 2, b"")
    settings = {"snapshot_enabled": flag(dynamic, 2), "vabc_enabled": flag(dynamic, 3),
                "compression": codec, "cow_version": scalar(dynamic, 5),
                "threaded": flag(features, 1), "batch_writes": flag(features, 2),
                "compression_factor": scalar(dynamic, 7), "disable_ublk": flag(dynamic, 8)}
    estimates, postinstall = {}, {}
    for part in values(manifest, 13, 2):
        label = name(scalar(part, 1, 2, b""))
        if label in DYNAMIC:
            estimates[label] = scalar(part, 19, default=0)
        if flag(part, 2):
            fs = scalar(part, 4, 2, b"").decode("ascii")
            if fs not in ("ext4", "erofs", ""):
                raise ValueError("unsupported postinstall filesystem")
            if scalar(part, 3, 2, b"").decode() != POSTINSTALL.get(label):
                raise ValueError("unexpected postinstall program")
            postinstall[label] = {"filesystem": fs, "optional": flag(part, 9)}
    return {"virtual_ab": settings, "nonzero_cow_hints": sum(bool(v) for v in estimates.values()),
            "cow_hint_bytes": sum(estimates.values()), "snapshot_space_verified": False,
            "max_timestamp": timestamp, "payload_spl": spl, "postinstall": postinstall}


def check_storage_profile(base, candidate):
    old, new = base["storage"], candidate["storage"]
    if not new["protobuf_checked"] or not new["max_timestamp"] or not new["payload_spl"]:
        raise ValueError("missing linked Android 17 OTA metadata")
    if new["max_timestamp"] < old["max_timestamp"]:
        raise ValueError("older OTA timestamp")
    if new["postinstall"].keys() != old["postinstall"].keys():
        raise ValueError("unexpected postinstall partition set")
    if not new["virtual_ab"]["snapshot_enabled"] or new["virtual_ab"] != old["virtual_ab"]:
        raise ValueError("candidate snapshot or Virtual A/B settings differ from peridot")
    groups = candidate["layout"]["groups"]
    if (len(groups) != 1 or groups[0]["name"] != "qti_dynamic_partitions"
            or groups[0]["max_size"] != 9122611200 or sorted(groups[0]["partitions"]) != sorted(DYNAMIC)):
        raise ValueError("unexpected peridot dynamic partition profile")


def release_identity(reader, ota):
    """Cross-check a single peridot Android 17 build without trusting a shared fingerprint."""
    keys = {"ro.build."+suffix for suffix in ("fingerprint", "version.release", "id",
            "version.incremental", "version.sdk", "version.security_patch", "date.utc", "type")}
    props = {}
    for line in (reader.read("/system/build.prop") or b"").splitlines():
        name, sep, value = line.partition(b"=")
        name = name.strip().decode("ascii", "replace")
        if name not in keys:
            continue
        if not sep or name in props or not value.strip():
            return {"consistent": False, "reason": "ambiguous_build_properties"}
        props[name] = value.strip().decode("ascii", "replace")
    if len(props) != len(keys):
        return {"consistent": False, "reason": "incomplete_build_properties"}
    fingerprint = props["ro.build.fingerprint"]
    # One reviewed product/target. Multiple post-build fingerprints require a separate profile.
    parts = re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/peridot:([0-9]+)/"
                         r"([A-Za-z0-9_.+-]+)/([A-Za-z0-9_.+-]+):([a-z]+)/[a-z0-9,.-]+", fingerprint)
    if not parts:
        return {"consistent": False, "reason": "unexpected_fingerprint_format_or_device"}
    checks = {
        "ota_fingerprint": ota.get("build") == fingerprint,
        "android_release": parts[1] == props["ro.build.version.release"] == "17",
        "build_id": parts[2] == props["ro.build.id"],
        "incremental": parts[3] == props["ro.build.version.incremental"],
        "ota_incremental": props["ro.build.version.incremental"] == ota.get("build_incremental"),
        "user_build": parts[4] == props["ro.build.type"] == "user",
        "sdk": props["ro.build.version.sdk"] == ota["sdk"] == "37",
        "security_patch": props["ro.build.version.security_patch"] == ota["security_patch"],
        "timestamp": props["ro.build.date.utc"] == str(ota["storage"]["max_timestamp"]),
    }
    return {"consistent": all(checks.values()), "checks": checks}


def inspect_logical_image(image, part, ota):
    """Cross-check reconstructed filesystem, build properties and postinstall metadata."""
    reader = Reader(image)
    if reader.format not in ("ext4", "erofs"):
        raise ValueError("unsupported logical filesystem")
    status = {"filesystem": reader.format}
    action = ota["storage"]["postinstall"].get(part)
    if action:
        if action["filesystem"] and action["filesystem"] != reader.format:
            raise ValueError("postinstall filesystem differs from actual image")
        if not reader.read("/" + POSTINSTALL[part]):
            raise ValueError("missing or unreadable postinstall program")
        status["postinstall_present"] = True
    if part == "system":
        required = {"ro.build.version.sdk": ota["sdk"],
                    "ro.build.version.security_patch": ota["security_patch"],
                    "ro.build.date.utc": str(ota["storage"]["max_timestamp"])}
        seen = set()
        for path in ("/system/build.prop", "/build.prop", "/etc/build.prop"):
            for line in (reader.read(path) or b"").decode(errors="replace").splitlines():
                key, sep, value = line.partition("=")
                if sep and key in required:
                    if value.strip() != required[key]:
                        raise ValueError("system properties contradict declared OTA version")
                    seen.add(key)
        if seen != required.keys():
            raise ValueError("incomplete system version properties")
        status["system_version_matches"] = True
        status["release_identity"] = release_identity(reader, ota)
    return status


def inspect_fstab(data):
    """Check all alternative first-stage mounts, not just the first row for each path."""
    found = {part: set() for part in DYNAMIC}
    userdata = metadata = 0
    for line in data.decode().splitlines():
        row = line.partition("#")[0].split()
        if not row:
            continue
        if len(row) != 5:
            raise ValueError("malformed peridot fstab")
        source, mount, fs, options, flags = row
        opts, manager = set(options.split(",")), set(flags.split(","))
        if len({x.split("=")[0] for x in manager}) != len(manager):
            raise ValueError("conflicting fstab mount flags")
        target = mount.removeprefix("/")
        if target in DYNAMIC:
            avb = "avb=vbmeta_system" if target in FRAMEWORK else "avb=vbmeta"
            if (source != target or mount != "/" + target or fs not in ("ext4", "erofs")
                    or fs in found[target] or "ro" not in opts or "rw" in opts
                    or not {"wait", "slotselect", "logical", "first_stage_mount", avb} <= manager):
                raise ValueError("unexpected first-stage logical partition mount")
            found[target].add(fs)
        elif mount == "/data":
            userdata += 1
            if (not source.endswith("/by-name/userdata") or fs != "f2fs" or "inlinecrypt" not in opts
                    or not {"fileencryption=aes-256-xts:aes-256-cts:v2+inlinecrypt_optimized+wrappedkey_v0",
                            "metadata_encryption=aes-256-xts:wrappedkey_v0", "checkpoint=fs",
                            "keydirectory=/metadata/vold/metadata_encryption", "latemount"} <= manager):
                raise ValueError("unexpected userdata encryption or checkpoint settings")
        elif mount == "/metadata":
            metadata += 1
            if not source.endswith("/by-name/metadata") or fs != "f2fs" or "first_stage_mount" not in manager:
                raise ValueError("unexpected metadata mount")
    if userdata != 1 or metadata != 1 or any(not found[p] for p in DYNAMIC):
        raise ValueError("missing or ambiguous peridot fstab entries")
    if any("erofs" not in found[p] for p in FRAMEWORK):
        raise ValueError("fstab does not cover donor EROFS")
    return {"matches_device_tree": hashlib.sha256(data).hexdigest() == SOURCE_FSTAB,
            "logical": {p: sorted(found[p]) for p in sorted(found)},
            "userdata": "f2fs", "metadata": "f2fs", "fbe_v2": True, "wrapped_key_v0": True,
            "metadata_encryption": True, "checkpoint_fs": True, "decryption_tested": False}


def vendor_fstab(image):
    reader = Reader(image)
    copies = {data for path in ("/etc/fstab.qcom", "/vendor/etc/fstab.qcom")
              if (data := reader.read(path))}
    if len(copies) != 1:
        raise ValueError("missing or conflicting vendor fstab.qcom")
    return copies.pop()


def _align(n, page):
    return ((n + page - 1) // page) * page


def ramdisk_fragments(image, part):
    """Read v4 headers and fragment table. Never unpack files to host paths."""
    with image.open("rb") as stream:
        header = stream.read(4096)
        if len(header) != 4096:
            raise ValueError("short boot header")
        if part == "vendor_boot":
            version, page = struct.unpack_from("<II", header, 8)
            size, = struct.unpack_from("<I", header, 24)
            hdr, dtb = struct.unpack_from("<II", header, 2096)
            total, count, stride = struct.unpack_from("<III", header, 2112)
            if (header[:8] != b"VNDRBOOT" or version != 4 or hdr != 2128 or page != 4096
                    or not 1 <= count <= 32 or stride != 108 or total != count * stride):
                raise ValueError("invalid peridot vendor_boot table header")
            stream.seek(page + _align(size, page) + _align(dtb, page))
            table = stream.read(total)
            if len(table) != total:
                raise ValueError("truncated vendor ramdisk table")
            extents = []
            for n in range(count):
                length, offset = struct.unpack_from("<II", table, n * stride)
                extents.append((offset, length))
            start = page
        elif part == "recovery":
            kernel, size = struct.unpack_from("<II", header, 8)
            if header[:8] != b"ANDROID!" or struct.unpack_from("<I", header, 40)[0] != 4:
                raise ValueError("unsupported recovery boot header")
            start = 4096 + _align(kernel, 4096)
            extents = [(0, size)]
        else:
            raise ValueError("unexpected ramdisk source")
        if not size or start + size > image.stat().st_size or size > 128 * 1024**2:
            raise ValueError("invalid ramdisk size")
        end = 0
        for offset, length in sorted(extents):
            if offset != end or not length or offset + length > size:
                raise ValueError("invalid ramdisk extent")
            stream.seek(start + offset)
            yield stream.read(length)
            end += length
        if end != size:
            raise ValueError("incomplete ramdisk coverage")


def cpio_fstabs(raw):
    offset = 0
    while offset < len(raw):
        header = raw[offset:offset+110]
        if not re.fullmatch(rb"070701[0-9a-fA-F]{104}", header):
            raise ValueError("unsupported ramdisk cpio header")
        size = int(header[54:62], 16)
        n = int(header[94:102], 16)
        pos = _align(offset + 110 + n, 4)
        if not 1 <= n <= 4096 or size < 0 or pos + size > len(raw) or raw[offset+109+n] != 0:
            raise ValueError("invalid ramdisk cpio bounds")
        filename = raw[offset+110:offset+109+n]
        if filename == b"TRAILER!!!":
            if size or any(raw[pos:]):
                raise ValueError("unexpected data at ramdisk trailer")
            return
        if filename.split(b"/")[-1] in (b"fstab.qcom", b"recovery.fstab"):
            if not 0 < size <= 65536 or not stat.S_ISREG(int(header[14:22], 16)):
                raise ValueError("invalid fstab in ramdisk")
            yield raw[pos:pos+size]
        offset = _align(pos + size, 4)
    raise ValueError("missing ramdisk cpio trailer")


def ramdisk_fstabs(image, part):
    def limit_output():
        cap = 384 * 1024**2
        resource.setrlimit(resource.RLIMIT_FSIZE, (cap, cap))

    result = []
    for fragment in ramdisk_fragments(image, part):
        if fragment.startswith(b"070701"):
            result.extend(cpio_fstabs(fragment))
            continue
        with tempfile.TemporaryFile() as output:
            command = "gzip" if fragment.startswith(b"\x1f\x8b") else "lz4"
            proc = subprocess.run([command, "-dc"], input=fragment, stdout=output,
                                  stderr=subprocess.DEVNULL, timeout=60, preexec_fn=limit_output)
            if proc.returncode:
                raise ValueError("ramdisk decompression failed")
            output.seek(0)
            result.extend(cpio_fstabs(output.read()))
    return result

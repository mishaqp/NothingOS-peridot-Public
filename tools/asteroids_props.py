"""Apply a bounded peridot property change to private, verified framework text only."""
import hashlib
from pathlib import Path
import tempfile

from tools.device_config import PROFILES
from tools.init_pair import MEDIA
from tools.interface_research import Reader


INPUTS = {
    "system": ("system/build.prop", "96382ded3c32644bf69e8ab05bcc527d163f2de0ebc6b069670ee924441e0abd"),
    "product": ("etc/build.prop", "caedc7bc3c7dcd20b80e14d89c27ccb75bb8a785e4ece060c594fff45b35afdf"),
}
HID = "bluetooth.profile.hid.device.enabled"
EXPECTED = {"system": {"ro.media.xml_variant.profiles": "_cliffs_v0", MEDIA: "true"},
            "product": {**dict.fromkeys(PROFILES, "false"), "ro.control_privapp_permissions": "enforce"}}


def edit(raw, part, values):
    """Preserve all unrelated bytes, order and comments. Never override an unknown value."""
    if (values != EXPECTED.get(part) or part not in INPUTS or not raw.endswith(b"\n")
            or b"\0" in raw or b"\r" in raw):
        raise ValueError("unexpected property configuration")
    original = raw.decode("utf-8").splitlines(keepends=True)
    lines = []
    observed = {}
    for line in original:
        plain = line.strip()
        key, sep, value = plain.partition("=")
        if plain and not plain.startswith("#"):
            if (not sep or plain.startswith("import ") or
                    (key.strip().rstrip("?").strip() in values and key not in values)):
                raise ValueError("noncanonical property assignment")
            if key in values:
                if key in observed or line != plain+"\n":
                    raise ValueError("duplicate or noncanonical property")
                observed[key] = value
                line = key+"="+values[key]+"\n"
        lines.append(line)
    if observed != ({HID: "true"} if part == "product" else {}):
        raise ValueError("unexpected original peridot property state")
    for key in sorted(values.keys()-observed.keys()):
        lines.append(key+"="+values[key]+"\n")
    output = "".join(lines).encode()
    for key, value in values.items():
        matches = [row for row in output.splitlines() if row.startswith((key+"=").encode())]
        if matches != [(key+"="+value).encode()]:
            raise ValueError("property readback failed")
    return output


def stage(images, config, destination):
    destination = Path(destination)
    if (destination.is_symlink() or destination.exists() or
            destination.resolve().is_relative_to(Path(__file__).resolve().parents[1]) or
            config.get("properties") != EXPECTED or config.get("flash_allowed") is not False):
        raise ValueError("require the reviewed peridot plan and a fresh private destination")
    result = {}
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        tree = Path(temp)/"properties"
        for part, (relative, digest) in INPUTS.items():
            raw = Reader(images/(part+".img")).read("/"+relative)
            if not raw or hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError("unknown Asteroids property input")
            data = edit(raw, part, config["properties"][part])
            target = tree/part/relative
            target.parent.mkdir(parents=True, mode=0o700)
            with target.open("xb") as out:
                out.write(data)
            if target.read_bytes() != data:
                raise ValueError("staging readback mismatch")
            result[part] = hashlib.sha256(data).hexdigest()
        tree.rename(destination)
    return result

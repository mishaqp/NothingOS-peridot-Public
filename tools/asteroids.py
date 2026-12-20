"""Stage only the three Nothing framework images from the pinned Asteroids release."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile

from tools.nothing_ota import DECEMBER, FRAMEWORK_HASHES
from tools.resumable_download import download, sha256

VERSION = "Asteroids_C5.0-261209-1815"
ORIGIN = "https://github.com/spike0en/nothing_archive/releases/download/" + VERSION + "/"
VOLUMES = (
    (2044723200, "a18b1573ac84e713fc2c024d2477c25702dcf5cd9ea64f317734b41a4f9ff810"),
    (2044723200, "4272ffe19dbfd0727ee00a36d05abe2ca21b98f37db171edc21f6e4f7b4acba5"),
    (1322872876, "7ff4aa48c20b7cb8f801e048dcc75b5f456b04be7031bdcb45a49d64036b8aa4"),
)
# Target sizes and digests in the December signed payload manifest, run 50595242601.
SIZES = {part: row[0] for part, row in DECEMBER.framework.items()}
SKIP = {"spike0en_nothing_archive.txt", "vendor.img", "odm.img", "system_dlkm.img", "vendor_dlkm.img"}


def check_extents(member):
    """GNU tar stores holes in the logical images. Read them as zeroes in the hash."""
    if not member.issparse():
        return
    if member.type != tarfile.GNUTYPE_SPARSE or len(member.sparse) > 65536:
        raise ValueError("unexpected sparse encoding")
    end = 0
    for offset, length in member.sparse:
        if length == 0 and offset in (0, member.size):
            continue
        if offset < end or length <= 0 or offset + length > member.size:
            raise ValueError("invalid sparse range")
        end = offset + length


def unpack(src, tree):
    pending = {p+".img": p for p in FRAMEWORK_HASHES}
    seen = set()
    with tarfile.open(fileobj=src, mode="r|", bufsize=1024**2) as archive:
        for member in archive:
            if (not member.isreg() or member.name in seen
                    or not 0 < member.size <= 4*1024**3):
                raise ValueError("unexpected archive member")
            seen.add(member.name)
            check_extents(member)
            if member.name in SKIP:
                continue
            if member.name not in pending:
                raise ValueError("unapproved archive member")
            part = pending.pop(member.name)
            if member.size != SIZES[part]:
                raise ValueError("unexpected framework size")
            image = tree/(part+".img")
            h = hashlib.sha256()
            with archive.extractfile(member) as reader, image.open("xb") as dst:
                while chunk := reader.read(1024**2):
                    h.update(chunk)
                    dst.write(chunk)
            if h.hexdigest() != FRAMEWORK_HASHES[part] or image.stat().st_size != SIZES[part]:
                raise ValueError("framework does not match signed OTA target")
    if pending:
        raise ValueError("missing framework image")


def stage(volumes, destination, fetch=False):
    repo = Path(__file__).resolve().parents[1]
    if (destination.exists() or destination.is_symlink() or destination.resolve().is_relative_to(repo)
            or volumes.resolve().is_relative_to(repo)):
        raise ValueError("require fresh output and private storage outside checkout")
    files = []
    for i, (size, digest) in enumerate(VOLUMES, 1):
        path = volumes/f"data.{i:03d}"
        if path.is_symlink() or path.with_name(path.name+".part").is_symlink():
            raise ValueError("volume is a link")
        if fetch:
            download(ORIGIN+VERSION+f"-image-logical.tar.zst.{i:03d}", path, size, digest)
        if not path.is_file() or path.stat().st_size != size or sha256(path) != digest:
            raise ValueError("wrong donor volume")
        files.append(path)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        tree = Path(temp)/"framework"
        tree.mkdir(mode=0o700)
        with subprocess.Popen(["cat", *files], stdout=subprocess.PIPE) as joined:
            with subprocess.Popen(["zstd", "-qd", "--stdout", "-M256MB"],
                                  stdin=joined.stdout, stdout=subprocess.PIPE) as stream:
                joined.stdout.close()
                unpack(stream.stdout, tree)
                while stream.stdout.read(1024**2):
                    pass
                if stream.wait(timeout=60) or joined.wait(timeout=60):
                    raise ValueError("incomplete compressed stream")
        tree.rename(destination)
    return {p: SIZES[p] for p in FRAMEWORK_HASHES}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("volumes", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--fetch", action="store_true")
    args = parser.parse_args()
    print(json.dumps(stage(args.volumes, args.destination, args.fetch)))

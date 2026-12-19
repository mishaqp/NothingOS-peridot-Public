"""Fetch one reviewed peridot recovery for inspection. Never follow non-HTTPS redirects."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import urlsplit

from tools.orangefox_audit import PINS

API = "https://api.orangefox.download/v3"
PROJECT = "recovery-for-xiaomi-devices"


def request(source, url, dest, limit):
    # Never publish response text, redirect targets or URL parameters.
    result = subprocess.run(
        ["curl", "--disable", "--silent", "--fail", "--location", "--max-redirs", "5",
         "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "10",
         "--max-time", "75", "--max-filesize", str(limit), "--output", str(dest),
         "--write-out", "%{http_code}", "--", url], capture_output=True)
    status = int(result.stdout) if re.fullmatch(rb"[0-9]{3}", result.stdout) else 0
    size = dest.stat().st_size if dest.exists() else 0
    print("::notice title=Recovery transport::" + json.dumps(
        {"source": source, "curl": result.returncode, "http": status, "bytes": size}), flush=True)
    return result.returncode == 0 and status == 200 and 0 < size <= limit


def catalog(name, url, work):
    data = work/name
    if request(name, url, data, 2 * 1024**2):
        try:
            rows = json.loads(data.read_bytes()).get("data")
        except (ValueError, AttributeError, RecursionError):
            return []
        if isinstance(rows, list):
            return [r for r in rows if isinstance(r, dict)]
    return []


def sources(version, work):
    filename = f"OrangeFox-R12.0_{version}_crypto-peridot.zip"
    relative = f"/project/{PROJECT}/peridot/{filename}"
    yield "sourceforge", "https://downloads.sourceforge.net" + relative
    # Discover an official URL if the release is still listed. Neither API
    # responses nor filenames can replace the independently configured pin.
    devices = catalog("devices", API + "/devices/?limit=500&page=1", work)
    ids = {x["_id"] for x in devices if x.get("codename") == "peridot"
           and isinstance(x.get("_id"), str) and re.fullmatch("[0-9a-f]{24}", x["_id"])}
    if len(ids) == 1:
        rows = catalog("releases", API + "/releases/?device_id=" + ids.pop() + "&limit=100", work)
        for row in rows:
            url = row.get("url")
            if not isinstance(url, str) or not re.fullmatch(r"https://[a-z0-9.-]+/[^\s]+", url):
                continue
            host = urlsplit(url).hostname
            if not host or not (host == "orangefox.download" or host.endswith(".orangefox.download")):
                continue
            if (version == "7" and row.get("_id") == "6ab06b4434d647462e0f116d"
                    or filename in (row.get("filename"), row.get("name"), urlsplit(url).path.split("/")[-1])):
                yield "orangefox", url
                break
    for mirror in ("master", "netix", "pilotfiber"):
        yield mirror, f"https://{mirror}.dl.sourceforge.net" + relative
    yield "project", f"https://sourceforge.net/projects/{PROJECT}/files/peridot/{filename}/download"


def fetch(output, version):
    if output.exists() or output.is_symlink():
        raise FileExistsError("output must be new")
    size, digest = PINS[version]
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        work = Path(temp)
        for source, url in sources(version, work):
            data = work/source
            if not request(source, url, data, size) or data.stat().st_size != size:
                continue
            with data.open("rb") as src:
                if hashlib.file_digest(src, "sha256").hexdigest() != digest:
                    print("::warning title=Recovery transport::Digest mismatch, rejected")
                    continue
            data.chmod(0o600)
            os.link(data, output)
            print(f"::notice title=Verified recovery archive::R12.0_{version} {size} bytes SHA-256 {digest}")
            return
    raise SystemExit("No source matched the requested peridot archive")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--version", required=True, choices=sorted(PINS))
    args = parser.parse_args()
    fetch(args.output, args.version)

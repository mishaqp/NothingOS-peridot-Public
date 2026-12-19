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

from tools.orangefox_audit import ARCHIVE_LIMIT, PINS

API = "https://api.orangefox.download/v3"
PROJECT = "recovery-for-xiaomi-devices"
RELEASE_IDS = {"7": "6ab06b4434d647462e0f116d", "10": "6b208883cb737b8c7c628809"}


def request(source, url, dest, limit):
    # Never publish response text, redirect targets or URL parameters.
    result = subprocess.run(
        ["curl", "--disable", "--globoff", "--silent", "--fail", "--location", "--max-redirs", "5",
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


def release_urls(row, version):
    """Use release metadata for discovery only. Digest verification stays mandatory."""
    if version in RELEASE_IDS:
        if row.get("_id") != RELEASE_IDS[version]:
            return []
    elif not any(re.search(rf"R12\.0_{version}(?!\d)", str(row.get(k))) for k in ("name", "filename", "version")):
        return []
    data = json.dumps([row.get("mirrors"), row.get("url")])
    urls = []
    for url in re.findall(r'https://[a-z0-9.-]+/[^"\\\s]+', data):
        host = urlsplit(url).hostname
        if (host and (host == "orangefox.download" or host.endswith(".orangefox.download"))
                and url not in urls and len(url) <= 2048):
            urls.append(url)
    info = {"matching_release": True, "official_urls": len(urls)}
    if re.fullmatch("[0-9a-f]{24}", str(row.get("_id"))):
        info["id"] = row["_id"]
    if re.fullmatch(rf"OrangeFox-R12\.0_{version}(?:_crypto)?-peridot\.zip", str(row.get("filename"))):
        info["filename"] = row["filename"]
    for key in ("date", "size"):
        if re.fullmatch("[0-9]{1,13}", str(row.get(key))):
            info[key] = int(row[key])
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[ T][0-9:.+Z-]{8,30})?", str(row.get("date"))):
        info["date"] = row["date"][:10]
    if "changelog" in row:
        note = json.dumps(row["changelog"]).lower()
        info["mentions_synthetic_password_v4"] = bool(re.search(r"(?:synthetic password|spblob) v4\b", note))
    print("::notice title=OrangeFox release metadata::" + json.dumps(info), flush=True)
    return urls


def sources(version, work):
    filename = f"OrangeFox-R12.0_{version}_crypto-peridot.zip"
    relative = f"/project/{PROJECT}/peridot/{filename}"
    if version != "10":
        yield "sourceforge", "https://downloads.sourceforge.net" + relative
    devices = catalog("devices", API + "/devices/?limit=500&page=1", work)
    if not devices and version == "10":
        devices = catalog("lookup", API + "/devices/?codename=peridot", work)
    ids = {x["_id"] for x in devices if x.get("codename") == "peridot"
           and isinstance(x.get("_id"), str) and re.fullmatch("[0-9a-f]{24}", x["_id"])}
    if len(ids) == 1 or version == "10":
        query = "device_id=" + ids.pop() if len(ids) == 1 else "codename=peridot"
        rows = catalog("releases", API + "/releases/?" + query + "&limit=100", work)
        print("::notice title=OrangeFox catalog::" + json.dumps(
            {"devices": len(devices), "device_found": query.startswith("device_id="),
             "releases": len(rows)}), flush=True)
        urls = list(dict.fromkeys(url for row in rows for url in release_urls(row, version)))
        for i, url in enumerate(urls[:4]):
            yield "orangefox" if not i else f"orangefox_{i}", url
    if version == "10":
        return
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
            if not request(source, url, data, min(size, ARCHIVE_LIMIT)):
                continue
            actual = data.stat().st_size
            if not 0 < actual <= ARCHIVE_LIMIT or size != actual:
                continue
            with data.open("rb") as src:
                if hashlib.file_digest(src, "sha256").hexdigest() != digest:
                    print("::warning title=Recovery transport::Digest mismatch, rejected")
                    continue
            data.chmod(0o600)
            os.link(data, output)
            print(f"::notice title=Verified recovery archive::R12.0_{version} {actual} bytes SHA-256 {digest}")
            return
    raise SystemExit("No source matched the requested peridot archive")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--version", required=True, choices=sorted(PINS))
    args = parser.parse_args()
    fetch(args.output, args.version)

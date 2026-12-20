"""Discover official LineageOS 24 peridot OTA metadata. Never fetch the advertised files."""
from datetime import date
import json
import re
import subprocess


API = "https://download.lineageos.org/api/v2/devices/peridot/builds"
LIMIT = 2 * 1024**2
NAME = re.compile(r"lineage-(24\.[0-9])-(20[0-9]{6})-nightly-peridot-signed\.zip")
ORIGIN = re.compile(r"https://(?:download|mirrorbits)\.lineageos\.org(?:/[A-Za-z0-9_-]+){0,8}/")


def fetch():
    # No redirects or curlrc. Never reflect error text, headers or query strings.
    result = subprocess.run(
        ["curl", "--disable", "--silent", "--fail", "--proto", "=https",
         "--connect-timeout", "10", "--max-time", "40", "--max-filesize", str(LIMIT),
         "--write-out", "%{http_code}", "--", API],
        capture_output=True, timeout=45)
    if result.returncode or result.stdout[-3:] != b"200" or len(result.stdout) > LIMIT+3:
        raise ValueError("metadata request failed")
    return json.loads(result.stdout[:-3])


def candidate(build, item):
    name = item.get("filename")
    match = NAME.fullmatch(name) if isinstance(name, str) else None
    if not match or build.get("version") != match[1] or build.get("type") != "nightly":
        return None
    digest, size, stamp = item.get("sha256"), item.get("size"), build.get("datetime")
    if not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
        return None
    if type(size) is not int or not 0 < size <= 12 * 1024**3:
        return None
    if type(stamp) is not int or not 0 < stamp < 2**32:
        return None
    sdk, spl = item.get("os_sdk_level"), item.get("os_patch_level")
    if sdk is not None and (type(sdk) is not int or sdk != 37):
        return None
    if spl is not None:
        if not isinstance(spl, str) or not re.fullmatch(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}", spl):
            return None
        try:
            date.fromisoformat(spl)
        except ValueError:
            return None
    url = item.get("url")
    if not isinstance(url, str) or len(url) > 2048:
        return None
    public = url.split("?", 1)[0].split("#", 1)[0]
    if not public.endswith(name) or not ORIGIN.fullmatch(public[:-len(name)]):
        return None
    return {"filename": name, "url": public, "parameters_removed": public != url,
            "size": size, "sha256": digest.lower(), "sdk": sdk, "spl": spl, "datetime": stamp}


def select(builds):
    if not isinstance(builds, list) or len(builds) > 512:
        raise ValueError("invalid catalog")
    entries = []
    for build in builds:
        if not isinstance(build, dict) or not isinstance(build.get("files"), list):
            continue
        for item in build["files"]:
            if isinstance(item, dict):
                row = candidate(build, item)
                if row:
                    entries.append(row)
    if not entries:
        raise ValueError("no matching official build found")
    latest = max(entries, key=lambda x: x["datetime"])
    if any(row != latest and (row["filename"] == latest["filename"] or
                              row["datetime"] == latest["datetime"]) for row in entries):
        raise ValueError("ambiguous latest build")
    return {"latest": latest, "matches": len(entries), "metadata_only": True, "flash_allowed": False}


def main():
    try:
        report = select(fetch())
    except (ValueError, RecursionError, OSError, subprocess.SubprocessError):
        print("::error title=LineageOS discovery::Official metadata unavailable, invalid or ambiguous")
        return 1
    print("::notice title=LineageOS peridot catalog::" + json.dumps(report, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Download pinned firmware with bounded retries and local Range resume."""
import argparse
import hashlib
import os
import subprocess
import time
from pathlib import Path

def sha256(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def download(url, output, size, expected_hash, attempts=8):
    output = Path(output)
    partial = output.with_name(output.name + ".part")
    if size <= 0 or len(expected_hash) != 64:
        raise ValueError("invalid pinned size or hash")
    if output.exists():
        if output.stat().st_size == size and sha256(output) == expected_hash:
            return
        raise ValueError("existing final file does not match pin")
    for attempt in range(1, attempts + 1):
        offset = partial.stat().st_size if partial.exists() else 0
        if offset > size:
            raise ValueError("partial file exceeds pinned size")
        if offset == size:
            if sha256(partial) != expected_hash:
                raise ValueError("downloaded SHA-256 mismatch; refusing to promote partial")
            os.replace(partial, output)
            print(f"Verified {size} bytes, SHA-256 {expected_hash}", flush=True)
            return
        print(f"Download attempt {attempt}/{attempts}, offset {offset}/{size} bytes", flush=True)
        args = ["curl", "--fail", "--location", "--connect-timeout", "30",
                "--max-time", "18000", "--speed-limit", "1024", "--speed-time", "120",
                "--max-filesize", str(size), "--proto", "=https", "--proto-redir", "=https",
                "--output", str(partial)]
        if offset:
            args += ["--continue-at", "-"]
        result = subprocess.run(args + [url], check=False)
        now = partial.stat().st_size if partial.exists() else 0
        if now > size or now < offset:
            raise ValueError("download size outside expected bounds")
        if now == size:
            if sha256(partial) != expected_hash:
                raise ValueError("downloaded SHA-256 mismatch; refusing to promote partial")
            os.replace(partial, output)
            print(f"Verified {size} bytes, SHA-256 {expected_hash}", flush=True)
            return
        if result.returncode in (33, 36):
            raise ValueError("server rejected Range resume; partial preserved for diagnosis")
        if result.returncode in (1, 2, 3, 4, 23, 26, 60, 63, 77):
            raise ValueError(f"non-retryable curl exit {result.returncode}")
        print(f"Incomplete transfer: curl exit {result.returncode}, saved {now}/{size} bytes", flush=True)
        if attempt < attempts:
            time.sleep(min(60, 5 * attempt))
    raise RuntimeError("retry budget exhausted; partial file was not promoted")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("output")
    parser.add_argument("--size", type=int, required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    download(args.url, args.output, args.size, args.sha256.lower())

if __name__ == "__main__":
    main()

import argparse
import hashlib
import json
from pathlib import Path

def inventory(root):
    root = Path(root)
    if not root.is_dir():
        raise ValueError(f"Not a directory: {root}")
    results = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.suffix.lower() not in {".img", ".bin", ".zip", ".xml", ".prop"}:
            continue
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        results.append({"path": str(path.relative_to(root)), "bytes": path.stat().st_size, "sha256": digest.hexdigest()})
    return results

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Read-only firmware inventory")
    parser.add_argument("directory")
    args = parser.parse_args()
    print(json.dumps(inventory(args.directory), indent=2))

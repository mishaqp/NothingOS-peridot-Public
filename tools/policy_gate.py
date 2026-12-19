"""Summarize the selected policy path, independent of exploratory subset trials."""
import json
from pathlib import Path
import sys


def outcome(directory):
    def read(name):
        path = directory/(name+".json")
        return json.loads(path.read_text()) if path.is_file() else {}

    control = read("control").get("status", "not_run")
    hybrid = read("hybrid").get("status", "not_run")
    camera = read("adaptation").get("camera", {})
    adapted = camera.get("restricted", camera.get("with_device_labels", camera.get("status", "not_run")))
    passed = control == "compiled" and (
        hybrid == "compiled" or (hybrid == "compile_failed" and adapted == "compiled"))
    return {"control": control, "hybrid": hybrid, "adapted": adapted,
            "compile_passed": passed, "flash_allowed": False}


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    directory.mkdir(exist_ok=True)
    result = outcome(directory)
    (directory/"gate.json").write_text(json.dumps(result, indent=2)+"\n")
    print("::notice title=Split policy gate::"+json.dumps(result))
    if not result["compile_passed"]:
        raise SystemExit("Required policy compilation failed or incomplete")

"""Summarize the selected policy path, independent of exploratory subset trials."""
import json
from pathlib import Path
import sys


def outcome(directory):
    def read(name):
        path = directory/(name+".json")
        return json.loads(path.read_text()) if path.is_file() else {}

    baseline, mixed, changes = read("control"), read("hybrid"), read("adaptation")
    control = baseline.get("status", "not_run")
    hybrid = mixed.get("status", "not_run")
    camera = changes.get("camera", {})
    adapted = camera.get("restricted", camera.get("with_device_labels", camera.get("status", "not_run")))
    # A previous adaptation in a reused directory cannot certify another compile.
    if changes and not (baseline.get("compile_id") and mixed.get("compile_id")
                        and changes.get("control_id") == baseline["compile_id"]
                        and changes.get("hybrid_id") == mixed["compile_id"]):
        adapted = "stale_report"
    passed = control == "compiled" and (
        hybrid == "compiled" or (hybrid == "compile_failed" and adapted == "compiled"))
    labels = mixed if hybrid == "compiled" else camera
    audited = (passed and baseline.get("labels", {}).get("passed") is True
               and labels.get("labels", {}).get("passed") is True
               and not labels.get("hardware_policy_delta", False))
    return {"control_labels": baseline.get("labels", {}).get("passed"),
            "final_labels": labels.get("labels", {}).get("passed"),
            "requires_hardware_policy_change": labels.get("hardware_policy_delta"),
            "labels_passed": audited, "control": control, "hybrid": hybrid, "adapted": adapted,
            "compile_passed": passed, "flash_allowed": False}


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    directory.mkdir(exist_ok=True)
    result = outcome(directory)
    (directory/"gate.json").write_text(json.dumps(result, indent=2)+"\n")
    print("::notice title=Split policy gate::"+json.dumps(result))
    if not result["labels_passed"]:
        raise SystemExit("Required policy compilation or label verification failed or incomplete")

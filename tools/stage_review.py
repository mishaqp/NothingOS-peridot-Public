"""Review pinned GitHub Actions reports without extracting files or downloading ROMs."""
import collections
import hashlib
import io
import json
import re
import subprocess
import zipfile

from tools.native_preflight import FRAMEWORK, HARDWARE, names

STAGES = [
    (17295076634, "e7006d9b51492b1b3db1bdb7db19af897b34c4b50d7d11cd2914a922ff8e8ac6"),
    (17295910509, "4ff4569bdb3ec165cdac4b1cadf1e33292435519e17f00159a9754582fa67334"),
    (17295473833, "781275b07dcd27de5b8d41cf2ce2f7ec3995bad8390341f828f87e6fb689c3d7"),
    (17321217948, "5894bd8a46f4e8fa773d99dd36618205d8f0d3b703c5747df135fa6b25d8632a"),
    (17328840833, "5a2432eefb7b39c9f023b97ff4c3ca0a0c1c03afbd185865165559c22c7fc63a"),
    (17329552731, "b7c7f0fbc1a823d90f103f24ed749bd67dd8b359a6da63361597d2fd6204cb8f"),
    (17331571359, "3a61c1db27b8c088857a9d91d954d013421d2f9e981b23043db09553cb6b7824"),
    (17332845685, "e6c2c2532ab650c01433aeb42fc4b0d5df5fc954d98939cbe73ce0819b91da97"),
]


def summarize(name, data):
    if name == 'native-adaptation.json':
        return [data['summary'], data['dependency_losses'][:12], data['donor_service_review']]
    if name == 'port-plan.json':
        rows = data['interface_review']
        return [data['summary'], collections.Counter(r['baseline_relation'] for r in rows),
                [r['name'] for r in rows if r['baseline_relation'].startswith('donor-only')]]
    if name == 'control.json':
        return {**data, 'inputs': [r['file'] for r in data.get('inputs', [])]}
    if name in ('compatibility.json', 'donor-layout.json', 'super-compatibility.json',
                'interface-comparison.json', 'recovery-partition-plan.json', 'gate.json'):
        return {k: v if len(str(v)) < 500 else len(v) for k, v in data.items()}


def review_clients(plan, base, donor):
    """Correlate init ELFs with HAL stub names and same-path original dependencies."""
    gaps = [r for r in plan["interface_review"] if r["baseline_relation"].startswith("donor-only")]
    clients = {}
    unseen = []
    unparsed = collections.Counter()
    for part in HARDWARE:
        for entry in base[part]["service_executables"].values():
            if entry["status"] != "parsed":
                unparsed[entry["status"]] += 1
    for part in FRAMEWORK:
        for path, entry in donor[part]["service_executables"].items():
            if entry["status"] != "parsed":
                continue
            bits = entry["bits"]
            original = base[part]["service_executables"].get(path, {})
            comparable = (original.get("status") == "parsed" and original["bits"] == bits
                          and original["machine"] == entry["machine"])
            hardware = names(base, bits, HARDWARE)
            for dep in entry["needed"]:
                for gap in gaps:
                    suffix = (r"(?:-V[0-9]+)?-(?:ndk(?:_platform)?|cpp)\.so"
                              if gap["format"] == "aidl" else r"@[0-9]+\.[0-9]+\.so")
                    if re.fullmatch(re.escape(gap["name"]) + suffix, dep):
                        clients.setdefault(dep, []).append(path)
                if dep in hardware or dep in names(donor, bits, FRAMEWORK):
                    continue
                if dep in names(base, bits, FRAMEWORK):
                    reason = "baseline_provider_only"
                elif comparable and dep in original["needed"]:
                    reason = "also_unseen_in_control"
                else:
                    reason = "unresolved"
                unseen.append([path, bits, dep, reason])
    return {"direct_stub_references": clients, "unseen": unseen,
            "unparsed_hardware": unparsed, "flash_allowed": False}


def review_device_interfaces(reports):
    """Trace vendor AIDL instances to declarations from the original peridot pair."""
    for name in ("target-framework.json", "base-interfaces.json"):
        for part, info in reports[name].items():
            matches = set()
            for path, doc in info["vintf"].items():
                if doc["type"] not in ("framework", "device") or doc["level"]:
                    continue
                for hal in doc["hals"]:
                    if hal["format"] == "aidl" and hal["name"].startswith(("vendor.lineage.health",
                            "vendor.qti.hardware.qconfig", "vendor.xiaomi.")):
                        matches.add(json.dumps([path.rsplit("/", 1)[-1], hal["name"], hal["versions"],
                                                hal["interfaces"], hal["fqnames"]]))
            if matches:
                print(f"::notice title=Original {part}::"+json.dumps([json.loads(m) for m in sorted(matches)])[:6500].replace("%", "%25"))
    for name in ("donor-interfaces.json", "target-framework.json"):
        props = reports[name]["system"]["properties"]
        allowed = {k:v for k,v in props.items() if k.endswith((".version.release", ".version.sdk"))}
        print(f"::notice title=SDK {name}::"+json.dumps(allowed).replace("%", "%25"))


def main():
    reports = {}
    summaries = {}
    for stage, (artifact, digest) in enumerate(STAGES, 1):
        url = f'repos/mishaqp/NothingOS-peridot-Public/actions/artifacts/{artifact}/zip'
        raw = subprocess.check_output(['gh', 'api', url])
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f'Stage {stage} archive mismatch')
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for name in archive.namelist():
                if name.endswith('.json'):
                    reports[name] = json.loads(archive.read(name))
                    result = summarize(name, reports[name])
                    if result is not None:
                        summaries[name] = result
    print("::notice title=Pinned stages 1-8::"+json.dumps(summaries).replace("%", "%25"))

    review_device_interfaces(reports)
    review = review_clients(reports["port-plan.json"], reports["base-native.json"],
                            reports["donor-native.json"])
    print("::notice title=Client review::" + json.dumps(review).replace("%", "%25"))


if __name__ == '__main__':
    main()

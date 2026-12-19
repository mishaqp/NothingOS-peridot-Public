"""Review pinned GitHub Actions reports without extracting files or downloading ROMs."""
import collections
import hashlib
import io
import json
import subprocess
import zipfile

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
        return [data['summary'], data['dependency_losses'][:12], data['donor_service_review'][:5]]
    if name == 'port-plan.json':
        rows = data['interface_review']
        return [data['summary'], collections.Counter(r['baseline_relation'] for r in rows),
                [r for r in rows if r['baseline_relation'].startswith('donor-only')][:10]]
    if name == 'control.json':
        return {**data, 'inputs': [r['file'] for r in data.get('inputs', [])]}
    if name in ('compatibility.json', 'donor-layout.json', 'super-compatibility.json',
                'interface-comparison.json', 'recovery-partition-plan.json', 'gate.json'):
        return {k: v if len(str(v)) < 500 else len(v) for k, v in data.items()}


def main():
    for stage, (artifact, digest) in enumerate(STAGES, 1):
        url = f'repos/mishaqp/NothingOS-peridot-Public/actions/artifacts/{artifact}/zip'
        raw = subprocess.check_output(['gh', 'api', url])
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f'Stage {stage} archive mismatch')
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for name in archive.namelist():
                if name.endswith('.json'):
                    result = summarize(name, json.loads(archive.read(name)))
                    if result is not None:
                        message = json.dumps(result, ensure_ascii=True)[:3500].replace('%', '%25')
                        print(f'::notice title=Stage {stage} {name}::{message}')


if __name__ == '__main__':
    main()

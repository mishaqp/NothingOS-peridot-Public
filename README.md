# NothingOS-peridot-Public

Experimental, community research for POCO F6 (peridot). **No flashable ROM exists.**

[Текущий статус порта и результаты проверок](PORT_STATUS.md)

## Baseline
- Donor: NothingOS 5.0 marble B006.7 (Android 17 / SDK 37 in system properties).
- Target reference: official crDroid 13.1 (Android 17) peridot, 2026-11-08, pinned SHA-256.
- Preserve target-specific boot, vendor, firmware, modem and security partitions. No donor images are merged or distributed.

## Port work

See the [verified baseline and native dependencies](docs/STAGE_9.md),
[SELinux adaptation](docs/POLICY_EXPERIMENT.md), [Android 17 VINTF checks](docs/VINTF_PREFLIGHT.md),
[framework and device integration](docs/FRAMEWORK_CLIENTS.md),
[peridot hardware](docs/PERIDOT_DEVICES.md), [partition layout](docs/PERIDOT_STORAGE.md),
[KyneOS and recovery audit](docs/KYNE_AUDIT.md)
and [OrangeFox full OTA requirements](docs/ORANGEFOX_PORT.md).
The target is one signed A/B OTA ZIP. No workflow in this repository creates
an installer. The donor security patch level predates that of the pinned
peridot reference. Do not claim a newer patch level in the metadata.

## Cloud inspection
Open [Actions → Firmware metadata analysis](https://github.com/mishaqp/NothingOS-peridot-Public/actions/workflows/firmware-analysis.yml), select Run workflow. Downloads fixed public inputs onto a temporary runner and uploads only a JSON report. If a host rejects downloads or files are invalid, the run fails; review logs. Do not execute anything from either archive.

The report compares OTA metadata, payload partitions, sizes and hypothetical group limits. It is not a bootability verdict and does not verify VINTF, SELinux, AVB or HAL compatibility.

## Local tests
```sh
python3 -m unittest discover -s tests -v
```

For the complete local checks, put Android 17 avbtool, OpenSSL, the
[pinned policy tools](docs/POLICY_EXPERIMENT.md), Android Build Tools
and JDK tools on PATH. The SDK test uses a disposable code-free APK.
See [Toolkit CI](.github/workflows/ci.yml) for tool setup.

```sh
python3 -m unittest discover -s tests -p '*_integration.py' -v
python3 tests/camera_compiler_smoke.py "$(command -v secilc)"
```

See [stage 9 results](docs/STAGE_9.md), [sources](docs/SOURCES.md) and [roadmap](docs/ROADMAP.md). No proprietary images or flash packages in this repository.

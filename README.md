# NothingOS-peridot-Public

Experimental, community research for POCO F6 (peridot). **No flashable ROM exists.**

## Baseline
- Donor: NothingOS 5.0 marble B006.7 (Android 17 claimed; runtime unverified).
- Target reference: official crDroid 13.1 (Android 17) peridot, 2026-11-08, pinned SHA-256.
- Preserve target-specific boot, vendor, firmware, modem and security partitions. No donor images are merged or distributed.

## Cloud inspection
Open [Actions → Firmware metadata analysis](https://github.com/mishaqp/NothingOS-peridot-Public/actions/workflows/firmware-analysis.yml), select Run workflow. Downloads fixed public inputs onto a temporary runner and uploads only a JSON report. If a host rejects downloads or files are invalid, the run fails; review logs. Do not execute anything from either archive.

The report compares OTA metadata, payload partitions, sizes and hypothetical group limits. It is not a bootability verdict and does not verify VINTF, SELinux, AVB or HAL compatibility.

## Local tests
```sh
python3 -m unittest discover -s tests -v
```

See [stage 9 results](docs/STAGE_9.md), [sources](docs/SOURCES.md) and [roadmap](docs/ROADMAP.md). No proprietary images or flash packages in this repository.

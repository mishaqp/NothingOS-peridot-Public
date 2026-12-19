# Historical port adaptation plan — 2026-12-19

This records the initial interface scan. See [current status](../PORT_STATUS.md)
and [roadmap](ROADMAP.md) for subsequent checks and unresolved issues.

Source: completed [interface research run 50502944328](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50502944328), artifact 17321217948 (archive SHA-256 5894bd8a46f4e8fa773d99dd36618205d8f0d3b703c5747df135fa6b25d8632a).

## Observed static triage
- Target FCM: 8.
- 106 of 308 selected donor HAL name+format declarations found; 202 name+format gaps, including 35 with same name and a different transport.
- Examples: audio effects and Bluetooth (donor AIDL, target HIDL); GNSS, NFC, radio config and Wi-Fi supplicant (donor HIDL, target AIDL).
- All 7 reverse-direction names seen. No duplicate init service names across parsed donor framework and target vendor/odm.
- Target SELinux version 202604; donor mapping filename 202604.cil exists. Platform/vendor policy files exceeding the reader cap were not hashed; compilation not performed.
- Earlier super size arithmetic leaves 1,974,026,240 bytes under the declared target group limit.

## Next implementation gate
1. Compare missing declarations to the verified matching crDroid framework (system/product/system_ext) with the same target vendor/odm. The new workflow reuses pinned donor metadata, avoiding a repeat donor download.
2. Prioritize donor-only requirements and transport mismatches; inspect real consuming clients and exact VINTF instance/version identifiers. Never delete or weaken requirements automatically.
3. Preserve peridot hardware, firmware and boot partitions. Keep SELinux enforcing; require policy compile and actual libvintf checks before proposing configuration patches.
4. Only after these checks, design a minimal local-only candidate with recovery and manual test approval.

No proprietary binaries or images are published. Name matching does not establish a working HAL, and the absence of a parsed name is not proof of missing hardware support. Prior artifacts expire; the cross-run workflow requires the exact pinned metadata or a new reviewed analysis.

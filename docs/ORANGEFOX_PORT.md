# OrangeFox installation target

Target: POCO F6 (peridot), an A/B full OTA ZIP suitable for a compatible OrangeFox build. This repository does not publish proprietary ROM data, installer ZIPs or unverified images.

The workflow uses the exact verified original crDroid 13.1 full OTA as reference and verified donor super metadata. It checks the original payload metadata and file SHA-256 properties and the streaming ZIP offsets. It derives the intended dynamic partition size plan from the real peridot OTA manifest, retaining all hardware partitions from the peridot base. The three donor framework partitions are candidates, not approved images. A successful report cannot establish OrangeFox runtime acceptance or bootability.

[Stage 9](STAGE_9.md) resolved the stage 6 host compiler mismatch.
The full unadapted hybrid still fails policy compilation. No permissive policy
or signature bypass is permitted.

Before generating any recovery package:
- Verify the user-installed exact crDroid build, exact OrangeFox peridot version and slot/snapshot state, using read-only diagnostics.
- Resolve HAL/client and split-policy compatibility, confirm kernel and device-specific firmware.
- Ensure AVB and OTA signing are correct for the supported device and recovery; do not copy donor boot, firmware, AVB chain or raw super.
- Review actual security patch level and rollback constraints. Do not falsify patch-level metadata.
- Generate from correct target-files with Android release tools, not by inserting donor images into an existing signed OTA ZIP.
- Verify payload, partition group/snapshot capacity, installation checks, and recovery acceptance before any on-device trial; provide a fallback backup/recovery plan.

References:
- https://source.android.com/docs/core/ota/ab/ab_implement
- https://android.googlesource.com/platform/build/+/5e08b04d6f/tools/releasetools/ota_utils.py
- https://android.googlesource.com/platform/system/update_engine/+/refs/heads/main/payload_generator/payload_properties.cc

## Local manifest comparison

For an independently generated, private full OTA, run the existing check with
the pinned stage 3 report and the expected digest of the candidate.

```sh
python3 -m tools.recovery_preflight base.zip super-compatibility.json --out output \
  --candidate local.zip --candidate-sha256 "$EXPECTED_SHA256"
```

This checks SDK 37, exact device name, declared patch date, partition set,
sizes and SHA-256 values in the manifest. It requires the reference dynamic
group membership and limits. The reported `remaining_group_bytes` excludes
snapshot overhead. Only the three framework candidates
can change without separate AVB review of vbmeta and vbmeta_system.
For a supplied candidate, the check also reconstructs each protected partition
in a private temporary directory and compares its digest and size to the
pinned reference. Unsupported payload operations abort the check. The
`verified_protected_partitions` list excludes the framework and the two
AVB review exceptions. This does not verify signatures or rollback indexes.
Use `--verify-control` to exercise the same logic against the unmodified OTA. Never change declared dates to conceal an older framework.

[Run 50547806004](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50547806004)
reconstructed all 33 protected partitions from the original 38-partition
crDroid payload. These include boot, init_boot, vendor_boot, dtbo, recovery,
system_dlkm, vendor_dlkm, modem, vendor and odm. No candidate OTA was tested.

# OrangeFox installation target

Target: POCO F6 (peridot), an A/B full OTA ZIP suitable for a compatible OrangeFox build. This repository does not publish proprietary ROM data, installer ZIPs or unverified images.

The workflow uses the exact verified original crDroid 13.1 full OTA as reference and verified donor super metadata. It checks the original payload metadata and file SHA-256 properties and the streaming ZIP offsets. It derives the intended dynamic partition size plan from the real peridot OTA manifest, retaining all hardware partitions from the peridot base. The three donor framework partitions are candidates, not approved images. A successful report cannot establish OrangeFox runtime acceptance or bootability.

Stage 6 control policy compilation failed on Ubuntu secilc 3.9 (exit 255, one diagnostic containing "invalid"), even with original crDroid inputs. The hybrid test was not run; the problem could be compiler behavior or policy input selection. Do not treat this as a passed policy check or confirmed ROM incompatibility. No permissive policy or signature bypass is permitted.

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

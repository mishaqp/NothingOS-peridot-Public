# Interface compatibility triage

The donor's system/product/system_ext are compared against the pinned peridot baseline's vendor/odm. The full OTA partition extractor verifies operation and reconstructed image hashes; unknown operations, incomplete extents and hash mismatches fail closed. No images are mounted or uploaded. Only derived XML HAL descriptors, policy hashes/version and service declarations are exported as JSON.

This is NOT checkvintf or a SELinux policy compile. A missing HAL name is a triage lead, not a proven incompatibility; optionality, target level, APEX/SKU manifests, versions, interfaces and regex instances need further resolution. Missing directory listings are explicitly recorded. Native ELF dependencies, kernel requirements, verified boot and runtime are not validated.

Sources:
- https://android.googlesource.com/platform/system/update_engine/+/android17-release/update_metadata.proto
- https://source.android.com/docs/core/architecture/vintf/objects
- https://source.android.com/docs/core/architecture/vintf/comp-matrices

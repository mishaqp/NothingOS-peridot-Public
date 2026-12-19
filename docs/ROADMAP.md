# Nothing OS for peridot

Experimental research project; no flashable builds yet.

## Phase 1
- Identify donor firmware and exact Android version.
- Compare partition layout, VINTF manifests, ABI, SELinux policies and framework dependencies against stock peridot firmware.
- Keep target bootloader, modem, kernel and hardware-specific partitions unchanged during initial research.
- Do not distribute proprietary firmware without permission.

## Phase 2
- Develop reproducible image extraction and compatibility patches.
- Validate AVB, dynamic partition sizes and filesystem metadata before any device test.
- Require manual review and recovery plan before flashing.

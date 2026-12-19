# Stage 6: split policy compilation (no flashable output)

Stage 5 run 50533922404 produced artifact 17328840833. The previous name/format triage is not compatibility validation. Of the 202 unmatched declarations, 187 also appear unmatched in the original crDroid framework comparison. The other 15 declarations are donor-specific in the scanned metadata (camera, face, fingerprint, charge, crypto, sensors, stability, thermal, Wi-Fi and NFC). They require actual client/dependency investigation, not deletion of declarations.

This workflow extracts verified control policy inputs from the pinned peridot OTA, then attempts to compile with host secilc and neverallow checking enabled. Only if the control compiles does it download the pinned donor again and try mixed framework/peridot policy. It preserves stock target hardware inputs and performs no mutation. Full CIL and compiled policies remain temporary and are not uploaded. Reports contain hashes and derived diagnostics. No raw compiler diagnostic text is published.

Selection follows the standard Android 17 init split-policy path, including the vendor mapping and genfs label version. OEM-specific unselected fragments are listed for review. The host compiler is not necessarily the Android compiler and may be unable to parse new Android syntax; a failed control result is indeterminate, not a donor incompatibility. Even a successful hybrid compile does not prove runtime labels, VINTF, APEX/SKU, AVB or boot compatibility. Neverallow checks stay enabled; no permissive or security bypass is added. No flashable artifact.

References:
- https://android.googlesource.com/platform/system/core/+/refs/tags/android-17.0.0_r1/init/selinux.cpp
- https://android.googlesource.com/platform/system/sepolicy/+/refs/tags/android-17.0.0_r1/Android.bp
- https://source.android.com/docs/core/architecture/vintf/match-rules

## Stage 9 compiler comparison

The workflow compares the distribution toolchain with Android 26Q2 on
the same control tree. The Android compiler is built from the SHA-256
pinned source archive at AOSP snapshot
[a8c5e74](https://github.com/LineageOS/android_external_selinux/commit/a8c5e74f85f869bf236a01ba24181b78f5e39a52)
using the matching static libsepol. Reproduce in a fresh directory with
GCC, make, flex, m4, curl and tar installed.

```sh
out=$(mktemp -d)
bash tools/build_android_secilc.sh "$out"
export PATH="$out:$PATH"
```

The Android compiler determines whether the hybrid step runs. Both
compilers use policy version 30, MLS, and neverallow checking. Reports
include bounded diagnostic locations as zero-based input index, one-based
line and an allowlisted statement kind. Read the control and hybrid
statuses in the report even when Actions completes successfully.

When the original compiles and the full hybrid fails, the workflow reports
unresolved access-vector identifiers and checks the six other mixed framework
combinations using whole partition policy trees. This is diagnostic only.
It keeps the peridot vendor and odm inputs in all cases. Flat statement
matching is a limited heuristic and never authorizes generating rules.

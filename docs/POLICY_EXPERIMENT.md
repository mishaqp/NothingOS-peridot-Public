# Android 17 split policy compilation

## Original stage 6

Stage 5 run 50533922404 produced artifact 17328840833. The previous name/format triage is not compatibility validation. Of the 202 unmatched declarations, 187 also appear unmatched in the original crDroid framework comparison. The other 15 declarations are donor-specific in the scanned metadata (camera, face, fingerprint, charge, crypto, sensors, stability, thermal, Wi-Fi and NFC). They require actual client/dependency investigation, not deletion of declarations.

The workflow extracts verified control policy inputs from the pinned peridot OTA, then attempts to compile with host secilc and neverallow checking enabled. Only if the control compiles does it download the pinned donor again and try mixed framework/peridot policy. Adaptation edits temporary copies of the donor framework and separately tests stricter copies of the peridot policy. Original peridot hardware inputs stay unchanged. Full CIL and compiled policies remain temporary and are not uploaded. Reports contain hashes and derived diagnostics. No raw compiler diagnostic text is published.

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
line and an allowlisted statement kind. The workflow records the original and adapted outcomes separately.
Early experimental runs could complete successfully even with failed compilation.
The current gate requires a successful control and effective hybrid, and keeps
`flash_allowed` false.

When the original compiles and the full hybrid fails, the workflow reports
unresolved access-vector identifiers and checks the six other mixed framework
combinations using whole partition policy trees. This is diagnostic only.
It keeps the peridot vendor and odm inputs in all cases. Flat statement
matching is a limited heuristic and never authorizes generating rules.

## Stage 10 device adaptation

[Run 50546696708](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50546696708)
rejected every nonempty subset of unmodified donor framework partition
policies. It found one undeclared type in the full hybrid's access rules,
`vendor_hal_camerapostproc_xiaomi_hwservice`. No selected declaration in
the control or extra framework files supplied this label.

[Run 50547336627](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50547336627)
verified that the selected CIL uses it only for hwservice lookups and that
the collected service contexts do not bind it. The [compatibility fragment](../policy/peridot_camera_compat.cil)
declares an isolated type and forbids domain registration. It grants no
permissions, creates no camera service, and does not redirect the client to
another HAL. The camera lookup path needs hardware testing. This resolved
the reference but did not by itself produce a compiling policy.

The compiler smoke test requires the synthetic unresolved lookup to fail,
then checks that adding the fragment compiles and a registration attempt
fails a neverallow assertion. No compiler invocation disables neverallow
checking. This covers the assertions present in the supplied device CIL
and the added guard. A source build can contain further assertions.

[Run 50547939922](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50547939922)
identified two colliding sysfs genfscon entries after resolving the camera
reference. For an exact filesystem and path collision, the private trial
keeps the original vendor or odm context and removes only the conflicting
framework label in the scratch copy. It preserves access rules and leaves
the peridot inputs intact. The next compiler phase reported neverallow
violations. Counts of diagnostic keywords can include both an assertion
heading and its printed statement. Use the indexed assertion summary for
the number of actual failed checks.

### Conflicting permissions

[Run 50548597187](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50548597187)
reported 14 failed assertions after preserving the two peridot labels.
The compiler printed 72 matching access rules. The first summary counted
target names and classes independently. A rule can match multiple assertions.
[Run 50550221588](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50550221588)
rejected the initial pairing at platform line 26529. The checker now records
each joint target and class instead of assuming one class per target.

The control itself compiled, but the policy database contained **9 permissive
domains**. libsepol accepted 2,367 unique labels from 15 context files. The
workflow measures the original control separately from a stricter private
trial. It removes only complete `typepermissive` statements in the trial.
Any required edit to hardware policy prevents staging an overlay for unchanged
vendor/odm. The gate continues to report failures on the original baseline.

[Run 50551612758](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50551612758)
measured the following pairs on the actual inputs.

| Target | Class | Matches |
| --- | --- | ---: |
| `su_202604` | `tcp_socket` | 60 |
| `coredump_file_202604` | `file` | 5 |
| `coredump_file_202604` | `dir` | 1 |
| `ashmem_libcutils_device_202604` | `chr_file` | 4 |
| `debugfs_tracing_debug_202604` | `file` | 1 |
| `vendor_hal_camerapostproc_xiaomi_hwservice` | `hwservice_manager` | 1 |

The [restriction generator](../tools/policy_conflicts.py) requires this
reviewed set of pairs. For each recognized assertion it keeps the prohibited
source set, intersects the prohibited targets with the reported object,
and uses only permissions present in both statements. It adds CIL `deny`
rules to the private framework copy. These subtract access at compile time.
The original assertions remain in place and the compiler checks them again.
The synthetic compiler tests check that access for another source, target or
permission survives. Runtime effects on HALs, shared memory, diagnostics
and camera clients still require investigation on peridot.

### Outcome on the pinned images

| Trial | secilc | Permissive domains | Valid unique contexts |
| --- | --- | ---: | ---: |
| Original crDroid | compiled | 9 | 2,367 / 2,367 |
| Stricter control copy | compiled | 0 | 2,367 / 2,367 |
| Original hybrid | failed, unresolved camera label | unknown | unchecked |
| Adapted hybrid including stricter vendor policy | compiled | 0 | 2,398 / 2,398 |

The stricter control removes one permissive declaration from system, two
from system_ext and six from vendor. Only the six in vendor remain in the
hybrid inputs. With the registration guard, two reconciled genfs labels
and 14 grouped CIL restrictions, the stricter hybrid compiled with all
supplied assertions enabled. No binary from the original vendor partition
was replaced. **The workflow failed its final check as intended.** The
original control has permissive domains and an unchanged vendor CIL cannot
reproduce the stricter result. No overlay was staged. The local reproduction
below ends with that same nonzero gate status on the pinned archives.

A source build of peridot with enforcing device policy is required.
Recheck its policy, labels, HAL behavior, vendor signatures and protected
partition digests independently. Compiling a scratch policy does not prove
that init will load it from a real boot chain.

## Local, private framework changes

Use only the [pinned archives](SOURCES.md) on a private host. Keep
`BASE_ZIP` and `DONOR_ZIP` outside the checkout. Install e2fsprogs,
erofs-utils and the host build dependencies above, then run in Bash
from the repository root with a private temporary directory and enough
room for the sparse donor super and extracted partition.

```bash
set -eu
w=$(mktemp -d)
mkdir "$w/results"
bash tools/build_android_secilc.sh "$w/compiler"
export PATH="$w/compiler:$PATH"
python3 -m tools.policy_preflight base --archive "$BASE_ZIP" --work "$w" --framework "$w/base"
python3 -m tools.policy_preflight compile --work "$w" --framework "$w/base" --target "$w/base" --output "$w/results/control.json"
python3 -c 'import json,sys; sys.exit(json.load(open(sys.argv[1]))["status"] != "compiled")' "$w/results/control.json"
python3 -m tools.policy_preflight donor --archive "$DONOR_ZIP" --work "$w" --framework "$w/donor"
python3 -m tools.policy_preflight compile --work "$w" --framework "$w/donor" --target "$w/base" --output "$w/results/hybrid.json"
python3 -m tools.policy_adaptation "$w" "$w/results" --private-overlay
python3 -m tools.policy_gate "$w/results"
```

Use a new work and results directory for every run. The gate checks that
the adaptation report names the current control and hybrid compilation IDs.
The adaptation expects the unmodified hybrid failure on these pins.
Staging requires successful final compilation, validated labels, zero permissive
domains and no hardware policy edits. The private output at `$w/overlay`, when
available, contains only changed framework CIL files
and the additional VINTF matrix in logical partition paths. Keep all of
`$w` private. The runner deletes its private copies and publishes only
diagnostics and hashes. The local commands preserve both original ZIPs.
Do not flash the directory. A future target-files build must reproduce
file labels and permissions, regenerate policy digests and precompiled
policy, check boot-time selection and sign all affected artifacts.


## Synthetic end-to-end checks

After building the pinned tools, run the integration fixture from the checkout.

```sh
python3 -m unittest discover -s tests -p policy_compiler_integration.py -v
```

The same assertions are exercised on a framework-only case and a case that
requires editing a hardware declaration. The second case must leave no overlay.
The checker reads the binary policy with libsepol. It never loads it into the
kernel. Label validation does not exercise domain transitions at boot.

## Tracing permissive declarations to the build configuration

The public [peridot BoardConfig](https://github.com/crdroidandroid/android_device_xiaomi_peridot/blob/c3000231e21c0a8da00cd08a8583fa3d9617baf6/BoardConfig.mk#L206-L228)
selects pineapple and includes the Qualcomm vendor policy. No direct
`permissive` statement was found in the 47 device-local TE files in that
revision. The [November manifest](https://github.com/crdroidandroid/android/blob/823087de2860e9fb1f1cd7ce8493693ace73e7ad/snippets/lineage.xml#L81-L96)
links the vendor selection makefile. It maps [pineapple to the 6.1 family](https://github.com/LineageOS/android_hardware_qcom-caf_common/blob/3100e16041d34c9720d2591fd0492b6516fac9a2/qcom_defs.mk#L14)
and [selects the sm8650 policy directory](https://github.com/LineageOS/android_hardware_qcom-caf_common/blob/3100e16041d34c9720d2591fd0492b6516fac9a2/os_pickup_sepolicy_vndr.mk#L9-L10).
This is the upstream directory name used by the peridot configuration.
The hardware and kernel remain those of peridot.

The [vendor makefile](https://github.com/LineageOS/android_device_qcom_sepolicy_vndr/blob/3d37d21988dcc27bacefc37bb469b628d5790322/SEPolicy.mk#L26-L47)
includes test policy directories only for userdebug or eng. The
[generic tests](https://github.com/LineageOS/android_device_qcom_sepolicy_vndr/tree/3d37d21988dcc27bacefc37bb469b628d5790322/generic/vendor/test)
and [QVA tests](https://github.com/LineageOS/android_device_qcom_sepolicy_vndr/tree/3d37d21988dcc27bacefc37bb469b628d5790322/qva/vendor/test)
contain six candidate declarations. The [device policy](https://github.com/crdroidandroid/android_device_crdroid_sepolicy/blob/b5b91f8e77e99a310109a630b40153eeb35083d7/common/sepolicy.mk#L12-L16)
contributes private system_ext rules including the conditional
[backuptool](https://github.com/crdroidandroid/android_device_crdroid_sepolicy/blob/b5b91f8e77e99a310109a630b40153eeb35083d7/common/private/backuptool.te#L9-L11)
and [recovery](https://github.com/crdroidandroid/android_device_crdroid_sepolicy/blob/b5b91f8e77e99a310109a630b40153eeb35083d7/common/private/recovery.te#L1-L4)
declarations. The [platform su declaration](https://github.com/crdroidandroid/android_system_sepolicy/blob/7b39d96034a43483e677206a40eb39ce774cb27b/private/su.te#L141-L146)
is outside the preceding debug macro in this snapshot.

These are source hypotheses based on revisions available by the end of
8 November UTC. The exact build manifest and any local changes are unknown.
The [comparison](../tools/policy_sources.py) checks the selected split CIL
against the public sets per partition after the signature check. It reports
counts, exact set equality and selected build types. An unknown domain never
matches solely because the counts agree. It neither edits the policy nor
identifies an active boot-time policy. Run on the [pinned crDroid input](SOURCES.md)
with the tools from the [signature workflow](../.github/workflows/trust-audit.yml).

```sh
w=$(mktemp -d)
python3 -m tools.trust_audit "$BASE_ZIP" --work "$w" --check-policy-sources
```

[Run 50553792799](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50553792799)
found all six expected vendor declarations and the expected platform
declaration. All five partitions reported the `user` build type. The
observed CIL therefore warrants checking the actual build inputs even
when the advertised build type appears suitable.

The first system_ext hypothesis matched only one of two declarations.
It included a recovery-only declaration for a normal-boot policy and
missed the [additional QSSI source directory](https://github.com/LineageOS/android_device_qcom_sepolicy_vndr/blob/3d37d21988dcc27bacefc37bb469b628d5790322/SEPolicy.mk#L12-L14).
The revised comparison uses `backuptool` and the conditional
[qti-testscripts declaration](https://github.com/LineageOS/android_device_qcom_sepolicy/blob/a8385f33b31aac5ba7f001413f4d67c7c9bf632e/generic/private/qti-testscripts.te#L28-L35).
The source references identify public policy inputs for review. No upstream
files were incorporated into this repository.

[Run 50554159442](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50554159442)
confirmed exact set equality for all five selected partitions. The control
has one explicit permissive declaration in system, two in system_ext, six in
vendor, none in product or odm. These nine declarations agree with the
libsepol count on the compiled control. This narrows the source review to
specific files. It does not establish that the public revisions generated
the OTA or that changing the reported build type will change the policy.
For a reproducible build, verify the actual policy build variant, exclude
debug-only inputs from the release, check any unconditional declarations
at source, then repeat strict compilation and compare all hardware bytes.
Do not edit the advertised properties to simulate a production build.

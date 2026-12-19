# Peridot Android 17 compatibility check

The VINTF workflow uses Google Android CI build 17174557 for
`aosp_cf_x86_64_only_phone-userdebug`. [Discovery run 50546751310](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50546751310)
read the platform properties (Android 17, SDK 37) and computed the hash
before any host tool was run. The workflow pins the complete
`otatools.zip` by SHA-256. No Cuttlefish device partitions are used.

## Reproduce privately

Use a fresh private directory with enough free space for the pinned
archives, sparse super reconstruction, partition copies and APEX extraction.
Follow the host package setup and the verified tool download in
[the workflow](../.github/workflows/vintf-preflight.yml). Point `w` at that
directory with the verified host tools extracted to `$w/host`. Start in the
repository root with both pinned ZIPs in that directory.

```sh
python3 -m tools.vintf_inputs base "$w/base.zip" "$w/base" --boot --apex
python3 -m tools.vintf_inputs donor "$w/donor.zip" "$w/donor" --apex
python3 -m tools.vintf_preflight "$w" "$w/host"
```

By default both ZIPs are retained. The ephemeral runner passes `--consume`
to remove temporary copies once the pinned input is unpacked. Keep the
entire working directory private, including extracted XML, APEX and boot.
The workflow removes it and uploads no files.

## Interpreting the results

The baseline uses the original peridot partitions. The hybrid changes
system, product and system_ext together. Both use the same verified
peridot boot kernel release and embedded IKCONFIG, vendor and odm.
`apexd_host` prepares the /apex view and `checkvintf --check-compat`
evaluates the default SKU and detected SKU manifest combinations.
Shipping API level comes from the device vendor properties.

Read the per-variant status in Actions. Exit 0 with COMPATIBLE and exit 65
with INCOMPATIBLE are distinct from a checker error. A run with missing
kernel, shipping level or APEX coverage is incomplete. Even complete checks
are limited to these offline inputs. An OTA lacks the original target-files
SKU build flags and does not establish which SKU is active on a given phone.
Passing does not test Binder clients, hardware behaviour, boot or installation.

References
- [AOSP target-files checks](https://github.com/aosp-mirror-neo/platform_build/blob/5ce6f787337d0223710bf7d4a16dbe6d2a35f777/tools/releasetools/check_target_files_vintf.py)
- [Android 17 libvintf](https://android.googlesource.com/platform/system/libvintf/+/android-17.0.0_r1/check_vintf.cpp)

## Peridot-specific extension

[Run 50546993203](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50546993203)
passed the original peridot control and reported 11 unused AIDL instances
for the unmodified hybrid. [Run 50547575056](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50547575056)
traced those instances to original peridot matrices and device manifests.
The [additional matrix](../port/system/etc/vintf/compatibility_matrix.peridot.xml)
uses the exact versions supplied by this vendor/odm pair, including
QConfig 5, display feature 2 and Lineage health 2. The AON service
uses the instance `miaonservicehal`.

The adapted trial requires the observed missing instances to match the
extension and checks each name, instance and version against the device
manifests. It stages the new XML alongside the donor matrices in a private
copy. No existing matrix or HAL is replaced. This addresses framework
declarations only. The 15 donor-specific declarations in the earlier name
scan still merit client testing, including camera and biometrics.

[Run 50547682305](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50547682305)
used the peridot kernel `6.1.174-g0edbd843260b`, embedded configuration,
first API level 34 and the default SKU. Android checkvintf returned the following
results on the same runner.

| Framework | APEX modules | Result | Exit |
| --- | ---: | --- | ---: |
| Original peridot | 42 | COMPATIBLE | 0 |
| Unmodified donor | 44 | INCOMPATIBLE | 65 |
| Donor plus the peridot matrix | 44 | COMPATIBLE | 0 |

[Run 50548225580](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50548225580)
reproduced all three results after extending the search to legacy ODM SKU
manifest locations. Only the default SKU was present in these inputs.

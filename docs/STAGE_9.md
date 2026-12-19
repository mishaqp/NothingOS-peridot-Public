# Stage 9 — control comparisons and APEX providers

The [pinned review](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50545677020)
verified all eight GitHub artifact ZIP digests before reading JSON in memory.
Run `python3 -m tools.stage_review` with GitHub Actions read access while
the original artifacts are retained. If expired, regenerate and review the
reports before updating pins. The review does not download any firmware.

| Stage | Actions run | Evidence |
| --- | --- | --- |
| 1 | 50451869920 | Original peridot OTA reference and donor archive inventory |
| 2 | 50452998961 | 49 donor entries, observed archive hash rather than a publisher signature |
| 3 | 50453597133 | 12 sparse segments, three framework candidates only |
| 4 | 50502944328 | FCM 8, policy mapping 202604 present, seven reverse names seen |
| 5 | 50533922404 | 202 name/format gaps, 187 shared with control, 15 donor-only |
| 6 | 50536750636 | Control failed with exit 255, hybrid skipped |
| 7 | 50540817334 | 1,974,026,240 bytes of group headroom before snapshots. Donor SPL 2026-09-01 precedes base 2026-11-01 |
| 8 | 50543670203 | 87 hardware service ELFs parsed, no library name losses. 38 unsupported or outside partition, 28 unreadable or non-ELF |

## Native adaptation decision

12 of 13 unseen service/library pairs also occur at the same path,
partition, ELF class and machine in crDroid with the same missing name.
The remaining pair is `/system/bin/mediaserver64` and `libicu.so`.
No parsed donor init executable directly needed an Android HAL stub matching
the 15 donor-only declarations under the tested naming conventions.
This leaves Java, Binder lookups, dynamic loading and indirect clients open.
Keep the peridot HALs. Do not remove matrix entries or introduce shims from
these observations.

The APEX workflow scans system, system_ext and product, including
compressed packages. It checks the lib64 ELF class, machine and SONAME
with host readelf. It does not mount images or run donor code.
[Run 50546413296](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50546413296)
found all seven distinct libraries across 42 packages inspected. Some packages
had no readable lib64 listing. Google compressed APEX files with a plain
`.apex` suffix were recognized by the `original_apex` member.

| Matching AArch64 names | Package |
| --- | --- |
| libicu.so | com.android.i18n.apex |
| libnativeloader.so, libsigchain.so | com.google.android.art_compressed.apex |
| libstatspull.so, libstatssocket.so | com.google.android.os.statsd_compressed.apex |
| libnetd_resolv.so, libnetd_updatable.so | com.google.android.tethering_compressed.apex |

Keep these APEX packages intact. Runtime namespace visibility, activation
on the device and symbol versions remain open.

## SELinux compiler correction

[Run 50546094538](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50546094538)
isolated the failure in the unmodified control to Ubuntu's unsupported
`functionfs_seclabel` policy capability at line 13. The Android 26Q2
compiler built with matching libsepol compiled the original inputs with
neverallow checks enabled. The full hybrid failed to resolve an allow
statement in the donor platform policy at line 86000. See
[the compiler experiment](POLICY_EXPERIMENT.md) for reproduction details.

## Installation boundary

Keep boot, kernel modules, firmware, vendor, odm and the device trust chain
specific to peridot. No installer is generated. A single OrangeFox full A/B
OTA still requires a supported SPL combination, enforcing policy on the phone,
correct target-files and signing, snapshot space and device testing. See the
subsequent [Android 17 VINTF results](VINTF_PREFLIGHT.md), [policy trials](POLICY_EXPERIMENT.md)
and [protected partition comparison](ORANGEFOX_PORT.md).

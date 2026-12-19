# Firmware research inputs (2026-12-19)

- Donor: https://pixeldrain.com/u/KeCM4bb6 — page title NothingOS-5.0-Marble-B006.7-sert4h.zip; Android 17 and SDK 37 confirmed in system build properties in [run 50547575056](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50547575056). Observed SHA-256: `25a6f438022f19ea14f62e1c07c6c30ddea65ca410d102c5db19a08c8c5e75d8`. Publisher authentication and redistribution permission unknown.
- Target reference: https://crdroid.net/peridot/13 — crDroid 13.1, Android 17, POCO F6, 2026-11-08 (pinned reference, not necessarily user's exact installed build).
- Archive: https://sourceforge.net/projects/crdroid/files/peridot/13.x/crDroidAndroid-17.0-20261108-peridot-v13.1.zip/download
- Published SHA-256: ca30b3021a3da688c6277eb07460a2a04d4dbf04aa4eb29661a49572c3e2e071
- Firmware requirements: https://crdroid.net/peridot/13/install — lists Global OS3.0.6.0.WNPMIXM; also states required firmware is included in ROM. No separate firmware flash is requested here.
- Payload schema: https://android.googlesource.com/platform/system/update_engine/+/android17-release/update_metadata.proto — v2 manifest partitions field 13, partition name 1, old/new info 6/7, dynamic groups 15.

POCO F5 and F6 have different SoCs and device-specific firmware. Same Android version is necessary for this experiment but not sufficient. Never substitute marble boot, recovery, vendor, odm, modem, vbmeta or other hardware partitions. System/product/system_ext are candidates for **research**, not approved replacements. Next: extract images in a disposable workspace and compare VINTF, native dependencies, SELinux, AVB and filesystem layouts. Do not copy or publish proprietary binaries.

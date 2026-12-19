# Super image research

The verified donor archive has 12 independently sparse segments (images/super.img.0 through .11), each representing the same 9,663,676,416-byte address space. Never concatenate their expanded lengths or flash donor super.

The cloud workflow overlays RAW/FILL data at logical offsets, preserves DONT_CARE holes, rejects overlaps, checks LP geometry/header/table SHA-256, reads metadata slot 0, and extracts only system/product/system_ext into temporary files. It reports sizes, hashes, filesystem signatures and selected build properties when host readers support the format. No donor binary is executed, no filesystem is mounted, and no image is uploaded.

Target reference is the verified crDroid 13.1 peridot payload from [initial analysis run 50451869920](https://github.com/mishaqp/NothingOS-peridot-Public/actions/runs/50451869920), SHA-256 ca30b3021a3da688c6277eb07460a2a04d4dbf04aa4eb29661a49572c3e2e071. Target OTA declares qti_dynamic_partitions maximum 9,122,611,200 bytes. The capacity experiment retains the peridot odm, vendor, system_dlkm, vendor_dlkm sizes and replaces only the three system candidates in arithmetic, not in an image. This is not a physical super or snapshot verification.

Format references:
- https://android.googlesource.com/platform/system/core/+/main/libsparse/sparse_format.h
- https://android.googlesource.com/platform/system/core/+/main/fs_mgr/liblp/include/liblp/metadata_format.h

No flashable output, no AVB changes, no runtime compatibility guarantee. If donor layout is unsupported or ambiguous, the analyzer fails or flags review rather than silently assuming the layout.

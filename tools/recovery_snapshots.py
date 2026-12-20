"""Stage original, restrictive sideload checks for pinned Android 17 QPR2 sources.

No network, git commands, shell, recovery binaries, images or device I/O.
Output is a new private directory containing just the seven changed source files.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat


ENGINE = "system/update_engine"
FS = "system/fs/fs_mgr"
DYNAMIC = ENGINE+"/aosp/dynamic_partition_control_android.cc"
CLEANUP = ENGINE+"/aosp/cleanup_previous_update_action.cc"
ATTEMPT = ENGINE+"/aosp/update_attempter_android.cc"
SIDELOAD = ENGINE+"/aosp/sideload_main.cc"
VERIFIER = ENGINE+"/payload_consumer/delta_performer.cc"
SNAPSHOT = FS+"/libsnapshot/snapshot.cpp"
HEADER = FS+"/libsnapshot/include/libsnapshot/snapshot.h"
ORIGINALS = {
    DYNAMIC: "b9ff9132d4211eee6be252a3b19aff1a830aa82ee16b3a2750effde8affc08a8",
    CLEANUP: "741319f1fa734f0bf5cdd11727503df7c2cb56528162e1744cc247221b7bc56a",
    ATTEMPT: "48f5e125c763b1897290ce6ab5880ef380951535f9894682fecf62de5c986f63",
    SIDELOAD: "5a8322cae95df80695beb2469de30842de1a46a031cbc43d99a7835950543ded",
    VERIFIER: "0569ba75a2515f62d74a914c7e070cadaf4f12fb9bc19b35efa699c815c967f9",
    SNAPSHOT: "e425b3aa2be9719320c7a92c13a08d32a23da39879566035e0486f29fa4d3a12",
    HEADER: "2a7b7647fe7150675efc4ad880300bad17dcf8dfb3c33dbb5944d5fd3a118614",
}

# Add an idle-state requirement under the existing lock only for BeginUpdate.
# Explicit cancel/restore can still proceed when libsnapshot considers it safe.
# The synchronous ApplyPayload error path writes through the supplied pointer.
ARGUMENTS = {
    HEADER: [(756, b"TryCancelUpdate()", b"TryCancelUpdate(bool require_idle = false)")],
    SNAPSHOT: [
        (169, b"TryCancelUpdate()", b"TryCancelUpdate(device_->IsRecovery())"),
        (212, b"TryCancelUpdate()", b"TryCancelUpdate(bool require_idle)"),
    ],
    SIDELOAD: [(167, b"nullptr", b"&peridot_error")],
}

# Each tuple gives the one-based line to insert before and the number of
# existing lines to remove. A differing source digest rejects the entire input.
# Android builds retain their normal path. Only recovery requires a fresh,
# complete Virtual A/B OTA with no active merge or destructive fallback.
EDITS = {
    DYNAMIC: [
        (474, 0, """  // Peridot sideload requires fresh snapshots before any partition work.
  if (IsRecovery()) {
    const auto& layout = manifest.dynamic_partition_metadata();
    if (!update || source_slot > 1 || target_slot > 1 || source_slot == target_slot ||
        manifest.partial_update() || manifest.minor_version() != 0 ||
        !GetDynamicPartitionsFeatureFlag().IsEnabled() ||
        !GetVirtualAbFeatureFlag().IsEnabled() || recovery_fallback_to_direct_update_ ||
        !layout.snapshot_enabled() || !layout.vabc_enabled() ||
        layout.groups_size() != 1 || fs_mgr_overlayfs_is_setup()) {
      return false;
    }
    const auto& group = layout.groups(0);
    std::set<std::string> expected = {"system", "system_ext", "product",
                                      "system_dlkm", "vendor", "vendor_dlkm", "odm"};
    if (group.name() != "qti_dynamic_partitions" || group.size() != 9122611200ULL) {
      return false;
    }
    for (const auto& member : group.partition_names()) {
      if (expected.erase(member) != 1) return false;
    }
    if (!expected.empty()) return false;
    for (const auto& item : manifest.partitions()) {
      if (item.has_old_partition_info()) return false;
    }
    if (!EnsureMetadataMounted() || !metadata_device_ || !metadata_device_->HasDevice() ||
        GetSnapshotManager()->GetUpdateState() != UpdateState::None) {
      return false;
    }
  }
"""),
        (509, 0, """  // Peridot must propagate snapshot failure, including insufficient COW space.
  if (IsRecovery()) {
    if (!is_target_dynamic_ || !target_supports_snapshot_ || !ExpectMetadataMounted() ||
        GetSnapshotManager()->GetUpdateState() != UpdateState::None) {
      return false;
    }
    return PrepareSnapshotPartitionsForUpdate(
        source_slot, target_slot, manifest, required_size);
  }
"""),
        (715, 5, """      // Peridot cannot proceed without readable source super metadata.
      return false;
"""),
        (1117, 0, """  // Peridot requires an actual snapshot transaction through finalization.
  if (IsRecovery()) {
    if (powerwash_required || !ExpectMetadataMounted() || !metadata_device_ ||
        !metadata_device_->HasDevice() || recovery_fallback_to_direct_update_ ||
        GetSnapshotManager()->GetUpdateState() != UpdateState::Initiated) {
      return false;
    }
    return GetSnapshotManager()->FinishedSnapshotWrites(false);
  }
"""),
    ],
    CLEANUP: [
        (244, 0, """  // Peridot never starts cleanup or a new update during a pending merge.
  if (kIsRecovery && (!metadata_device_ || !metadata_device_->HasDevice() ||
                      snapshot_->GetUpdateState() != UpdateState::None)) {
    processor_->ActionComplete(this, ErrorCode::kError);
    return;
  }
"""),
    ],
    ATTEMPT: [
        (306, 0, """#ifdef _UE_SIDELOAD
  // Peridot accepts a complete, verified, fresh sideload only.
#ifndef __ANDROID_RECOVERY__
  return false;
#endif
  if (!install_plan_.hash_checks_mandatory || install_plan_.is_resume ||
      payload.hash.size() != 32 || !payload.metadata_size || !payload.size ||
      headers[kPayloadPropertyMetadataHash].empty() ||
      headers.count(kPayloadPropertyPowerwash) ||
      headers.count(kPayloadPropertySplDowngrade)) {
    return false;
  }
#endif
"""),
    ],
    SIDELOAD: [
        (166, 0, """  Error peridot_error{};
"""),
        (169, 0, """    // Peridot aborts synchronous rejection before entering the event loop.
    return ErrorCode::kError;
"""),
    ],
    VERIFIER: [
        (1129, 0, """  // Recovery rejects a missing certificate store. Verification stays required.
  if (constants::kIsRecovery) return {nullptr, true};
"""),
    ],
    SNAPSHOT: [
        (219, 4, """    // Peridot never overrides a failed cancellation safety check in recovery.
    if (device_->IsRecovery() && (result != CancelResult::OK ||
                                  (require_idle && state != UpdateState::None))) {
        return CancelResult::ERROR;
    }
    if (device_->IsRecovery() && state == UpdateState::None) {
        // AOSP also reports None on malformed state. Only accept an absent
        // file or the canonical serialized idle state with no leftover records.
        std::string raw;
        if (android::base::ReadFileToString(GetStateFilePath(), &raw)) {
            SnapshotUpdateStatus idle;
            idle.set_state(UpdateState::None);
            std::string canonical;
            if (!idle.SerializeToString(&canonical) || raw != canonical) {
                return CancelResult::ERROR;
            }
        } else if (errno != ENOENT) {
            return CancelResult::ERROR;
        }
        std::vector<std::string> pending;
        if (!ListSnapshots(lock.get(), &pending) || !pending.empty() ||
            access(GetSnapshotBootIndicatorPath().c_str(), F_OK) == 0 || errno != ENOENT) {
            return CancelResult::ERROR;
        }
    }
"""),
    ],
}


def guarded(path, data):
    if path not in ORIGINALS or hashlib.sha256(data).hexdigest() != ORIGINALS[path]:
        raise ValueError("unapproved sideload source")
    lines = data.splitlines(keepends=True)
    for line, before, after in ARGUMENTS.get(path, ()):
        if line > len(lines) or lines[line-1].count(before) != 1:
            raise ValueError("unexpected source call site")
        lines[line-1] = lines[line-1].replace(before, after)
    for start, count, text in reversed(EDITS.get(path, ())):
        if not 1 <= start <= len(lines) or start+count > len(lines)+1:
            raise ValueError("invalid pinned source range")
        lines[start-1:start-1+count] = [text.encode()]
    return b"".join(lines)


def stage(root, output):
    root, output = Path(root).resolve(strict=True), Path(output).absolute()
    if output.resolve().is_relative_to(root) or not output.parent.is_dir():
        raise ValueError("use a new private destination outside the checkout")
    files = {}
    for name in ORIGINALS:
        path = root/name
        if path.resolve(strict=True) != path:
            raise ValueError("unexpected source link")
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024**2:
            raise ValueError("invalid sideload source")
        files[name] = guarded(name, path.read_bytes())
    output.mkdir(mode=0o700, exist_ok=False)
    try:
        for name, data in files.items():
            dest = output/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as stream:
                stream.write(data)
    except BaseException:
        shutil.rmtree(output)
        raise
    return {"guarded_sources": {p: hashlib.sha256(data).hexdigest() for p, data in files.items()},
            "compiled_for_android": False, "snapshot_space_verified": False, "flash_allowed": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(json.dumps(stage(args.checkout, args.output), indent=2))

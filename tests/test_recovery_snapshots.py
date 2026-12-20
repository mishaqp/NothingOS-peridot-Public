"""Only synthetic source files and host C++ mocks. Never run Android code."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools import recovery_snapshots as guards


class SnapshotGuardTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)/"source"
        self.dest = self.root.parent/"staged"
        self.hashes = {}
        for name in guards.ORIGINALS:
            source = self.root/name
            source.parent.mkdir(parents=True, exist_ok=True)
            lines = [b"\n"]*1400
            for number, token, _ in guards.ARGUMENTS.get(name, ()):
                lines[number-1] = token+b"\n"
            data = b"".join(lines)
            source.write_bytes(data)
            self.hashes[name] = hashlib.sha256(data).hexdigest()

    def test_digest_required_and_no_partial_output(self):
        with self.assertRaises(ValueError):
            guards.stage(self.root, self.dest)
        with patch.object(guards, "ORIGINALS", self.hashes):
            (self.root/guards.SNAPSHOT).write_bytes(b"edited")
            with self.assertRaises(ValueError):
                guards.stage(self.root, self.dest)
        self.assertFalse(self.dest.exists())

    def test_private_stage_preserves_sources_and_rejects_reuse(self):
        with patch.object(guards, "ORIGINALS", self.hashes):
            result = guards.stage(self.root, self.dest)
            self.assertFalse(result["flash_allowed"] or result["snapshot_space_verified"])
            self.assertFalse(self.dest.stat().st_mode & 0o077)
            for name in self.hashes:
                initial = (self.root/name).read_bytes()
                self.assertEqual(self.hashes[name], hashlib.sha256(initial).hexdigest())
                self.assertNotEqual(initial, (self.dest/name).read_bytes())
            self.assertIn(b"&peridot_error", (self.dest/guards.SIDELOAD).read_bytes())
            self.assertIn(b"require_idle = false", (self.dest/guards.HEADER).read_bytes())
            self.assertIn(b"TryCancelUpdate(device_->IsRecovery())", (self.dest/guards.SNAPSHOT).read_bytes())
            with self.assertRaises(FileExistsError):
                guards.stage(self.root, self.dest)
            with self.assertRaises(ValueError):
                guards.stage(self.root, self.root/"nested")

    def test_refuse_source_symlink(self):
        path = self.root/guards.CLEANUP
        path.unlink()
        path.symlink_to(self.root/guards.SIDELOAD)
        with patch.object(guards, "ORIGINALS", self.hashes):
            with self.assertRaises(ValueError):
                guards.stage(self.root, self.dest)

    @unittest.skipUnless(shutil.which("g++"), "host compiler required")
    def test_recovery_guards_with_mock_snapshot_manager(self):
        code = HARNESS
        for path, edits in guards.EDITS.items():
            for line, _, body in edits:
                token = "@"+str(line)+"@"
                self.assertEqual(code.count(token), 1, path)
                code = code.replace(token, body)
        exe = self.root.parent/"host"
        subprocess.run(["g++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-x", "c++",
                        "-", "-o", exe], input=code.encode(), check=True, timeout=30)
        subprocess.run([exe], check=True, timeout=10)


# Narrow stubs for the new C++ blocks only, independent of any upstream sources.
HARNESS = r"""
#include <cassert>
#include <cerrno>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>
#define _UE_SIDELOAD 1
#define __ANDROID_RECOVERY__ 1
#ifndef F_OK
constexpr int F_OK = 0;
#endif
enum class CancelResult { OK, ERROR };
enum class UpdateState { None, Initiated, Merging };
enum class ErrorCode { kSuccess, kError };
bool idle_file = true, marker = false, unreadable = false;
namespace android::base {
bool ReadFileToString(std::string, std::string* raw) {
  if (unreadable) { errno = EIO; return false; }
  *raw = idle_file ? "" : "invalid";
  return true;
}
}
namespace constants { bool kIsRecovery = true; }
struct SnapshotUpdateStatus {
  void set_state(UpdateState) {}
  bool SerializeToString(std::string* raw) { raw->clear(); return true; }
};
int access(const char*, int) { errno = ENOENT; return marker ? 0 : -1; }
struct Model {
  bool kIsRecovery = true, vabc = true, valid = true, mounted = true, old = false;
  bool recovery_fallback_to_direct_update_ = false, is_target_dynamic_ = true;
  bool target_supports_snapshot_ = true, ready = true, room = true, dangling = false;
  bool direct = false, finished = false, cleanup_error = false;
  int attempts = 0;
  Model *metadata_device_ = this, *snapshot_ = this, *processor_ = this, *device_ = this;
  UpdateState state = UpdateState::None;
  std::vector<std::string> names = {"system", "system_ext", "product",
                                    "system_dlkm", "vendor", "vendor_dlkm", "odm"};
  bool IsRecovery() const { return kIsRecovery; }
  bool IsEnabled() const { return valid; }
  bool fs_mgr_overlayfs_is_setup() const { return false; }
  const Model& GetDynamicPartitionsFeatureFlag() const { return *this; }
  const Model& GetVirtualAbFeatureFlag() const { return *this; }
  bool HasDevice() const { return mounted; }
  bool EnsureMetadataMounted() const { return mounted; }
  bool ExpectMetadataMounted() const { return mounted; }
  Model* GetSnapshotManager() { return this; }
  UpdateState GetUpdateState() const { return state; }
  bool FinishedSnapshotWrites(bool) { finished = true; return ready; }
  void ActionComplete(Model*, ErrorCode) { cleanup_error = true; }
  const Model& dynamic_partition_metadata() const { return *this; }
  bool partial_update() const { return false; }
  int minor_version() const { return 0; }
  bool snapshot_enabled() const { return target_supports_snapshot_; }
  bool vabc_enabled() const { return vabc; }
  int groups_size() const { return 1; }
  const Model& groups(int) const { return *this; }
  std::string name() const { return "qti_dynamic_partitions"; }
  unsigned long long size() const { return 9122611200ULL; }
  const auto& partition_names() const { return names; }
  std::vector<Model> partitions() const { return {*this}; }
  bool has_old_partition_info() const { return old; }
  bool PrepareSnapshotPartitionsForUpdate(int, int, const Model&, int* required) {
    ++attempts;
    if (!room) *required = 12;
    return room;
  }
  bool prepare(int source_slot, int target_slot, bool update, int* required_size) {
    const Model& manifest = *this;
    @474@
    @509@
    direct = true;
    return true;
  }
  bool missing_builder() { if (IsRecovery()) { @715@ } return true; }
  bool finish(bool powerwash_required) { @1117@ return true; }
  void cleanup() { @244@ }
  bool ListSnapshots(int*, std::vector<std::string>* out) {
    if (dangling) out->push_back("pending");
    return true;
  }
  std::string GetStateFilePath() const { return {}; }
  std::string GetSnapshotBootIndicatorPath() const { return {}; }
  CancelResult cancel(CancelResult result, bool require_idle = true) {
    auto lock = std::make_unique<int>();
    @219@
    return result;
  }
};
struct Plan { bool hash_checks_mandatory = true, is_resume = false; };
struct Payload { std::string hash = std::string(32,'x'); int metadata_size = 1, size = 10; };
bool accept(Plan install_plan_, std::map<int,std::string> headers) {
  constexpr int kPayloadPropertyMetadataHash = 1, kPayloadPropertyPowerwash = 2,
                kPayloadPropertySplDowngrade = 3;
  Payload payload;
  @306@
  return true;
}
struct Error { int code; };
ErrorCode sync_failure() {
  @166@
  peridot_error.code = 1;
  if (peridot_error.code) { @169@ }
  return ErrorCode::kSuccess;
}
std::pair<std::unique_ptr<int>, bool> missing_keys() {
  @1129@
  return {nullptr, false};
}
int main() {
  Model m;
  int required = 0;
  assert(!m.prepare(0,0,true,&required) && !m.prepare(0,2,true,&required));
  assert(!m.prepare(0,1,false,&required) && !m.missing_builder());
  for (bool* flag : {&m.vabc,&m.valid,&m.target_supports_snapshot_,&m.mounted}) {
    *flag = false;
    assert(!m.prepare(0,1,true,&required));
    *flag = true;
  }
  m.old = true;
  assert(!m.prepare(0,1,true,&required));
  m.old = false;
  m.names.push_back("system");
  assert(!m.prepare(0,1,true,&required));
  m.names.pop_back();
  m.state = UpdateState::Merging;
  assert(!m.prepare(0,1,true,&required) && !m.finish(false));
  m.cleanup();
  assert(m.cleanup_error && m.attempts == 0);
  assert(m.cancel(CancelResult::OK) == CancelResult::ERROR);
  assert(m.cancel(CancelResult::ERROR,false) == CancelResult::ERROR);
  m.state = UpdateState::Initiated;
  assert(m.cancel(CancelResult::OK) == CancelResult::ERROR);
  assert(m.cancel(CancelResult::OK,false) == CancelResult::OK);
  m.state = UpdateState::None;
  for (bool* flag : {&m.dangling,&marker,&unreadable}) {
    *flag = true;
    assert(m.cancel(CancelResult::OK) == CancelResult::ERROR);
    *flag = false;
  }
  idle_file = false;
  assert(m.cancel(CancelResult::OK) == CancelResult::ERROR);
  idle_file = true;
  assert(m.cancel(CancelResult::ERROR) == CancelResult::ERROR);
  assert(m.cancel(CancelResult::OK) == CancelResult::OK);
  m.room = false;
  assert(!m.prepare(0,1,true,&required) && required == 12 && !m.direct);
  m.room = true;
  assert(m.prepare(0,1,true,&required) && m.attempts == 2 && !m.direct);
  assert(!m.finish(false));
  m.state = UpdateState::Initiated;
  assert(!m.finish(true) && !m.finished);
  assert(m.finish(false) && m.finished);
  m.kIsRecovery = false;
  assert(m.prepare(0,1,true,&required) && m.direct);
  assert(accept({},{{1,"hash"}}) && !accept({false,false},{{1,"hash"}}));
  assert(!accept({true,true},{{1,"hash"}}) && !accept({},{}));
  for (int key : {2,3}) assert(!accept({},{{1,"hash"},{key,"1"}}));
  assert(sync_failure() == ErrorCode::kError);
  const auto keys = missing_keys();
  assert(!keys.first && keys.second);
}
"""

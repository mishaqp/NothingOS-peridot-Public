"""Integration check for the pinned Android secilc, using synthetic inputs only."""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# The build script invokes this test from the compiler source directory.
sys.path.insert(0, str(ROOT))
from tools.policy_conflicts import deny_fragment, restrictions

FRAGMENT = ROOT/"policy/peridot_camera_compat.cil"
FIXTURE = """(class hwservice_manager (find add))
(classorder (hwservice_manager))
(sid kernel)
(sidorder (kernel))
(policycap functionfs_seclabel)
(type cam_t)
(typeattribute domain)
(typeattributeset domain (cam_t))
(allow cam_t vendor_hal_camerapostproc_xiaomi_hwservice (hwservice_manager (find)))
"""
RESTRICTION_FIXTURE = """(class tcp_socket (connect read write))
(classorder (tcp_socket))
(sid kernel)
(sidorder (kernel))
(type cam_t)
(type su)
(type user_t)
(typeattribute domain)
(typeattributeset domain (cam_t user_t su))
(typeattribute protected_domain)
(typeattributeset protected_domain (cam_t))
(typeattribute su_202604)
(typeattributeset su_202604 (su))
(allow domain su_202604 (tcp_socket (connect read)))
(allow cam_t user_t (tcp_socket (connect)))
(neverallow protected_domain su (tcp_socket (connect write)))
"""


def verify_restriction(compiler):
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        src = directory/"restriction.cil"
        src.write_text(RESTRICTION_FIXTURE)
        args = [compiler, "-v", "-m", "-M", "true", "-G", "-c", "30",
                "-o", directory/"compiled", "-f", "/dev/null", src]
        failed = subprocess.run(args, capture_output=True, text=True)
        limited = restrictions(failed.stderr)
        if failed.returncode == 0 or not limited:
            raise RuntimeError("expected a recognized neverallow conflict")
        src.write_text(RESTRICTION_FIXTURE + deny_fragment(limited))
        subprocess.run(args, check=True, capture_output=True)
        # A separate assertion must still fail for each unrelated grant.
        probe = directory/"probe.cil"
        for rule in ("user_t su (tcp_socket (connect))",
                     "cam_t su (tcp_socket (read))",
                     "cam_t user_t (tcp_socket (connect))"):
            probe.write_text(f"(neverallow {rule})\n")
            failed = subprocess.run(args + [probe], capture_output=True)
            if failed.returncode == 0 or b"neverallow check failed" not in failed.stderr:
                raise RuntimeError(f"unrelated access changed for {rule}")


def verify(compiler):
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        src = directory/"fixture.cil"
        src.write_text(FIXTURE)
        args = [compiler, "-m", "-M", "true", "-G", "-c", "30",
                "-o", directory/"compiled", "-f", "/dev/null", src]
        failed = subprocess.run(args, capture_output=True)
        if failed.returncode == 0 or b"Failed to resolve allow" not in failed.stderr:
            raise RuntimeError("expected the unresolved camera lookup")
        subprocess.run(args+[FRAGMENT], check=True)
        if not (directory/"compiled").stat().st_size:
            raise RuntimeError("empty camera test policy")
        src.write_text(FIXTURE + "(allow cam_t vendor_hal_camerapostproc_xiaomi_hwservice "
                       "(hwservice_manager (add)))\n")
        failed = subprocess.run(args+[FRAGMENT], capture_output=True)
        if failed.returncode == 0 or b"neverallow check failed" not in failed.stderr:
            raise RuntimeError("camera registration guard did not trigger")


if __name__ == "__main__":
    verify(sys.argv[1])
    verify_restriction(sys.argv[1])

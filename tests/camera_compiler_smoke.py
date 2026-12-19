"""Integration check for the pinned Android secilc, using synthetic inputs only."""
from pathlib import Path
import subprocess
import sys
import tempfile

FRAGMENT = Path(__file__).resolve().parents[1]/"policy/peridot_camera_compat.cil"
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

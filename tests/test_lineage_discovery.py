import contextlib
import io
import json
import subprocess
import unittest
from unittest.mock import patch

from tools import lineage_discovery as discovery


def build(day="16", host="mirrorbits.lineageos.org"):
    name = f"lineage-24.0-202612{day}-nightly-peridot-signed.zip"
    item = {"filename": name, "size": 2_500_000_000, "sha256": "a"*64, "os_sdk_level": 37,
            "os_patch_level": "2026-12-01", "url": f"https://{host}/full/peridot/202612{day}/{name}"}
    return {"type": "nightly", "version": "24.0", "datetime": 1796000000+int(day), "files": [item]}


class DiscoveryTests(unittest.TestCase):
    def test_select_latest_valid_ota_and_ignore_other_files(self):
        latest = build(host="download.lineageos.org")
        latest["files"].insert(0, {"filename": "boot.img"})
        report = discovery.select([build("09"), latest, build("02")])
        self.assertEqual(report["matches"], 3)
        self.assertEqual(report["latest"]["filename"], latest["files"][1]["filename"])
        self.assertEqual(report["latest"]["spl"], "2026-12-01")
        self.assertFalse(report["flash_allowed"])

    def test_keep_only_official_https_urls_for_exact_file(self):
        for host in ("mirrorbits.lineageos.org.fake", "download.lineageos.org@fake",
                     "fake@download.lineageos.org", "download.lineageos.org/..",
                     "mirrorbits.lineageos.org:80"):
            with self.assertRaises(ValueError):
                discovery.select([build(host=host)])
        for key, value in (("url", "http://download.lineageos.org/x.zip"), ("filename", "wrong.zip"),
                           ("os_sdk_level", 36), ("sha256", "a"*63), ("size", True),
                           ("os_patch_level", "2026-02-31")):
            row = build()
            row["files"][0][key] = value
            with self.assertRaises(ValueError):
                discovery.select([row])

    def test_ambiguous_pin_rejected(self):
        conflict = build()
        conflict["files"][0]["sha256"] = "b"*64
        with self.assertRaises(ValueError):
            discovery.select([build(), conflict])

    def test_cli_makes_one_catalog_request_only_and_hides_parameters(self):
        row = build()
        row["files"][0]["url"] += "?token=private#fragment"
        result = subprocess.CompletedProcess([], 0, stdout=json.dumps([row]).encode()+b"200")
        with patch.object(discovery.subprocess, "run", return_value=result) as run, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(discovery.main(), 0)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][-1], discovery.API)
        self.assertNotIn("--location", run.call_args.args[0])
        self.assertNotIn("private", out.getvalue())
        self.assertNotIn("fragment", out.getvalue())

    def test_error_output_does_not_repeat_server_data(self):
        for body in (b"secret200", b"secret302", b"x"*(discovery.LIMIT+1)+b"200"):
            result = subprocess.CompletedProcess([], 0, stdout=body)
            with patch.object(discovery.subprocess, "run", return_value=result), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(discovery.main(), 1)
            self.assertNotIn("secret", out.getvalue())

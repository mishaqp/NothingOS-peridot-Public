"""Offline recovery acquisition checks. No external servers contacted."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import orangefox_fetch as fetcher
from tools.orangefox_audit import sha


class FetchTests(unittest.TestCase):
    def test_only_requested_digest_is_promoted_and_output_is_private(self):
        def fake(source, url, path, limit):
            self.assertTrue(url.startswith("https://"))
            path.write_bytes(b"bad" if source == "first" else b"foo")
            return True

        sources = [("first", "https://a.example/"), ("second", "https://b.example/")]
        with tempfile.TemporaryDirectory() as work, patch.object(fetcher, "request", side_effect=fake), \
                patch.dict(fetcher.PINS, {"9": (3, sha(b"foo"))}), \
                patch.object(fetcher, "sources", return_value=sources), contextlib.redirect_stdout(io.StringIO()):
            target = Path(work)/"recovery.zip"
            fetcher.fetch(target, "9")
            self.assertEqual(target.read_bytes(), b"foo")
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                fetcher.fetch(target, "9")
            with self.assertRaises(SystemExit):
                fetcher.fetch(Path(work)/"wrong.zip", "7")
            self.assertEqual(list(Path(work).iterdir()), [target])

    def test_untrusted_catalog_cannot_set_an_arbitrary_origin(self):
        device = [{"_id": "0"*24, "codename": "peridot"}]
        filename = "OrangeFox-R12.0_9_crypto-peridot.zip"
        urls = ["http://dl.orangefox.download/file", "https://orangefox.download.evil.example/file",
                "https://orangefox.download@evil.example/file", "https://dl.orangefox.download/file"]
        releases = [{"name": filename, "url": url} for url in urls]
        with patch.object(fetcher, "catalog", side_effect=[device, releases]):
            sources = list(fetcher.sources("9", None))
        self.assertEqual([url for origin, url in sources if origin == "orangefox"], [urls[-1]])

    def test_curl_is_https_only_and_does_not_log_urls(self):
        with patch("subprocess.run") as run, contextlib.redirect_stdout(io.StringIO()) as log:
            run.return_value.returncode = 22
            run.return_value.stdout = b"403"
            self.assertFalse(fetcher.request("project", "https://example.test/?sensitive", Path("/"), 1234))
        args = run.call_args.args[0]
        self.assertEqual(args[args.index("--proto")+1], "=https")
        self.assertEqual(args[args.index("--proto-redir")+1], "=https")
        self.assertNotIn("sensitive", log.getvalue())

"""Check SDK output against the certificate of an ephemeral, code-free test APK."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.framework_audit import signatures


class SignerIntegration(unittest.TestCase):
    def test_sdk_round_trip(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            manifest = root / "AndroidManifest.xml"
            manifest.write_text('<manifest package="org.demo.test"><application /></manifest>')
            apk = root / "fixture.apk"
            subprocess.run(["aapt2", "link", "--manifest", manifest, "-o", apk], check=True)
            with self.assertRaises(ValueError):
                signatures(apk)

            store = root / "fixture.p12"
            args = ["-alias", "fixture", "-keystore", store, "-storepass", "ephemeral"]
            subprocess.run(["keytool", "-genkeypair", *args, "-keyalg", "RSA", "-keysize", "2048",
                            "-validity", "1", "-dname", "CN=Disposable SDK Fixture"], check=True)
            certificate = subprocess.check_output(["keytool", "-exportcert", *args])
            subprocess.run(["apksigner", "sign", "--min-sdk-version", "37", "--ks", store,
                            "--ks-pass", "pass:ephemeral", apk], check=True)
            self.assertEqual(signatures(apk), [hashlib.sha256(certificate).hexdigest()])

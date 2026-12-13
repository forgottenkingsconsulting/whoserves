"""Verify certificate handling against local HTTPS servers."""

import os
import shutil
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_loopback import server
from whoserves.cli import curl_capabilities
from whoserves.http import measure_http


@unittest.skipUnless(shutil.which("openssl"), "openssl unavailable")
class TestTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.engine = curl_capabilities("curl")
        except (OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as exc:
            raise unittest.SkipTest(f"compatible curl unavailable: {exc}")
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.ca = cls.root / "ca.pem"
        cls.key = cls.root / "leaf.key"
        cls.openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=WhoServes test CA", "-addext", "basicConstraints=critical,CA:TRUE",
                    "-keyout", "ca.key", "-out", "ca.pem")
        cls.openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                    "-keyout", "leaf.key", "-out", "leaf.csr")
        (cls.root / "index.txt").touch()
        (cls.root / "serial").write_text("1000\n")
        (cls.root / "ca.cnf").write_text(
            "[ca]\ndefault_ca = local\n[local]\n"
            "database = index.txt\nserial = serial\nnew_certs_dir = .\n"
            "certificate = ca.pem\nprivate_key = ca.key\n"
            "default_md = sha256\ndefault_days = 1\npolicy = policy\n"
            "unique_subject = no\n[policy]\ncommonName = supplied\n"
            "[valid]\nsubjectAltName = IP:127.0.0.1\n"
            "[wrong]\nsubjectAltName = DNS:wrong.example\n"
        )
        for name, ext, dates in (
            ("valid", "valid", []),
            ("wrong", "wrong", []),
            ("expired", "valid", ["-startdate", "20200101000000Z", "-enddate", "20200102000000Z"]),
        ):
            cls.openssl("ca", "-batch", "-config", "ca.cnf", "-extensions", ext,
                        "-in", "leaf.csr", "-out", name + ".pem", "-notext", *dates)

    @classmethod
    def openssl(cls, *args):
        subprocess.run(["openssl", *args], cwd=cls.root, check=True,
                       capture_output=True, timeout=15)

    def probe(self, cert):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.root / (cert + ".pem"), self.key)
        # Only the test subprocess trusts the temporary CA.
        with patch.dict(os.environ, {"CURL_CA_BUNDLE": str(self.ca)}), server(context) as url:
            return measure_http(self.engine["path"], url, "h1", connect_timeout=2, max_time=3)

    def test_trusted_matching_certificate(self):
        result = self.probe("valid")
        self.assertEqual(result["outcome"], "response")
        self.assertEqual(result["metrics"]["ssl_verify_result"], "0")

    def test_hostname_mismatch(self):
        self.assert_rejected("wrong")

    def test_expired_certificate(self):
        self.assert_rejected("expired")

    def assert_rejected(self, name):
        result = self.probe(name)
        self.assertEqual(result["outcome"], "error")
        self.assertEqual(result["curl_exit_code"], 60)
        self.assertFalse(result["response_received"])

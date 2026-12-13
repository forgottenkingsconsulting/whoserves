import os
import sys
import unittest
from unittest.mock import patch

from whoserves.attribution import header_evidence, load_registry
from whoserves.process import run_bounded


class TestSecurity(unittest.TestCase):

    def test_long_invalid_cache_identifier(self):
        # a malformed remote header must not stall attribution
        code = (
            "from whoserves.attribution import header_evidence, load_registry; "
            "profile = load_registry()['networks']['fastly']; "
            "assert not header_evidence({'x-served-by': "
            "['cache-' + '1' * 60000 + '!']}, profile)"
        )
        rc, _, stderr = run_bounded(
            [sys.executable, "-B", "-c", code], timeout=5
        )
        self.assertEqual(rc, 0, stderr)

    def test_valid_cache_identifiers(self):
        profile = load_registry()["networks"]["fastly"]
        matches = header_evidence({
            "x-served-by": [
                "cache-abc-test67890-ABC, cache-xyz-test12345-XYZ"
            ],
        }, profile)
        self.assertTrue(matches)

    def test_curl_logging_environment_removed(self):
        with patch.dict(os.environ, {
            "SSLKEYLOGFILE": "/tmp/test-keylog",
            "QLOGDIR": "/tmp/test-qlog",
            "CURL_CA_BUNDLE": "/tmp/test-ca",
        }):
            rc, stdout, stderr = run_bounded([
                sys.executable, "-B", "-c",
                "import os; print(os.getenv('SSLKEYLOGFILE')); "
                "print(os.getenv('QLOGDIR')); "
                "print(os.getenv('CURL_CA_BUNDLE'))",
            ])
            self.assertEqual(os.environ["SSLKEYLOGFILE"], "/tmp/test-keylog")
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(stdout.splitlines(), [
            "None", "None", "/tmp/test-ca",
        ])


if __name__ == "__main__":
    unittest.main()

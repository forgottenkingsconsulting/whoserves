import unittest
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

from test_collection import CAPTURE
from whoserves.cli import evaluate, skipped
from whoserves.http import measure_http
from whoserves.report import advertises_h3


class TestReleaseEdges(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(
            require_protocol=[], require_h3=False,
            require_status=[], follow_redirects=False,
        )
        self.report = {
            "http": {"h1": {"outcome": "response"}},
            "attribution": {"state": "VERIFIED", "provider": "fastly"},
        }

    def test_deadline_partial(self):
        self.report["runtime"] = {"deadline_reached": True}
        self.assertEqual(evaluate(self.report, self.args, None)["exit_code"], 10)

    def test_expected_provider_failed_attempt(self):
        self.report["http"]["h2"] = {"outcome": "error"}
        result = evaluate(self.report, self.args, ("networks", "fastly"))
        self.assertEqual(result["exit_code"], 10)

    def test_expected_provider_local_skip(self):
        self.report["http"]["h3"] = skipped("h3", "unsupported")
        result = evaluate(self.report, self.args, ("networks", "fastly"))
        self.assertEqual(result["exit_code"], 0)

    @patch("whoserves.http.run_bounded")
    def test_untrusted_curl_error(self, runner):
        runner.return_value = 28, CAPTURE, "reflected query: secret-token"
        result = measure_http("curl", "https://example.com/?secret-token", "h2")
        self.assertEqual(result["error"], "transfer timed out")
        self.assertEqual(result["curl_exit_code"], 28)

    @patch("whoserves.http.run_bounded")
    def test_inconsistent_tls_success(self, runner):
        runner.return_value = 0, CAPTURE.replace("ssl_verify_result=0", "ssl_verify_result=20"), ""
        result = measure_http("curl", "https://example.com/", "h2")
        self.assertEqual(result["outcome"], "error")
        self.assertFalse(result["response_received"])
        self.assertEqual(result["error"], "certificate verification failed")

    def test_malformed_alt_svc_authority(self):
        for authority in ("nonsense", ":0", ":65536", "user@host:443", "host:abc", "host/path:443"):
            with self.subTest(authority=authority):
                self.assertFalse(advertises_h3({"alt-svc": [f'h3="{authority}"']}))

    def test_valid_alt_svc_authority(self):
        for authority in (":443", "example.com:8443", "[2001:db8::1]:443"):
            with self.subTest(authority=authority):
                self.assertTrue(advertises_h3({"alt-svc": [f'h3="{authority}"']}))

    @patch("whoserves.http.run_bounded")
    def test_exception_privacy(self, runner):
        secret = "https://example.com/?secret-token"
        for error, expected in (
            (subprocess.TimeoutExpired(["curl", secret], 1), "measurement timed out"),
            (OSError(secret), "curl execution failed"),
            (ValueError(secret), "invalid or oversized curl capture"),
        ):
            with self.subTest(error=type(error)):
                runner.side_effect = error
                result = measure_http("curl", secret, "h2")
                self.assertEqual(result["outcome"], "error")
                self.assertEqual(result["error"], expected)
                self.assertNotIn("secret-token", str(result))

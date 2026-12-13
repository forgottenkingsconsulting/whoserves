import unittest
from types import SimpleNamespace
from unittest.mock import patch

from whoserves.attribution import header_evidence, load_registry
from whoserves.cli import evaluate, investigate, skipped
from whoserves.report import render, safe


class TestOptimization(unittest.TestCase):
    def test_safe_preserves_escaping(self):
        for value in ("", "plain text", "café", "\x1b[31m", "a\nb", "\u202e", 123, None):
            expected = "".join(c if c.isprintable() else f"\\u{ord(c):04x}"
                               for c in str(value))
            self.assertEqual(safe(value), expected)

    def test_header_rule_order(self):
        profile = {"header_names": ["x-test"], "header_prefixes": ["x-"],
                   "header_regex": {"x-test": [r"abc\d+"]},
                   "header_values": {"x-test": ["abc1"]}}
        result = header_evidence({"unused": ["abc1"], "x-test": ["abc1", "other"]}, profile)
        self.assertEqual([(item["observed"], item["signature"]) for item in result],
                         [("abc1", "x-test"), ("abc1", "x-*"), ("abc1", r"abc\d+"),
                          ("abc1", "abc1"), ("other", "x-test"), ("other", "x-*")])

    def test_report_uses_observed_signals(self):
        args = SimpleNamespace(resolver=None, family=4, protocols=["h1", "h2"], no_asn=True,
                               connect_timeout=2, max_time=3, deadline=10,
                               follow_redirects=False, allow_cross_origin=False,
                               require_protocol=[], require_h3=False, require_status=[],
                               expected_provider=None)
        response = dict(skipped("h1", None), outcome="response", response_received=True,
                        negotiated_protocol="h1.0", protocol_matched=False, http_status=200,
                        curl_exit_code=0, metrics={"remote_ip": "127.0.0.1", "time_starttransfer": "0.01"},
                        headers={})
        failed = dict(skipped("h2", "transfer failed"), outcome="error",
                      headers={"alt-svc": ['h3=":443"']})
        engine = {"path": "curl", "protocols": ["h1", "h2"]}
        with patch("whoserves.cli.measure_http", side_effect=[response, failed]):
            report = investigate(args, "127.0.0.1", "http://127.0.0.1/", engine, load_registry())
        report["qualification"] = evaluate(report, args, None)
        text = render(report, verbose=True)
        self.assertIn("Negotiated: HTTP/1.0", text)
        self.assertIn("First byte: 10.0 ms", text)
        self.assertNotIn("HTTP/3 advertised via Alt-Svc", text)
        self.assertIsNone(report["http"]["h2"]["signals"]["http3_advertised"])

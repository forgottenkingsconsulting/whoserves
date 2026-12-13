"""Damaged capture fields never invalidate unrelated diagnostic observations."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from test_collection import CAPTURE
from whoserves.attribution import load_registry
from whoserves.cli import evaluate, investigate
from whoserves.http import METRICS, METRICS_MARKER, measure_http, recover_capture
from whoserves.report import render


class TestCaptureRecovery(unittest.TestCase):
    def measure(self, capture, rc=0):
        with patch("whoserves.http.run_bounded", return_value=(rc, capture, "private-stderr-value")) as run:
            result = measure_http("curl", "https://example.com/", "h2")
        run.assert_called_once()
        self.assertNotIn("private-stderr-value", str(result))
        return result

    def test_complete_capture_unchanged(self):
        result = self.measure(CAPTURE, 63)
        self.assertEqual(result["outcome"], "body_limited")
        self.assertEqual(result["capture_issues"], [])
        self.assertTrue(result["response_received"])
        self.assertEqual(self.measure(CAPTURE)["outcome"], "response")

    def test_missing_each_metric(self):
        for key in METRICS:
            capture = "\n".join(line for line in CAPTURE.split("\n") if not line.startswith(key + "="))
            with self.subTest(key=key):
                result = self.measure(capture)
                self.assertEqual(result["outcome"], "error")
                self.assertFalse(result["response_received"])
                self.assertEqual(result["curl_exit_code"], 0)
                self.assertIn("missing_metric:" + key, result["capture_issues"])
                self.assertNotIn(key, result["metrics"])
                self.assertEqual(len(result["metrics"]), len(METRICS) - 1)
                self.assertEqual(result["headers"]["x-cache"], ["MISS, HIT, HIT"])

    def test_invalid_each_metric(self):
        for key in METRICS:
            capture = "\n".join(key + "=private-invalid-value" if line.startswith(key + "=") else line
                                for line in CAPTURE.split("\n"))
            with self.subTest(key=key):
                result = self.measure(capture, 28)
                self.assertEqual(result["error"], "transfer timed out")
                self.assertFalse(result["response_received"])
                self.assertIn("invalid_metric:" + key, result["capture_issues"])
                self.assertNotIn(key, result["metrics"])
                self.assertEqual(len(result["metrics"]), len(METRICS) - 1)
                self.assertNotIn("private-invalid-value", str(result))

    def test_duplicate_metric_never_selected(self):
        for key in METRICS:
            original = next(line for line in CAPTURE.splitlines() if line.startswith(key + "="))
            with self.subTest(key=key):
                result = self.measure(CAPTURE + original + "\n" + original + "\n", 63)
                self.assertIn("duplicate_metric:" + key, result["capture_issues"])
                self.assertNotIn(key, result["metrics"])
                self.assertFalse(result["body_limited"])
                self.assertFalse(result["response_received"])
                self.assertEqual(result["outcome"], "error")

    def test_invalid_bounds_and_nonfinite_values(self):
        for key, replacement in (("time_total", "nan"), ("time_total", "-1"),
                                 ("time_total", "9" * 400), ("size_download", "9" * 5000),
                                 ("remote_port", "65536"), ("http_code", "999"),
                                 ("remote_ip", "fe80::1%private-scope")):
            with self.subTest(key=key, length=len(replacement)):
                capture = "\n".join(key + "=" + replacement if line.startswith(key + "=") else line
                                    for line in CAPTURE.split("\n"))
                result = self.measure(capture)
                self.assertIn("invalid_metric:" + key, result["capture_issues"])
                self.assertNotIn(key, result["metrics"])
                self.assertEqual(result["outcome"], "error")

    def test_header_entries_and_duplicates(self):
        _, _, metrics = CAPTURE.partition(METRICS_MARKER)
        raw = '{"x-cache":["HIT"],"bad":[1],"X-Cache":["MISS"],"x-cache":["HIT"],"server":["example"],"invalid name":["private-value"]}'
        result = self.measure(raw + METRICS_MARKER + metrics)
        self.assertEqual(result["headers"], {"server": ["example"]})
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["metrics"]["remote_ip"], "192.0.2.133")
        self.assertEqual(result["capture_issues"], ["invalid_header_entry"])
        self.assertEqual(result["outcome"], "error")
        self.assertNotIn("private-value", str(result))

    def test_bad_header_object_retains_metrics(self):
        _, _, metrics = CAPTURE.partition(METRICS_MARKER)
        for raw in ('{"server":', '[]', '[' * 2000 + ']' * 2000):
            with self.subTest(length=len(raw)):
                result = self.measure(raw + METRICS_MARKER + metrics, 63)
                self.assertEqual(result["headers"], {})
                self.assertEqual(len(result["metrics"]), len(METRICS))
                self.assertIn("invalid_header_object", result["capture_issues"])
                self.assertFalse(result["body_limited"])

    def test_missing_marker_recovers_only_complete_header_object(self):
        metrics, headers, complete, issues = recover_capture('{"x-cache":["HIT"]}')
        self.assertEqual(metrics, {})
        self.assertEqual(headers, {"x-cache": ["HIT"]})
        self.assertFalse(complete)
        self.assertIn("missing_metrics_marker", issues)
        self.assertEqual(recover_capture('{"x-cache":["HIT"],')[1], {})

    def test_report_and_qualification_fail_closed(self):
        raw, _, metrics = CAPTURE.partition(METRICS_MARKER)
        headers = json.loads(raw)
        headers.update({"set-cookie": ["private-test-value"], "x-custom": ["unexported-test-value"],
                        "location": ["https://other.example/?private-query"], "cf-ray": ["test-ray"]})
        capture = json.dumps(headers) + METRICS_MARKER + metrics.replace("time_total=0.126", "time_total=bad").replace("http_code=200", "http_code=302")
        args = SimpleNamespace(resolver=None, family=None, protocols=["h2"], no_asn=True,
                               connect_timeout=5, max_time=15, deadline=60, follow_redirects=True,
                               allow_cross_origin=True, require_protocol=[], require_h3=False,
                               require_status=[], expected_provider=None, include_header_values=True,
                               include_sensitive_header_values=True)
        dns = {"A": {"status": "NOERROR", "answers": [], "chain": ["example.com"],
                     "addresses": ["192.0.2.133"], "issue": None}}
        with patch("whoserves.http.run_bounded", return_value=(0, capture, "")) as run, \
                patch("whoserves.cli.collect_dns", return_value=dns), \
                patch("whoserves.cli.collect_network", return_value={"addresses": {}, "descriptions": {}, "skipped": []}):
            report = investigate(args, "example.com", "https://example.com/",
                                 {"path": "curl", "protocols": ["h2"]}, load_registry())
        run.assert_called_once()  # a damaged redirect response must not trigger another request
        report["qualification"] = evaluate(report, args, None)
        self.assertEqual(report["qualification"]["exit_code"], 20)
        self.assertEqual(report["attribution"]["state"], "NOT_OBSERVED")
        path = report["attribution"]["paths"]["h2"]
        self.assertEqual((path["candidates"], path["origin_candidates"], path["evidence_matrix"]["rows"]), ({}, [], []))
        self.assertIsNone(report["http"]["h2"]["metrics"]["time_total"])
        self.assertEqual(report["http"]["h2"]["capture_issues"], ["invalid_metric:time_total"])
        self.assertEqual(report["http"]["h2"]["header_inventory"]["additional_values"], {})
        self.assertEqual(report["network"]["address_context"]["192.0.2.133"], {"usable_response": False, "failed_response": True})
        self.assertEqual(report["redirects"]["h2"]["state"], "not_observed")
        for text in (render(report), render(report, verbose=True), json.dumps(report, allow_nan=False)):
            for secret in ("private-test-value", "unexported-test-value", "private-query"):
                self.assertNotIn(secret, text)
            self.assertIn("invalid_metric:time_total", text)
        self.assertIn("Partial HTTP evidence: status 302", render(report))
        self.assertIn("TTFB: 125.0 ms", render(report))


if __name__ == "__main__":
    unittest.main()

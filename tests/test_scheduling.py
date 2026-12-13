"""Initial probes retain priority under a shared deadline, without live DNS."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from test_collection import CAPTURE
from test_failed_context import success, failed
from whoserves.attribution import load_registry
from whoserves.cli import investigate, evaluate, skipped
from whoserves.http import measure_http
from whoserves.process import investigation_budget, budget_remaining


class TestScheduling(unittest.TestCase):
    def args(self, **overrides):
        values = dict(resolver=None, family=None, protocols=["h1", "h2", "h3"],
                      no_asn=True, connect_timeout=5, max_time=15, deadline=8,
                      follow_redirects=True, allow_cross_origin=True,
                      require_protocol=[], require_h3=False, require_status=[],
                      expected_provider=None)
        values.update(overrides)
        return SimpleNamespace(**values)

    def test_initial_order_before_dns_and_redirects(self):
        args = self.args()
        engine = {"path": "curl", "protocols": ["h1", "h2"]}
        now = [100.0]
        calls = []
        def probe(curl, url, protocol, **kwargs):
            calls.append((protocol, url, budget_remaining()))
            if url.endswith("other.example/"):
                now[0] += budget_remaining()
                return failed(protocol)
            if protocol == "h1":
                now[0] += 1
                return success(protocol, status=302, headers={"location": ["https://other.example/"]})
            return success(protocol)
        def dns(host, resolver):
            calls.append(("dns", host, budget_remaining()))
            now[0] += 0.25
            return {}
        with patch("time.monotonic", side_effect=lambda: now[0]), \
                patch("whoserves.cli.measure_http", side_effect=probe), \
                patch("whoserves.cli.collect_dns", side_effect=dns), \
                patch("whoserves.cli.collect_network", return_value={"addresses": {}, "descriptions": {}, "skipped": []}), \
                investigation_budget(args.deadline):
            report = investigate(args, "example.com", "https://example.com/", engine, load_registry())
        self.assertEqual([(kind, target) for kind, target, _ in calls], [
            ("h1", "https://example.com/"), ("h2", "https://example.com/"),
            ("dns", "example.com"), ("dns", "other.example"), ("h1", "https://other.example/")])
        self.assertEqual(calls[0][2], 3)  # unsupported h3 takes no share
        self.assertEqual(calls[1][2], 5)  # unused h1 time redistributed
        self.assertEqual(report["policy"]["initial_dns_reserve_seconds"], 2)
        self.assertEqual(report["http"]["h2"]["outcome"], "response")
        self.assertEqual(report["redirects"]["h1"]["state"], "error")
        self.assertTrue(report["runtime"]["deadline_reached"])

    def test_slow_initial_probes_leave_dns_budget(self):
        args = self.args(follow_redirects=False)
        now = [100.0]
        shares = []
        def probe(curl, url, protocol, **kwargs):
            share = budget_remaining()
            shares.append(share)
            now[0] += share
            return failed(protocol, "")
        def dns(host, resolver):
            self.assertAlmostEqual(budget_remaining(), 2)
            now[0] += budget_remaining()
            return {}
        with patch("time.monotonic", side_effect=lambda: now[0]), \
                patch("whoserves.cli.measure_http", side_effect=probe), \
                patch("whoserves.cli.collect_dns", side_effect=dns) as d, \
                investigation_budget(args.deadline):
            report = investigate(args, "example.com", "https://example.com/", {"path": "curl", "protocols": args.protocols}, load_registry())
        self.assertEqual(shares, [2, 2, 2])
        d.assert_called_once()
        self.assertEqual(report["attribution"]["state"], "NOT_OBSERVED")
        self.assertEqual(evaluate(report, args, None)["exit_code"], 20)

    def test_nested_budget_cannot_extend_parent(self):
        with patch("time.monotonic", return_value=100):
            with investigation_budget(2):
                with investigation_budget(10):
                    self.assertEqual(budget_remaining(), 2)
                with investigation_budget(0.5):
                    self.assertEqual(budget_remaining(), 0.5)
                self.assertEqual(budget_remaining(), 2)
        self.assertEqual(budget_remaining(), float("inf"))

    @patch("whoserves.http.run_bounded", return_value=(28, CAPTURE, ""))
    def test_effective_curl_limits_and_no_time(self, runner):
        with patch("time.monotonic", return_value=100), investigation_budget(2):
            result = measure_http("curl", "https://example.com/", "h2")
        command = runner.call_args.args[0]
        self.assertEqual(float(command[command.index("--max-time") + 1]), 1.9)
        self.assertEqual(float(command[command.index("--connect-timeout") + 1]), 1.9)
        self.assertEqual(result["effective_max_time_seconds"], 1.9)
        self.assertTrue(result["budget_limited"])
        self.assertEqual(result["outcome"], "error")
        self.assertEqual(result["http_status"], 200)
        runner.reset_mock()
        with investigation_budget(0):
            result = measure_http("curl", "https://example.com/", "h2")
        runner.assert_not_called()
        self.assertTrue(result["budget_limited"])
        self.assertEqual(result["effective_max_time_seconds"], 0)
        self.assertEqual(result["outcome"], "skipped")

    def test_deadline_skips_are_not_capability_failures(self):
        args = self.args()
        with investigation_budget(0), patch("whoserves.cli.measure_http") as probe, \
                patch("whoserves.cli.collect_dns", return_value={}):
            report = investigate(args, "example.com", "https://example.com/", {"path": "curl", "protocols": ["h1"]}, load_registry())
        probe.assert_not_called()
        self.assertEqual(report["http"]["h1"]["error"], "insufficient measurement budget remaining")
        self.assertEqual(report["http"]["h2"]["error"], "local curl lacks protocol support")
        self.assertIn("no requested protocol tested within measurement budget", evaluate(report, args, None)["unresolved"])

"""Failed peer enrichment is diagnostic, never a provider vote."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from whoserves.attribution import load_registry
from whoserves.cli import evaluate, investigate, skipped
from whoserves.report import render

IP = "198.51.100.10"
OTHER = "192.0.2.50"


def failed(protocol, ip=IP):
    return dict(skipped(protocol, "certificate verification failed"),
                outcome="error", curl_exit_code=60,
                metrics={"remote_ip": ip, "ssl_verify_result": "20"})


def success(protocol, ip=IP, status=200, headers=None):
    return dict(skipped(protocol, None), outcome="response", response_received=True,
                http_status=status, negotiated_protocol=protocol, protocol_matched=True,
                curl_exit_code=0, metrics={"remote_ip": ip}, headers=headers or {})


class TestFailedContext(unittest.TestCase):
    def collect(self, responses, *, no_asn=False, follow=False, network=None):
        args = SimpleNamespace(resolver=None, family=None, protocols=["h1", "h2", "h3"],
                               no_asn=no_asn, connect_timeout=5, max_time=15, deadline=60,
                               follow_redirects=follow, allow_cross_origin=follow,
                               require_protocol=[], require_h3=False, require_status=[],
                               expected_provider=None)
        dns = {"A": {"status": "NOERROR", "answers": [], "chain": ["example.com"],
                     "addresses": [IP, OTHER], "issue": None}}
        engine = {"path": "curl", "protocols": ["h1", "h2"]}
        if network is None:
            network = {"addresses": {}, "descriptions": {}, "skipped": []}
        with patch("whoserves.cli.collect_dns", return_value=dns), \
                patch("whoserves.cli.collect_network", return_value=network) as n, \
                patch("whoserves.cli.measure_http", side_effect=responses):
            report = investigate(args, "example.com", "https://example.com/", engine, load_registry())
        report["qualification"] = evaluate(report, args, None)
        return report, n.call_args

    def test_tls_failure_context_without_votes(self):
        network = {"addresses": {IP: {"origins": [{"asns": [13335], "prefix": "198.51.100.0/24"}],
                                      "ptr": {"status": "NOERROR", "answers": [{"type": "PTR", "value": "peer.example."}]}}},
                   "descriptions": {13335: {"description": {"as_name": "Example operator"}}}, "skipped": []}
        report, call = self.collect([failed("h1"), failed("h2")], network=network)
        self.assertEqual(call.args, ([IP], None))
        self.assertTrue(call.kwargs["lookup_asn"])
        machine = json.loads(json.dumps(report))
        self.assertEqual(machine["network"]["address_context"][IP],
                         {"usable_response": False, "failed_response": True})
        self.assertEqual(machine["attribution"]["state"], "NOT_OBSERVED")
        self.assertEqual(machine["qualification"]["exit_code"], 20)
        for path in machine["attribution"]["paths"].values():
            self.assertEqual(path["state"], "NOT_OBSERVED")
            self.assertEqual(path["candidates"], {})
            self.assertEqual(path["origin_candidates"], [])
            self.assertEqual(path["evidence_matrix"]["rows"], [])
        for verbose in (False, True):
            text = render(report, verbose=verbose)
            for value in ("certificate verification failed IP=" + IP, "AS13335 Example operator",
                          "peer.example.", "not attribution evidence", "[FAIL] no usable HTTP response"):
                self.assertIn(value, text)
        self.assertIn("TLS verify result: 20", render(report, verbose=True))

    def test_no_peer_dns_context_and_no_asn(self):
        report, call = self.collect([failed("h1", ""), failed("h2", "invalid")], no_asn=True)
        self.assertEqual(call.args, ([OTHER, IP], None))
        self.assertFalse(call.kwargs["lookup_asn"])
        self.assertEqual(report["network"]["address_context"], {})
        self.assertEqual(report["network"]["dns_address_context"],
                         {IP: ["example.com"], OTHER: ["example.com"]})
        self.assertIn("No connected IP available", render(report))
        _, call = self.collect([failed("h1"), failed("h2")], no_asn=True)
        self.assertEqual(call.args, ([IP], None))
        self.assertFalse(call.kwargs["lookup_asn"])

    def test_usable_peer_priority_and_no_cross_path_votes(self):
        report, call = self.collect([failed("h1", OTHER), success("h2")])
        self.assertEqual(call.args, ([IP, OTHER], None))
        self.assertEqual(report["attribution"]["paths"]["h1"]["state"], "NOT_OBSERVED")
        self.assertEqual(report["attribution"]["paths"]["h2"]["state"], "UNKNOWN")
        self.assertEqual(report["qualification"]["exit_code"], 0)
        report, call = self.collect([failed("h1"), success("h2")])
        self.assertEqual(call.args, ([IP], None))
        self.assertEqual(report["network"]["address_context"][IP],
                         {"usable_response": True, "failed_response": True})

    def test_failed_redirect_context_is_separate(self):
        report, call = self.collect([
            success("h1", status=302, headers={"location": ["https://other.example/"]}),
            success("h2"), failed("h1", OTHER)], follow=True)
        self.assertEqual(call.args, ([IP, OTHER], None))
        hop = report["redirects"]["h1"]["hops"][0]
        self.assertEqual(hop["attribution"]["state"], "NOT_OBSERVED")
        self.assertEqual(report["attribution"]["paths"]["h1"]["state"], "UNKNOWN")
        self.assertIn("IP=" + OTHER + " (diagnostic context only)", render(report))
        self.assertEqual(report["qualification"]["exit_code"], 10)

    def test_skipped_enrichment_is_explicit(self):
        report, call = self.collect([failed("h1", "127.0.0.1"), failed("h2", "127.0.0.1")],
                                    network={"addresses": {}, "descriptions": {}, "skipped": [
                                        {"ip": "127.0.0.1", "reason": "not a public unicast address"}]})
        self.assertEqual(call.args, (["127.0.0.1"], None))
        self.assertIn("enrichment skipped: not a public unicast address", render(report))
        self.assertEqual(report["qualification"]["exit_code"], 20)

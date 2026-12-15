"""Collected evidence remains useful even without qualifying attribution."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from whoserves.attribution import load_registry
from whoserves.cli import evaluate, investigate, skipped
from whoserves.report import render

IP = "192.0.2.10"
OTHER = "198.51.100.20"


def dns_response(status="NOERROR", **fields):
    return dict(status=status, answers=[], error=None, **fields)


def response(protocol="h1", ip=IP, status=200, headers=None):
    return dict(skipped(protocol, None), outcome="response", response_received=True,
                http_status=status, negotiated_protocol=protocol, protocol_matched=True,
                curl_exit_code=0, metrics={"remote_ip": ip}, headers=headers or {})


def failure(protocol="h1", ip=IP, partial=False):
    result = dict(skipped(protocol, "transfer timed out"), outcome="error",
                  curl_exit_code=28, metrics={"remote_ip": ip, "time_connect": "0.001",
                                              "time_total": "1.0"})
    if partial:
        result.update(http_status=200, negotiated_protocol="h1", response_received=True,
                      headers={"content-length": ["16"], "x-cache": ["HIT"],
                               "set-cookie": ["private-test-value"],
                               "x-custom": ["unexported-test-value"]})
        result["metrics"].update(time_starttransfer="0.002", size_download="4")
    return result


class TestDiagnosticReporting(unittest.TestCase):
    def collect(self, responses, *, dns=None, network=None, no_asn=False, follow=False):
        args = SimpleNamespace(resolver=None, family=None, protocols=["h1"],
                               no_asn=no_asn, connect_timeout=5, max_time=15, deadline=60,
                               follow_redirects=follow, allow_cross_origin=follow,
                               require_protocol=[], require_h3=False, require_status=[],
                               expected_provider=None, include_header_values=True,
                               include_sensitive_header_values=True)
        if dns is None:
            dns = {"A": dns_response(chain=["example.com"], addresses=[IP], issue=None)}
        if network is None:
            network = {"addresses": {}, "descriptions": {}, "skipped": []}
        with patch("whoserves.cli.collect_dns", side_effect=lambda host, _: dns[host] if follow else dns), \
                patch("whoserves.cli.collect_network", return_value=network), \
                patch("whoserves.cli.measure_http", side_effect=responses):
            report = investigate(args, "example.com", "https://example.com/",
                                 {"path": "curl", "protocols": ["h1"]}, load_registry())
        report["qualification"] = evaluate(report, args, None)
        return report

    def check_text(self, report, *expected):
        for verbose in (False, True):
            text = render(report, verbose=verbose)
            for value in expected:
                self.assertIn(value, text)
            self.assertNotIn("private-test-value", text)
            self.assertNotIn("unexported-test-value", text)

    def test_dns_attribution_verbose_only_and_no_mutation(self):
        dns = {"A": dns_response(chain=["example.com", "edge.map.fastly.net"],
                                 addresses=[IP], issue=None)}
        report = self.collect([response(headers={"x-served-by": ["cache-xyz12345-XYZ"]})], dns=dns)
        before = json.dumps(report, sort_keys=True)
        concise = render(report)
        verbose = render(report, verbose=True)
        self.assertNotIn("DNS ATTRIBUTION", concise)
        self.assertIn("DNS ATTRIBUTION", verbose)
        self.assertIn("H1 | Fastly: MATCH", verbose)
        self.assertIn("AAAA: not collected", verbose)
        self.assertEqual(json.dumps(report, sort_keys=True), before)
        self.assertEqual(render(report), concise)

    def test_partial_http_no_votes_or_sensitive_export(self):
        report = self.collect([failure(partial=True)])
        self.check_text(report, "Partial HTTP evidence: status 200", "not attribution evidence",
                        "Negotiated: HTTP/1.1", "TTFB: 2.0 ms", "Body bytes received: 4",
                        "content-length: 16", "x-cache: HIT", "curl exit:  28")
        self.assertEqual(report["qualification"]["exit_code"], 20)
        self.assertEqual(report["attribution"]["state"], "NOT_OBSERVED")
        self.assertEqual(report["attribution"]["paths"]["h1"]["evidence_matrix"]["rows"], [])
        serialized = json.dumps(report)
        self.assertNotIn("private-test-value", serialized)
        self.assertNotIn("unexported-test-value", serialized)
        self.assertEqual(report["http"]["h1"]["header_inventory"]["capture_state"], "partial")

    def test_no_peer_dns_chain_and_retry(self):
        dns = {"A": dns_response(chain=["example.com", "edge.example.net"], addresses=[IP],
                                 issue=None, retry_recovered=True, attempt_count=2),
               "AAAA": dict(dns_response("ERROR", chain=["example.com"], addresses=[],
                                         issue="ERROR", attempt_count=2), error="DNS query timed out")}
        dns["A"]["answers"] = [{"name": "example.com", "ttl": 60, "type": "CNAME", "value": "edge.example.net."}]
        report = self.collect([failure(ip="")], dns=dns)
        self.check_text(report, "No connected IP available", "edge.example.net", "retry recovered",
                        "DNS query timed out", "2 attempts")
        self.assertIn("(DNS only)", render(report))
        self.assertEqual(report["network"]["address_context"], {})

    def test_mapping_issue_and_deadline(self):
        dns = {"A": dns_response(chain=["example.com"], addresses=[], issue="CNAME loop"),
               "AAAA": dict(dns_response("ERROR", chain=["example.com"], addresses=[], issue="ERROR",
                                         attempt_count=0, attempt_skipped_reason="investigation deadline reached"),
                            error="investigation deadline reached")}
        self.check_text(self.collect([failure(ip="")], dns=dns), "CNAME loop", "investigation deadline reached")

    def test_origin_failed_ptr_retained(self):
        network = {"addresses": {IP: {"origins": [], "origin_lookup": dns_response("SERVFAIL", attempt_count=2),
                    "parse_errors": 0, "ptr": {"status": "NOERROR", "answers": [{"type": "PTR", "value": "peer.example."}]}}},
                   "descriptions": {}, "skipped": []}
        self.check_text(self.collect([response()], network=network), "Origin lookup: SERVFAIL",
                        "2 attempts", "No usable origin records", "PTR: peer.example.")

    def test_origin_disabled(self):
        network = {"addresses": {IP: {"origins": [], "origin_lookup": None, "ptr": dns_response()}},
                   "descriptions": {}, "skipped": []}
        self.check_text(self.collect([response()], network=network, no_asn=True),
                        "Origin lookup disabled (--no-asn)", "No PTR records observed")

    def test_skipped_successful_peers(self):
        for ip, reason in (("127.0.0.1", "not a public unicast address"), (IP, "IP lookup limit reached")):
            with self.subTest(reason=reason):
                network = {"addresses": {}, "descriptions": {}, "skipped": [{"ip": ip, "reason": reason}]}
                report = self.collect([response(ip=ip)], network=network)
                self.check_text(report, ip + " — enrichment skipped: " + reason)
                self.assertEqual(report["qualification"]["exit_code"], 0)

    def test_description_and_ptr_unavailable(self):
        network = {"addresses": {IP: {"origins": [{"asns": [64496], "prefix": "192.0.2.0/24"}],
                    "origin_lookup": dns_response(), "ptr": dns_response("NXDOMAIN")}},
                   "descriptions": {64496: {"description": None, "lookup": dns_response("SERVFAIL")}}, "skipped": []}
        self.check_text(self.collect([response()], network=network), "AS64496 description unavailable: SERVFAIL",
                        "PTR status: NXDOMAIN", "No PTR records observed")

    def test_failed_redirect_diagnostics(self):
        dns = {"example.com": {"A": dns_response(chain=["example.com"], addresses=[IP])},
               "other.example": {"A": dns_response(chain=["other.example"], addresses=[OTHER]),
                                 "AAAA": dns_response("SERVFAIL", attempt_count=2)}}
        report = self.collect([response(status=302, headers={"location": ["https://other.example/"]}),
                               failure(ip=OTHER, partial=True)], dns=dns, follow=True)
        self.check_text(report, "Hop DNS:", "AAAA: SERVFAIL", "2 attempts", "Partial HTTP evidence: status 200")
        self.assertIn(OTHER, render(report))
        self.assertEqual(report["attribution"]["paths"]["h1"]["state"], "UNKNOWN")
        self.assertEqual(report["redirects"]["h1"]["hops"][0]["attribution"]["state"], "NOT_OBSERVED")
        self.assertEqual(report["qualification"]["exit_code"], 10)

"""DNS-only enrichment preserves provenance and existing resource limits."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import PropertyMock, patch

from whoserves.attribution import load_registry
from whoserves.cli import evaluate, investigate, skipped
from whoserves.dns import collect_network, MAX_IP_LOOKUPS
from whoserves.process import investigation_budget
from whoserves.report import render

IP = "192.0.2.10"
OTHER = "198.51.100.20"
V6 = "2001:db8::10"


def mapping(host, addresses, **kw):
    return dict(status="NOERROR", answers=[], chain=[host], addresses=addresses,
                issue=None) | kw


def failed(protocol="h1", ip=""):
    return dict(skipped(protocol, "connection failed"), outcome="error",
                curl_exit_code=7, metrics={"remote_ip": ip})


def success(protocol="h1", ip=IP, status=200, headers=None):
    return dict(skipped(protocol, None), outcome="response", response_received=True,
                http_status=status, negotiated_protocol=protocol, protocol_matched=True,
                curl_exit_code=0, metrics={"remote_ip": ip}, headers=headers or {})


class TestDNSContext(unittest.TestCase):
    def collect(self, responses, *, dns=None, family=None, follow=False,
                protocols=("h1",), supported=("h1", "h2"), network=None, no_asn=False):
        if dns is None:
            dns = {"example.com": {"A": mapping("example.com", [IP, OTHER]),
                                   "AAAA": mapping("example.com", [V6])}}
        args = SimpleNamespace(resolver=None, family=family, protocols=protocols,
                               no_asn=no_asn, connect_timeout=5, max_time=15, deadline=60,
                               follow_redirects=follow, allow_cross_origin=follow,
                               require_protocol=[], require_h3=False, require_status=[],
                               expected_provider=None)
        with patch("whoserves.cli.collect_dns", side_effect=lambda name, _: dns[name]), \
                patch("whoserves.cli.collect_network", side_effect=collect_network if network is None else None,
                      return_value=network) as collector, \
                patch("whoserves.cli.measure_http", side_effect=responses):
            report = investigate(args, "example.com", "https://example.com/",
                                 {"path": "curl", "protocols": supported}, load_registry())
        report["qualification"] = evaluate(report, args, None)
        return report, collector.call_args

    def test_dns_only_provenance_and_no_votes(self):
        # Simulate a registered ASN in the enrichment result, without external traffic.
        network = {"addresses": {IP: {"origins": [{"asns": [13335], "prefix": "192.0.2.0/24"}],
                                        "ptr": {"status": "NOERROR", "answers": [{"type": "PTR", "value": "edge.example."}]}}},
                   "descriptions": {13335: {"description": {"as_name": "Example operator"}}},
                   "skipped": []}
        report, call = self.collect([failed()], family=4, network=network)
        self.assertEqual(call.args, ([IP, OTHER], None))
        machine = json.loads(json.dumps(report))
        self.assertEqual(machine["network"]["address_context"], {})
        self.assertEqual(machine["network"]["dns_address_context"], {IP: ["example.com"], OTHER: ["example.com"]})
        self.assertEqual(machine["attribution"]["state"], "NOT_OBSERVED")
        path = machine["attribution"]["paths"]["h1"]
        self.assertFalse(path["remote_ip"])
        self.assertEqual((path["candidates"], path["origin_candidates"], path["evidence_matrix"]["rows"]), ({}, [], []))
        self.assertEqual(machine["qualification"]["exit_code"], 20)
        for verbose in (False, True):
            text = render(report, verbose=verbose)
            for value in ("DNS-resolved context only for example.com", "not attribution evidence", "AS13335 Example operator", "PTR: edge.example."):
                self.assertIn(value, text)

    def test_invalid_mappings_and_family(self):
        dns = {"example.com": {"A": mapping("example.com", [IP, V6, "bad", IP]),
                               "AAAA": mapping("example.com", [V6, IP, "fe80::1%eth0"])}}
        for family, expected in ((4, [IP]), (6, [V6]), (None, [IP, V6])):
            with self.subTest(family=family):
                report, call = self.collect([failed()], dns=dns, family=family)
                self.assertEqual(call.args[0], expected)
        for mapping_change in ({"status": "SERVFAIL"}, {"issue": "CNAME loop"}, {"chain": ["other.example"]}):
            with self.subTest(change=mapping_change):
                dns["example.com"]["A"] = mapping("example.com", [IP], **mapping_change)
                report, call = self.collect([failed()], dns=dns, family=4)
                self.assertEqual(call.args[0], [])
                self.assertEqual(report["network"]["dns_address_context"], {})

    def test_no_extra_enrichment_with_peer_or_skipped_only(self):
        for responses, supported, expected in (([success(), failed("h2")], ("h1", "h2"), [IP]),
                                               ([failed(ip=IP), failed("h2")], ("h1", "h2"), [IP]),
                                               ([], (), [])):
            with self.subTest(expected=expected, supported=supported):
                report, call = self.collect(responses, protocols=("h1", "h2"), supported=supported)
                self.assertEqual(call.args[0], expected)
                self.assertEqual(report["network"]["dns_address_context"], {})

    def test_redirect_priority_overlap_and_isolation(self):
        dns = {"example.com": {"A": mapping("example.com", [IP])},
               "other.example": {"A": mapping("other.example", [IP, OTHER])}}
        report, call = self.collect([success(status=302, headers={"location": ["https://other.example/"]}),
                                    failed("h2", ip=V6), failed()], dns=dns, follow=True, protocols=("h1", "h2"))
        self.assertEqual(call.args[0], [IP, V6, OTHER])
        self.assertEqual(report["network"]["dns_address_context"], {IP: ["other.example"], OTHER: ["other.example"]})
        self.assertEqual(report["network"]["address_context"][IP], {"usable_response": True, "failed_response": False})
        hop = report["redirects"]["h1"]["hops"][0]["attribution"]
        self.assertEqual(hop["state"], "NOT_OBSERVED")
        self.assertEqual(hop["candidates"], {})
        self.assertEqual(report["attribution"]["paths"]["h1"]["state"], "UNKNOWN")
        self.assertIn("DNS-resolved context only for other.example", render(report))

    def test_private_addresses_never_queried(self):
        dns = {"example.com": {"A": mapping("example.com", ["127.0.0.1", "172.31.255.254"]),
                               "AAAA": mapping("example.com", ["::1"])}}
        with patch("whoserves.dns.query") as query:
            report, _ = self.collect([failed()], dns=dns)
        query.assert_not_called()
        self.assertEqual(len(report["network"]["skipped"]), 3)
        self.assertIn("not a public unicast address", render(report))
        self.assertIn("DNS-resolved context only", render(report))

    def test_shared_lookup_limit_no_asn_and_deadline(self):
        addresses = [f"192.0.2.{i}" for i in range(1, MAX_IP_LOOKUPS + 3)]
        dns = {"example.com": {"A": mapping("example.com", addresses)}}
        with patch("ipaddress.IPv4Address.is_global", new_callable=PropertyMock, return_value=True), \
                patch("whoserves.dns.query", return_value={"status": "NOERROR", "answers": []}) as query:
            report, call = self.collect([failed()], dns=dns, no_asn=True)
            self.assertFalse(call.kwargs["lookup_asn"])
            self.assertEqual(query.call_count, MAX_IP_LOOKUPS)
            self.assertTrue(all(c.args[1] == "PTR" for c in query.call_args_list))
            self.assertEqual(len(report["network"]["addresses"]), MAX_IP_LOOKUPS)
            self.assertEqual(len(report["network"]["skipped"]), 2)
        with patch("ipaddress.IPv4Address.is_global", new_callable=PropertyMock, return_value=True), \
                patch("whoserves.dns.run_bounded") as run, investigation_budget(0):
            network = collect_network([IP])
            run.assert_not_called()
            self.assertEqual(network["addresses"][IP]["ptr"]["attempt_count"], 0)


if __name__ == "__main__":
    unittest.main()

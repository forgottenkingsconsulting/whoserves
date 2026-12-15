import copy
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from whoserves.attribution import attribute, load_registry
from whoserves.cli import evaluate, http_signals, investigate, skipped
from whoserves.report import render
from whoserves.dns import delivery_mapping, parse_answer


IP = "198.51.100.10"

NETWORK = {
    "addresses": {
        IP: {
            "origins": [{"asns": [13335]}],
            "ptr": {"answers": []},
        },
    },
    "descriptions": {},
}


def response(headers, status=200):
    return {
        "outcome": "response",
        "response_received": True,
        "http_status": status,
        "metrics": {"remote_ip": IP},
        "headers": headers,
    }


class TestIntegration(unittest.TestCase):

    def setUp(self):
        self.registry = load_registry()

    def identify(self, headers, dns=None, network=None):
        result = attribute(
            "cdn.jsdelivr.net",
            {"h2": response(headers)},
            dns or {},
            NETWORK if network is None else network,
            self.registry,
        )
        return result["paths"]["h2"]

    def test_generic_served_by(self):
        path = self.identify({
            "cf-ray": ["example-XYZ"],
            "server": ["cloudflare"],
            "x-served-by": ["marketing-site"],
        })

        self.assertEqual(path["provider"], "cloudflare")
        self.assertEqual(path["state"], "VERIFIED")
        self.assertNotIn("fastly", path["candidates"])
        self.assertEqual(path["secondary_candidates"], {})

    def test_layered_headers(self):
        path = self.identify({
            "cf-ray": ["example-XYZ"],
            "server": ["cloudflare"],
            "x-served-by": [
                "cache-xyz-test12345-XYZ, "
                "cache-abc-test67890-ABC"
            ],
        })

        self.assertEqual(path["provider"], "cloudflare")
        self.assertEqual(path["state"], "VERIFIED")
        self.assertIn("fastly", path["secondary_candidates"])

    def test_unknown_operator_consumer_report_and_qualification(self):
        args = SimpleNamespace(resolver=None, family=None, protocols=["h1", "h2"],
                               no_asn=False, connect_timeout=5, max_time=15, deadline=60,
                               follow_redirects=False, allow_cross_origin=False,
                               require_protocol=[], require_h3=False, require_status=[],
                               expected_provider="meta")
        other_ip = "192.0.2.50"
        dns = {"A": {"status": "NOERROR", "answers": [], "chain": ["example.com"],
                     "addresses": [IP, other_ip], "issue": None}}
        network = {"addresses": {
            IP: {"origins": [{"asns": [64496], "prefix": "198.51.100.0/24"}],
                 "ptr": {"status": "NXDOMAIN", "answers": []}},
            other_ip: {"origins": [{"asns": [64497], "prefix": "192.0.2.0/24"}],
                       "ptr": {"status": "NXDOMAIN", "answers": []}}},
            "descriptions": {64496: {"description": {"as_name": "Example Networks"}},
                             64497: {"description": {"as_name": "Other Networks"}}}}
        def measured(protocol, ip):
            return dict(skipped(protocol, None), outcome="response", response_received=True,
                        negotiated_protocol=protocol, protocol_matched=True, http_status=200,
                        curl_exit_code=0, metrics={"remote_ip": ip}, headers={})
        engine = {"path": "curl", "protocols": ["h1", "h2"]}
        with patch("whoserves.cli.collect_dns", return_value=dns), \
                patch("whoserves.cli.collect_network", return_value=network), \
                patch("whoserves.cli.measure_http", side_effect=[measured("h1", IP), measured("h2", other_ip)]):
            report = investigate(args, "example.com", "https://example.com/", engine, self.registry)
        report["qualification"] = evaluate(report, args, None)
        self.assertEqual(report["qualification"]["exit_code"], 0)
        self.assertEqual(evaluate(report, args, ("networks", "meta"))["exit_code"], 10)
        machine = json.loads(json.dumps(report))["attribution"]
        self.assertEqual((machine["state"], machine["provider"]), ("UNKNOWN", None))
        self.assertEqual(machine["paths"]["h1"]["origin_candidates"],
                         [{"asn": 64496, "as_name": "Example Networks"}])
        self.assertEqual(machine["paths"]["h2"]["origin_candidates"],
                         [{"asn": 64497, "as_name": "Other Networks"}])
        for verbose in (False, True):
            text = render(report, verbose=verbose)
            self.assertIn("Network:        Unclassified", text)
            self.assertIn("Possible operator(s)", text)
            self.assertIn("Origin hint: AS64496 Example Networks", text)
            self.assertIn("Origin hint: AS64497 Other Networks", text)
            self.assertIn("Routing hints, not verified delivery-network attribution.", text)
        # A single observed origin with a description is a likely routing lead,
        # never a formal LIKELY provider classification.
        report["attribution"]["paths"]["h2"]["origin_candidates"] = machine["paths"]["h1"]["origin_candidates"]
        self.assertIn("Likely origin operator", render(report))
        self.assertEqual(report["attribution"]["state"], "UNKNOWN")

    def test_mixed_evidence_consumer_report_and_qualification(self):
        args = SimpleNamespace(resolver=None, family=None, protocols=["h1", "h2", "h3"],
                               no_asn=False, connect_timeout=5, max_time=15, deadline=60,
                               follow_redirects=False, allow_cross_origin=False,
                               require_protocol=[], require_h3=False, require_status=[],
                               expected_provider="akamai")
        dns = {"A": {"status": "NOERROR", "answers": [],
                     "chain": ["example.com", "edge.akamaiedge.net"],
                     "addresses": [IP], "issue": None}}
        network = {"addresses": {IP: {"origins": [{"asns": [16625],
                                                   "prefix": "198.51.100.0/24"}],
                                      "ptr": {"status": "NXDOMAIN", "answers": []}}},
                   "descriptions": {}}
        def measured(protocol):
            return dict(skipped(protocol, None), outcome="body_limited", response_received=True,
                        negotiated_protocol=protocol, protocol_matched=True, http_status=200,
                        curl_exit_code=63, body_limited=True,
                        metrics={"remote_ip": IP, "time_starttransfer": "0.01",
                                 "size_download": "65536"},
                        headers={"x-served-by": ["cache-xyz12345-XYZ"]})
        engine = {"path": "curl", "protocols": ["h1", "h2"]}
        with patch("whoserves.cli.collect_dns", return_value=dns), \
                patch("whoserves.cli.collect_network", return_value=network), \
                patch("whoserves.cli.measure_http", side_effect=[measured("h1"), measured("h2")]):
            report = investigate(args, "example.com", "https://example.com/", engine, self.registry)
        report["qualification"] = evaluate(report, args, ("networks", "akamai"))
        self.assertEqual(report["qualification"]["exit_code"], 0)
        self.assertEqual(evaluate(report, args, ("networks", "fastly"))["exit_code"], 20)
        error = copy.deepcopy(report)
        error["http"]["h3"]["outcome"] = "error"
        self.assertEqual(evaluate(error, args, ("networks", "akamai"))["exit_code"], 10)
        machine = json.loads(json.dumps(report))["attribution"]
        self.assertEqual((machine["provider"], machine["state"], machine["observed_paths"]),
                         ("akamai", "VERIFIED", 2))
        for protocol in ("h1", "h2"):
            path = machine["paths"][protocol]
            self.assertEqual(set(path["candidates"]), {"akamai"})
            self.assertEqual(path["secondary_candidates"]["fastly"]["families"], ["headers"])
        self.assertEqual(machine["paths"]["h3"]["state"], "NOT_OBSERVED")
        for verbose in (False, True):
            text = render(report, verbose=verbose)
            self.assertIn("Network:        Akamai", text)
            self.assertIn("Attribution:    VERIFIED", text)
            self.assertIn("Secondary (H1) | Fastly | x-served-by:", text)
            self.assertIn("Akamai: DNS=MATCH | ASN=MATCH | HTTP headers=NO MATCH | 2/3", text)
            self.assertIn("Fastly (secondary): DNS=NO MATCH | ASN=NO MATCH | HTTP headers=MATCH | 1/3", text)
            self.assertIn("competing header-only matches are secondary", text)
            self.assertIn("Secondary signals do not establish additional delivery hops.", text)

    def test_ordered_dns_redirect_and_qualification(self):
        args = SimpleNamespace(resolver=None, family=None, protocols=["h2"],
                               no_asn=False, connect_timeout=5, max_time=15, deadline=60,
                               follow_redirects=True, allow_cross_origin=True,
                               require_protocol=[], require_h3=False, require_status=[200],
                               expected_provider="akamai")
        other_ip = "192.0.2.50"
        # Deliberately shuffle answer records: the collector must follow
        # CNAME relationships, not the order of records in the reply.
        def mapping(host, lines):
            raw = parse_answer(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n" + lines)
            return {"A": dict(raw, **delivery_mapping(host, raw, "A"))}
        initial = mapping("example.com",
                          f"edge.akamaiedge.net. 60 IN A {IP}\n"
                          "edge.aaplimg.com. 60 IN CNAME edge.akamaiedge.net.\n"
                          "example.com. 60 IN CNAME edge.aaplimg.com.\n")
        destination = mapping("other.example",
                              f"edge.aaplimg.com. 60 IN A {other_ip}\n"
                              "other.example. 60 IN CNAME edge.aaplimg.com.\n")
        network = {"addresses": {
            IP: {"origins": [{"asns": [16625], "prefix": "198.51.100.0/24"}],
                 "ptr": {"status": "NXDOMAIN", "answers": []}},
            other_ip: {"origins": [{"asns": [714], "prefix": "192.0.2.0/24"}],
                       "ptr": {"status": "NXDOMAIN", "answers": []}}},
            "descriptions": {}}
        def measured(ip, status, headers):
            return dict(skipped("h2", None), outcome="response", response_received=True,
                        negotiated_protocol="h2", protocol_matched=True, http_status=status,
                        curl_exit_code=0, metrics={"remote_ip": ip}, headers=headers)
        engine = {"path": "curl", "protocols": ["h2"]}
        with patch("whoserves.cli.collect_dns", side_effect=[initial, destination]), \
                patch("whoserves.cli.collect_network", return_value=network), \
                patch("whoserves.cli.measure_http", side_effect=[
                    measured(IP, 301, {"location": ["https://other.example/"]}),
                    measured(other_ip, 200, {})]):
            report = investigate(args, "example.com", "https://example.com/", engine, self.registry)
        report["qualification"] = evaluate(report, args, ("networks", "akamai"))
        self.assertEqual(report["qualification"]["exit_code"], 0)
        self.assertEqual(evaluate(report, args, ("networks", "apple"))["exit_code"], 20)
        machine = json.loads(json.dumps(report))
        path = machine["attribution"]["paths"]["h2"]
        self.assertEqual((path["state"], path["provider"]), ("VERIFIED", "akamai"))
        self.assertEqual(path["secondary_candidates"]["apple"]["families"], ["dns"])
        self.assertEqual(path["decision_rule"], "ordered_dns")
        matrix = {row["provider"]: row for row in path["evidence_matrix"]["rows"]}
        self.assertEqual(matrix["akamai"]["matching_families"], 2)
        self.assertEqual(matrix["apple"]["role"], "secondary")
        self.assertEqual(machine["dns"]["A"]["chain"],
                         ["example.com", "edge.aaplimg.com", "edge.akamaiedge.net"])
        redirect = machine["redirects"]["h2"]
        self.assertEqual(redirect["state"], "complete")
        hop = redirect["hops"][0]["attribution"]
        self.assertEqual((hop["state"], hop["provider"]), ("VERIFIED", "apple"))
        self.assertEqual(hop["secondary_candidates"], {})
        for verbose in (False, True):
            text = render(report, verbose=verbose)
            self.assertIn("Network:        Akamai", text)
            self.assertIn("Family matches: 2/3 (DNS, ASN)", text)
            self.assertIn("Secondary (H2) | Apple | dns: edge.aaplimg.com", text)
            self.assertIn("Apple (secondary): DNS=MATCH | ASN=NO MATCH | HTTP headers=NO MATCH | 1/3", text)
            self.assertIn("unique terminal DNS provider and all observed origin ASNs agree", text)
            self.assertIn("Apple: DNS=MATCH | ASN=MATCH | HTTP headers=NO MATCH | 2/3", text)
            self.assertIn("Secondary signals do not establish additional delivery hops.", text)

    def test_structured_evidence_all_outcomes_and_redirects(self):
        args = SimpleNamespace(resolver=None, family=None, protocols=["h1", "h2", "h3"],
                               no_asn=False, connect_timeout=5, max_time=15, deadline=60,
                               follow_redirects=True, allow_cross_origin=True,
                               require_protocol=[], require_h3=False, require_status=[],
                               expected_provider=None)
        other_ip = "192.0.2.50"
        dns = {"A": {"status": "NOERROR", "answers": [], "chain": ["example.com"],
                     "addresses": [IP], "issue": None}}
        other_dns = {"A": dict(dns["A"], chain=["other.example"], addresses=[other_ip])}
        network = {"addresses": {IP: {"origins": [{"asns": [64496], "prefix": "198.51.100.0/24"}]},
                                 other_ip: {"origins": [{"asns": [13335], "prefix": "192.0.2.0/24"}]}},
                   "descriptions": {64496: {"description": {"as_name": "Example Networks"}}}}
        def measured(protocol, ip, status, headers):
            return dict(skipped(protocol, None), outcome="response", response_received=True,
                        negotiated_protocol=protocol, protocol_matched=True, http_status=status,
                        curl_exit_code=0, metrics={"remote_ip": ip}, headers=headers)
        engine = {"path": "curl", "protocols": ["h1", "h2"]}
        baseline = None
        for include, sensitive in ((False, False), (True, False), (False, True), (True, True)):
            args.include_header_values = include
            args.include_sensitive_header_values = sensitive
            responses = [measured("h1", IP, 301, {"location": ["https://other.example/?private=example"],
                                                 "x-example-edge": ["first"], "set-cookie": ["synthetic-cookie", "synthetic-cookie-two"]}),
                         measured("h2", IP, 403, {"cf-ray": ["example-XYZ"], "x-example-edge": ["third"]}),
                         measured("h1", other_ip, 503, {"cf-ray": ["example-XYZ"], "x-example-edge": ["second"],
                                                         "www-authenticate": ["synthetic-challenge"]})]
            with patch("whoserves.cli.collect_dns", side_effect=[dns, other_dns]) as d, \
                    patch("whoserves.cli.collect_network", return_value=network) as n, \
                    patch("whoserves.cli.measure_http", side_effect=responses) as h:
                report = investigate(args, "example.com", "https://example.com/", engine, self.registry)
            self.assertEqual((d.call_count, n.call_count, h.call_count), (2, 1, 3))
            self.assertEqual(evaluate(report, args, None)["exit_code"], 0)
            machine = json.loads(json.dumps(report))
            paths = machine["attribution"]["paths"]
            hop = machine["redirects"]["h1"]["hops"][0]
            self.assertEqual((paths["h1"]["state"], paths["h2"]["state"], hop["attribution"]["state"], paths["h3"]["state"]),
                             ("UNKNOWN", "LIKELY", "VERIFIED", "NOT_OBSERVED"))
            self.assertEqual(machine["attribution"]["state"], "PARTIAL")
            self.assertEqual(paths["h1"]["evidence_matrix"]["rows"][0]["matching_families"], 0)
            self.assertEqual(paths["h2"]["evidence_matrix"]["rows"][0]["cells"],
                             dict(dns="NO_MATCH", asn="NO_MATCH", headers="MATCH"))
            self.assertEqual(hop["attribution"]["evidence_matrix"]["rows"][0]["cells"],
                             dict(dns="NO_MATCH", asn="MATCH", headers="MATCH"))
            self.assertEqual(paths["h3"]["evidence_matrix"]["rows"], [])
            for http, value in ((machine["http"]["h1"], "first"), (hop["http"], "second"), (machine["http"]["h2"], "third")):
                self.assertNotIn("x-example-edge", http["headers"])
                self.assertIn("x-example-edge", http["header_inventory"]["observed_names"])
                extra = http["header_inventory"]["additional_values"]
                self.assertEqual(extra.get("x-example-edge"), [value] if include or sensitive else None)
                self.assertNotIn("set-cookie", http["headers"])
                self.assertNotIn("www-authenticate", http["headers"])
            first = machine["http"]["h1"]["header_inventory"]
            terminal = hop["http"]["header_inventory"]
            if sensitive:
                self.assertEqual(first["additional_values"]["set-cookie"],
                                 ["synthetic-cookie", "synthetic-cookie-two"])
                self.assertEqual(first["additional_values"]["location"],
                                 ["https://other.example/?private=example"])
                self.assertEqual(terminal["additional_values"]["www-authenticate"], ["synthetic-challenge"])
                self.assertEqual(first["protected_value_names"], [])
            else:
                self.assertNotIn("synthetic-cookie", str(machine))
                self.assertNotIn("private=", str(machine))
                self.assertNotIn("synthetic-challenge", str(machine))
            self.assertEqual(machine["redirects"]["h1"]["destination"], "https://other.example/")
            self.assertEqual(machine["policy"]["additional_header_values"], include or sensitive)
            self.assertEqual(machine["policy"]["sensitive_header_values"], sensitive)
            decisions = (machine["attribution"], hop["attribution"])
            if baseline is None:
                baseline = decisions
            self.assertEqual(decisions, baseline)

    def test_network_conflict_preserved(self):
        dns = {
            "A": {
                "chain": ["example.com", "example.map.fastly.net"],
                "addresses": [IP],
                "issue": None,
            },
        }

        path = self.identify({
            "cf-ray": ["example-XYZ"],
            "x-served-by": ["cache-xyz12345-XYZ"],
        }, dns=dns)

        self.assertEqual(path["state"], "CONFLICT")

    def test_header_only_conflict(self):
        path = self.identify({
            "cf-ray": ["example-XYZ"],
            "x-served-by": ["cache-xyz12345-XYZ"],
        }, network={
            "addresses": {},
            "descriptions": {},
        })

        self.assertEqual(path["state"], "CONFLICT")

    def test_http_signals(self):
        signals = http_signals(response({
            "alt-svc": ['h3=":443"'],
            "cf-mitigated": ["challenge"],
        }, 403))

        self.assertTrue(signals["http3_advertised"])
        self.assertTrue(signals["challenge_indicated"])
        self.assertEqual(
            signals["access_or_rate_limit_status"], 403
        )

    def test_redirect_signal(self):
        signals = http_signals(response({}, 301))
        self.assertEqual(signals["redirect_status"], 301)

    def test_unobserved_signals(self):
        signals = http_signals(
            skipped("h3", "unsupported")
        )

        self.assertTrue(
            all(value is None for value in signals.values())
        )


if __name__ == "__main__":
    unittest.main()

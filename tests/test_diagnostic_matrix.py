"""Executable README diagnostic acceptance policy; no external network access."""
import json
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import patch

from test_collection import CAPTURE
from test_reporting import read_policy_table
from whoserves.attribution import load_registry
from whoserves.cli import evaluate, investigate, skipped, usable
from whoserves.http import METRICS_MARKER, measure_http
from whoserves.process import investigation_budget
from whoserves.report import render

IP = "192.0.2.133"
OTHER = "198.51.100.20"
HOST = "example.com"


def mapping(host=HOST, addresses=None, **fields):
    return {"status": "NOERROR", "answers": [], "chain": [host],
            "addresses": [IP] if addresses is None else addresses,
            "issue": None} | fields


def result(protocol="h1", *, ip=IP, status=200, error=None, rc=0, headers=None):
    return dict(skipped(protocol, error), outcome="error" if error else "response",
                response_received=bool(status), http_status=status,
                negotiated_protocol=protocol if status else None,
                protocol_matched=True if status else None, curl_exit_code=rc,
                metrics={"remote_ip": ip}, headers=headers or {})


def origin(asn=13335):
    return {"origins": [{"asns": [asn], "prefix": "192.0.2.0/24"}],
            "origin_lookup": {"status": "NOERROR", "answers": []},
            "ptr": {"status": "NOERROR", "answers": [{"type": "PTR", "value": "peer.example."}]}}


def tls(protocol="h1"):
    r = result(protocol, status=None, error="certificate verification failed", rc=60)
    r["metrics"]["ssl_verify_result"] = "20"
    return r


class TestDiagnosticMatrix(unittest.TestCase):
    def scenario(self, name):
        args = SimpleNamespace(resolver=None, family=None, protocols=["h1"],
                               no_asn=False, connect_timeout=5, max_time=15, deadline=60,
                               follow_redirects=False, allow_cross_origin=False,
                               require_protocol=[], require_h3=False, require_status=[],
                               expected_provider=None, include_header_values=True,
                               include_sensitive_header_values=True)
        engine = {"path": "curl", "protocols": ["h1", "h2"]}
        dns = {HOST: {"A": mapping()}}
        network = {"addresses": {}, "descriptions": {}, "skipped": []}
        responses = [result()]
        budget = nullcontext()
        if name in ("TLS rejection with peer", "Connection failure without peer"):
            network["addresses"][IP] = origin()
            network["descriptions"][13335] = {"description": {"as_name": "Example operator"}}
            responses = [tls()] if name.startswith("TLS") else [result(ip="", status=None, error="connection failed", rc=7)]
        elif name in ("Name does not exist", "DNS retry exhausted"):
            responses = [result(ip="", status=None, error="host resolution failed", rc=6)]
            dns[HOST]["A"] = (mapping(addresses=[], status="NXDOMAIN") if name.startswith("Name") else
                              mapping(addresses=[], status="ERROR", issue="ERROR", error="DNS query timed out", attempt_count=2))
        elif name == "DNS retry recovered":
            dns[HOST]["A"].update(retry_recovered=True, attempt_count=2)
        elif name in ("Partial HTTP transfer", "Damaged capture"):
            # Construct an actual curl write-out fixture, using the real parser.
            raw, _, metrics = CAPTURE.partition(METRICS_MARKER)
            headers = json.loads(raw)
            headers.update({"x-cache": ["HIT"], "set-cookie": ["private-test-value"],
                            "x-custom": ["unexported-test-value"], "location": ["https://other.example/?private-query"]})
            if name == "Damaged capture":
                metrics = metrics.replace("time_total=0.126", "time_total=bad").replace("http_code=200", "http_code=302")
                rc = 0
            else:
                # The fixture's byte count is not part of the policy oracle.
                metrics = "\n".join("size_download=4" if line.startswith("size_download=") else
                                    "http_version=1.1" if line.startswith("http_version=") else line
                                    for line in metrics.split("\n"))
                rc = 28
            with patch("whoserves.http.run_bounded", return_value=(rc, json.dumps(headers) + METRICS_MARKER + metrics, "")):
                responses = [measure_http("curl", "https://example.com/", "h1")]
            args.follow_redirects = args.allow_cross_origin = True
        elif name in ("Origin lookup unavailable", "Origin lookup disabled"):
            record = origin()
            record["origins"] = []
            record["origin_lookup"] = {"status": "SERVFAIL", "answers": []} if name.endswith("unavailable") else None
            args.no_asn = name.endswith("disabled")
            network["addresses"][IP] = record
        elif name in ("Non-public peer", "Enrichment limit reached"):
            ip = "127.0.0.1" if name.startswith("Non-public") else IP
            responses = [result(ip=ip)]
            dns[HOST]["A"] = mapping(addresses=[ip])
            network["skipped"] = [{"ip": ip, "reason": "not a public unicast address" if name.startswith("Non-public") else "IP lookup limit reached"}]
        elif name == "Failed followed redirect":
            args.follow_redirects = args.allow_cross_origin = True
            responses = [result(status=302, headers={"location": ["https://other.example/"]}),
                         result(ip=OTHER, status=None, error="connection failed", rc=7)]
            dns["other.example"] = {"A": mapping("other.example", [], status="SERVFAIL")}
        elif name == "Unsupported local protocol":
            args.protocols = ["h3"]
            responses = []
        elif name == "Measurement budget exhausted":
            budget = investigation_budget(0)
            responses = []
        elif name == "Two redirects and unsupported HTTP/3":
            args.protocols = ["h1", "h2", "h3"]
            responses = [result(p, status=301, headers={"location": ["https://www.example.com/"]})
                         for p in ("h1", "h2")]
            network["addresses"][IP] = origin(16625)
        elif name == "Mixed failed and usable probes":
            args.protocols = ["h1", "h2"]
            responses = [tls(), result("h2")]
            network["addresses"][IP] = origin(64496)
        else:
            self.fail("Missing fixture: " + name)
        with budget, patch("whoserves.cli.measure_http", side_effect=responses) as probe, \
                patch("whoserves.cli.collect_dns", side_effect=lambda host, _: dns[host]), \
                patch("whoserves.cli.collect_network", return_value=network):
            report = investigate(args, HOST, "https://example.com/", engine, load_registry())
        self.assertEqual(probe.call_count, len(responses))
        report["qualification"] = evaluate(report, args, None)
        return report

    def test_http_response_summary_for_redirects_and_skipped_protocol(self):
        report = self.scenario("Two redirects and unsupported HTTP/3")
        machine = json.loads(json.dumps(report, allow_nan=False))
        self.assertEqual(machine["attribution"]["observed_paths"], 2)
        self.assertEqual(machine["attribution"]["state"], "LIKELY")
        self.assertEqual(machine["attribution"]["provider"], "akamai")
        self.assertEqual(set(machine["attribution"]["paths"]), {"h1", "h2", "h3"})
        self.assertEqual(machine["http"]["h3"]["outcome"], "skipped")
        self.assertEqual(machine["qualification"]["exit_code"], 0)
        for verbose in (False, True):
            text = render(report, verbose=verbose)
            self.assertIn("Attribution:    LIKELY\nFamily matches: 1/3 (ASN)\nNetwork:        Akamai", text)
            self.assertIn("HTTP responses: 2/3 observed", text)
            self.assertIn("All usable initial HTTP responses identify the same provider; at least one is only LIKELY.", text)
            self.assertIn("Attribution applies to the observed HTTP responses at this vantage point.", text)
            self.assertNotIn("\nPaths:", text)
            self.assertNotIn("observed initial paths", text)
            self.assertNotIn("observed paths", text)

    def test_readme_diagnostic_matrix(self):
        rows = read_policy_table("| Diagnostic scenario | Minimum text evidence (when available) | Aggregate attribution | Exit code |")
        scenarios = {"TLS rejection with peer", "Connection failure without peer", "Name does not exist",
                     "DNS retry exhausted", "DNS retry recovered", "Partial HTTP transfer", "Damaged capture",
                     "Origin lookup unavailable", "Origin lookup disabled", "Non-public peer", "Enrichment limit reached",
                     "Failed followed redirect", "Unsupported local protocol", "Measurement budget exhausted", "Mixed failed and usable probes"}
        self.assertEqual(len(rows), len(scenarios))
        self.assertEqual({row[0] for row in rows}, scenarios)
        for name, evidence, state, code in rows:
            with self.subTest(scenario=name):
                report = self.scenario(name)
                machine = json.loads(json.dumps(report, allow_nan=False))
                self.assertEqual(machine["attribution"]["state"], state)
                self.assertEqual(machine["qualification"]["exit_code"], int(code))
                paths = [(machine["http"][p], a) for p, a in machine["attribution"]["paths"].items()]
                paths += [(hop["http"], hop["attribution"]) for chain in machine["redirects"].values() for hop in chain["hops"]]
                for http, attribution in paths:
                    if not usable(http):
                        self.assertEqual(attribution["state"], "NOT_OBSERVED")
                        self.assertEqual((attribution["candidates"], attribution["origin_candidates"], attribution["evidence_matrix"]["rows"]), ({}, [], []))
                        self.assertEqual(http["header_inventory"]["additional_values"], {})
                for verbose in (False, True):
                    text = render(report, verbose=verbose)
                    count = sum(usable(http) for http in machine["http"].values())
                    self.assertEqual(machine["attribution"]["observed_paths"], count)
                    self.assertIn(f"HTTP responses: {count}/{len(machine['http'])} observed", text)
                    if state in ("UNKNOWN", "NOT_OBSERVED"):
                        self.assertIn("Family matches: " + ("0/3" if state == "UNKNOWN" else "N/A"), text)
                    self.assertIn("Attribution applies to the observed HTTP responses at this vantage point.", text)
                    self.assertNotIn("\nPaths:", text)
                    for required in evidence.split("; "):
                        self.assertTrue(required)
                        self.assertIn(required, text)
                    for protected in ("private-test-value", "unexported-test-value", "private-query"):
                        self.assertNotIn(protected, text)
                        self.assertNotIn(protected, json.dumps(machine))
                if name == "TLS rejection with peer":
                    self.assertEqual(machine["network"]["address_context"][IP], {"usable_response": False, "failed_response": True})
                    self.assertEqual(machine["http"]["h1"]["metrics"]["ssl_verify_result"], 20)
                elif name == "Connection failure without peer":
                    self.assertEqual(machine["network"]["address_context"], {})
                    self.assertEqual(machine["network"]["dns_address_context"], {IP: [HOST]})
                elif name == "Name does not exist":
                    self.assertEqual(machine["dns"]["A"]["status"], "NXDOMAIN")
                    self.assertEqual(machine["network"]["dns_address_context"], {})
                elif name == "DNS retry exhausted":
                    self.assertEqual(machine["dns"]["A"]["attempt_count"], 2)
                    self.assertEqual(machine["dns"]["A"]["error"], "DNS query timed out")
                elif name == "DNS retry recovered":
                    self.assertTrue(machine["dns"]["A"]["retry_recovered"])
                elif name == "Origin lookup unavailable":
                    self.assertEqual(machine["network"]["addresses"][IP]["origin_lookup"]["status"], "SERVFAIL")
                elif name == "Origin lookup disabled":
                    self.assertFalse(machine["policy"]["asn_lookup"])
                    self.assertIsNone(machine["network"]["addresses"][IP]["origin_lookup"])
                elif name in ("Non-public peer", "Enrichment limit reached"):
                    self.assertEqual(len(machine["network"]["skipped"]), 1)
                    self.assertFalse(machine["network"]["addresses"])
                elif name == "Unsupported local protocol":
                    self.assertEqual(machine["http"]["h3"]["outcome"], "skipped")
                    self.assertIn("no requested protocol locally available", machine["qualification"]["unresolved"])
                elif name == "Measurement budget exhausted":
                    self.assertTrue(machine["runtime"]["deadline_reached"])
                    self.assertIn("no requested protocol tested within measurement budget", machine["qualification"]["unresolved"])
                elif name == "Partial HTTP transfer":
                    self.assertEqual(machine["http"]["h1"]["metrics"]["size_download"], 4)
                    self.assertEqual(machine["http"]["h1"]["http_status"], 200)
                elif name == "Damaged capture":
                    self.assertIsNone(machine["http"]["h1"]["metrics"]["time_total"])
                    self.assertIn("invalid_metric:time_total", machine["http"]["h1"]["capture_issues"])
                    self.assertEqual(machine["redirects"]["h1"]["hops"], [])
                elif name == "Failed followed redirect":
                    self.assertEqual(machine["redirects"]["h1"]["hops"][0]["dns"]["A"]["status"], "SERVFAIL")
                elif name == "Mixed failed and usable probes":
                    self.assertEqual(machine["network"]["address_context"][IP], {"usable_response": True, "failed_response": True})


if __name__ == "__main__":
    unittest.main()

import unittest
from itertools import product
from pathlib import Path

from whoserves.attribution import attribute, attribute_path, load_registry

from whoserves.report import (advertises_h3, attribution_explanation, evidence_matrix,
                              filter_headers, header_inventory, short)


README = Path(__file__).resolve().parents[1] / "README.md"


def read_policy_table(header):
    """Read the actual published Markdown table, not a duplicate oracle."""
    lines = README.read_text(encoding="utf-8").splitlines()
    if lines.count(header) != 1:
        raise AssertionError(f"Expected exactly one README policy table: {header}")
    start = lines.index(header)
    rows = []
    for line in lines[start + 2:]:
        if not line.startswith("|"):
            break
        rows.append(tuple(cell.strip() for cell in line.strip("|").split("|")))
    return rows


class TestReporting(unittest.TestCase):

    def test_all_eight_evidence_rows(self):
        registry = load_registry()
        ip = "192.0.2.10"
        table = read_policy_table("| DNS match | ASN match | HTTP header match | Families | Attribution |")
        cases = {}
        for dns_cell, asn_cell, header_cell, count_cell, expected in table:
            marks = (dns_cell, asn_cell, header_cell)
            self.assertTrue(set(marks) <= {"✓", "—"})
            key = tuple(mark == "✓" for mark in marks)
            self.assertNotIn(key, cases, "Duplicate README evidence row")
            self.assertEqual(count_cell, f"{sum(key)}/3")
            cases[key] = expected
        self.assertEqual(set(cases), set(product((False, True), repeat=3)))
        for (dns_match, asn_match, header_match), expected in cases.items():
            with self.subTest(dns=dns_match, asn=asn_match, headers=header_match):
                chain = ["example.com"] + (["edge.map.fastly.net"] if dns_match else [])
                dns = {"A": {"chain": chain, "addresses": [ip], "issue": None}}
                network = {"addresses": {ip: {"origins": [{"asns": [54113 if asn_match else 64496]}]}},
                           "descriptions": {}}
                response = {"metrics": {"remote_ip": ip}, "response_received": True,
                            "outcome": "response", "headers": {"x-served-by": ["cache-xyz12345-XYZ"]} if header_match else {}}
                report = attribute("example.com", {"h1": response}, dns, network, registry)
                path = report["paths"]["h1"]
                self.assertEqual((report["state"], report["provider"]),
                                 (path["state"], path["provider"]))
                count = sum((dns_match, asn_match, header_match))
                self.assertEqual(path["state"], expected)
                matrix = evidence_matrix(path)
                row, = matrix["rows"]
                self.assertEqual(matrix["total_families"], 3)
                self.assertEqual(matrix["available"], dict(dns=True, asn=True, headers=True))
                self.assertEqual(row["matching_families"], count)
                self.assertEqual(row["cells"], dict(zip(("dns", "asn", "headers"),
                    ("MATCH" if match else "NO_MATCH" for match in (dns_match, asn_match, header_match)))))
                self.assertEqual(row["provider"], "fastly" if count else None)
                self.assertEqual(row["role"], "candidate" if count else "unclassified")
                path["evidence_matrix"] = matrix
                text = "\n".join(attribution_explanation(path))
                for label, match in zip(("DNS", "ASN", "HTTP headers"), (dns_match, asn_match, header_match)):
                    self.assertIn(label + "=" + ("MATCH" if match else "NO MATCH"), text)
                self.assertIn(f"{count}/3", text)
                self.assertIn(expected + ":", text)
                if count == 1:
                    self.assertIn("one more matching family is needed", text)

    def test_readme_competing_provider_matrix(self):
        # Fixture descriptions map the published scenario labels to actual
        # synthetic observations. Expected outcomes come only from README.
        masks = {"None": 0, "DNS": 1, "ASN": 2, "Headers": 4,
                 "DNS + ASN": 3, "DNS + headers": 5, "ASN + headers": 6,
                 "All three": 7}
        ordinary = {(label, "None") for label in masks}
        ordinary.update((label, "Headers") for label in
                        ("DNS + ASN", "DNS + headers", "ASN + headers", "All three", "DNS", "Headers"))
        ordinary.add(("DNS", "ASN"))
        # (A mask, B mask, terminal provider). Neutral terminal isolates
        # unordered conflicts from the ordered-DNS exception.
        scenarios = {key: (masks[key[0]], masks[key[1]], None) for key in ordinary}
        scenarios.update({
            ("Terminal DNS + ASN", "Earlier DNS only"): (3, 1, "A"),
            ("Terminal DNS + ASN", "Earlier DNS + headers"): (3, 5, "A"),
            ("Earlier DNS + ASN", "Terminal DNS"): (3, 1, "B"),
            ("Terminal DNS", "Earlier DNS"): (1, 1, "A"),
            ("Terminal DNS + ASN", "Competing ASN"): (3, 2, "A"),
            ("DNS + ASN", "DNS (no qualifying terminal corroboration)"): (3, 1, None),
        })
        table = read_policy_table("| Provider A evidence | Provider B evidence | Result |")
        self.assertEqual(len(table), len(scenarios), "README scenario count changed")
        self.assertEqual({(a, b) for a, b, _ in table}, set(scenarios),
                         "README scenario coverage changed; update evidence fixtures")
        registry = load_registry()
        ip = "192.0.2.10"
        # Swap real registry profiles so the outcome is not tied to a brand.
        profiles = (("fastly", "edge.map.fastly.net", 54113,
                     "x-served-by", "cache-xyz12345-XYZ"),
                    ("cloudflare", "edge.cdn.cloudflare.net", 13335,
                     "cf-ray", "example-XYZ"))
        for a, b, expected in table:
            mask_a, mask_b, terminal = scenarios[a, b]
            for profile_a, profile_b in (profiles, profiles[::-1]):
                with self.subTest(a=a, b=b, provider_a=profile_a[0]):
                    chain, asns, headers = ["example.com"], [], {}
                    aliases = {}
                    active = {}
                    for label, mask, profile in (("A", mask_a, profile_a), ("B", mask_b, profile_b)):
                        key, domain, asn, header, value = profile
                        if mask:
                            active[key] = mask
                        if mask & 1:
                            aliases[label] = domain
                        if mask & 2:
                            asns.append(asn)
                        if mask & 4:
                            headers[header] = [value]
                    chain.extend(domain for label, domain in aliases.items() if label != terminal)
                    chain.append(aliases[terminal] if terminal else "terminal.example.com")
                    dns = {"A": {"chain": chain, "addresses": [ip], "issue": None}}
                    network = {"addresses": {ip: {"origins": [{"asns": asns or [64496]}]}},
                               "descriptions": {}}
                    response = {"metrics": {"remote_ip": ip}, "response_received": True,
                                "outcome": "response", "headers": headers}
                    report = attribute("example.com", {"h1": response}, dns, network, registry)
                    path = report["paths"]["h1"]
                    # Reconstruct the documented outcome notation from the
                    # actual result, including the secondary-candidate role.
                    labels = {profile_a[0]: "A", profile_b[0]: "B"}
                    actual = path["state"]
                    if path["provider"]:
                        actual = labels[path["provider"]] + " " + actual
                    for key in path["secondary_candidates"]:
                        actual += "; " + labels[key] + " secondary"
                    self.assertEqual(actual, expected)
                    self.assertEqual((report["state"], report["provider"]),
                                     (path["state"], path["provider"]))
                    matrix = evidence_matrix(path)
                    self.assertEqual(matrix["total_families"], 3)
                    self.assertEqual(matrix["available"], dict(dns=True, asn=True, headers=True))
                    self.assertEqual({row["provider"] for row in matrix["rows"]}, set(active) or {None})
                    for row in matrix["rows"]:
                        key = row["provider"]
                        mask = active.get(key, 0)
                        self.assertEqual(row["cells"], {family: "MATCH" if mask & bit else "NO_MATCH"
                            for family, bit in (("dns", 1), ("asn", 2), ("headers", 4))})
                        self.assertEqual(row["matching_families"], mask.bit_count())
                        self.assertEqual(row["role"], "secondary" if key in path["secondary_candidates"]
                                         else "candidate" if key else "unclassified")
                    text = "\n".join(attribution_explanation(path))
                    self.assertIn(path["state"] + ":", text)
                    for row in matrix["rows"]:
                        label = row["display"] + (" (secondary)" if row["role"] == "secondary" else "")
                        cells = " | ".join(name + "=" + row["cells"][family].replace("_", " ")
                                            for family, name in (("dns", "DNS"), ("asn", "ASN"), ("headers", "HTTP headers")))
                        self.assertIn(f"{label}: {cells} | {row['matching_families']}/3", text)

    def test_conflict_rows_remain_separate(self):
        registry = load_registry()
        ip = "192.0.2.10"
        dns = {"A": {"chain": ["example.com", "edge.map.fastly.net"],
                     "addresses": [ip], "issue": None}}
        network = {"addresses": {ip: {"origins": [{"asns": [13335]}]}},
                   "descriptions": {}}
        response = {"metrics": {"remote_ip": ip}, "response_received": True,
                    "outcome": "response", "headers": {}}
        path = attribute_path("example.com", response, dns, network, registry)
        self.assertEqual(path["state"], "CONFLICT")
        rows = {row["provider"]: row for row in evidence_matrix(path)["rows"]}
        self.assertEqual(rows["fastly"]["cells"], dict(dns="MATCH", asn="NO_MATCH", headers="NO_MATCH"))
        self.assertEqual(rows["cloudflare"]["cells"], dict(dns="NO_MATCH", asn="MATCH", headers="NO_MATCH"))
        text = "\n".join(attribution_explanation(path))
        self.assertIn("Fastly: DNS=MATCH | ASN=NO MATCH | HTTP headers=NO MATCH | 1/3", text)
        self.assertIn("Cloudflare: DNS=NO MATCH | ASN=MATCH | HTTP headers=NO MATCH | 1/3", text)
        self.assertIn("CONFLICT: competing provider matches cannot be resolved", text)

    def test_missing_evidence_and_no_response(self):
        registry = load_registry()
        response = {"metrics": {"remote_ip": "192.0.2.10"}, "response_received": True,
                    "outcome": "response", "headers": {"cf-ray": ["example-XYZ"]}}
        network = {"addresses": {}, "descriptions": {}}
        path = attribute_path("example.com", response, {}, network, registry)
        self.assertEqual(path["state"], "LIKELY")
        matrix = evidence_matrix(path)
        self.assertEqual(matrix["available"], dict(dns=False, asn=False, headers=True))
        self.assertEqual(matrix["rows"][0]["cells"], dict(dns="UNAVAILABLE", asn="UNAVAILABLE", headers="MATCH"))
        text = "\n".join(attribution_explanation(path))
        self.assertIn("DNS=UNAVAILABLE | ASN=UNAVAILABLE | HTTP headers=MATCH | 1/3", text)
        response["outcome"] = "error"
        path = attribute_path("example.com", response, {}, network, registry)
        self.assertEqual(path["decision_rule"], "not_observed")
        self.assertEqual(evidence_matrix(path), {"available": dict(dns=False, asn=False, headers=False),
                                                "rows": [], "total_families": 3})
        self.assertEqual(attribution_explanation(path), ["NOT_OBSERVED: no usable HTTP response."])

    def test_header_inventory_and_explicit_opt_in(self):
        raw = {"server": ["example"], "x-example-edge": ["edge-a", "edge-b"],
               "set-cookie": ["synthetic-cookie"], "x-api-token": ["synthetic-token"],
               "location": ["https://example.com/?private=example"],
               "www-authenticate": ["synthetic-challenge"],
               "x-session": ["synthetic-session"]}
        retained = filter_headers(raw, load_registry())
        self.assertEqual(retained, {"server": ["example"]})
        registry = load_registry()
        registry["networks"]["fastly"]["header_prefixes"] = ["x-"]
        widened = filter_headers(raw, registry)
        self.assertNotIn("x-api-token", widened)
        self.assertNotIn("x-session", widened)

        default = header_inventory(raw, retained, observed=True)
        explicit = header_inventory(raw, retained, include_values=True, observed=True)
        self.assertEqual(default["observed_names"], sorted(raw))
        self.assertEqual(default["additional_values"], {})
        self.assertEqual(default["omitted_value_names"], sorted(set(raw) - {"server"}))
        self.assertEqual(explicit["additional_values"], {"x-example-edge": ["edge-a", "edge-b"]})
        self.assertEqual(explicit["protected_value_names"], sorted(set(raw) - {"server", "x-example-edge"}))
        self.assertEqual(explicit["omitted_value_names"], explicit["protected_value_names"])
        self.assertNotIn("synthetic-", str(explicit))
        self.assertNotIn("private=", str(explicit))
        self.assertEqual(explicit["capture_state"], "observed")
        sensitive = header_inventory(raw, retained, observed=True, include_sensitive=True)
        self.assertEqual({**retained, **sensitive["additional_values"]}, raw)
        self.assertEqual(sensitive["sensitive_value_names"], explicit["protected_value_names"])
        self.assertEqual(sensitive["protected_value_names"], [])
        self.assertEqual(sensitive["omitted_value_names"], [])
        partial = header_inventory(raw, retained, include_values=True, include_sensitive=True)
        self.assertEqual(partial["capture_state"], "partial")
        self.assertEqual(partial["additional_values"], {})
        empty = header_inventory({}, {}, include_values=True)
        self.assertEqual(empty["capture_state"], "unavailable")
        self.assertEqual(empty["observed_names"], [])

    def test_h3_advertised(self):
        self.assertTrue(advertises_h3({
            "alt-svc": ['h3=":443";ma=86400']
        }))

    def test_h3_not_advertised(self):
        self.assertFalse(advertises_h3({
            "alt-svc": ['h2=":443"']
        }))

    def test_draft_not_current_h3(self):
        self.assertFalse(advertises_h3({
            "alt-svc": ['h3-29=":443"']
        }))

    def test_multiple_alternatives(self):
        self.assertTrue(advertises_h3({
            "alt-svc": ['h2=":443", h3=":443"']
        }))

    def test_short_output(self):
        self.assertEqual(len(short("a" * 200)), 120)

    def test_safe_short_output(self):
        self.assertNotIn("\x1b", short("\x1b[31m"))

    def test_unchanged_short_value(self):
        self.assertEqual(short("MISS, HIT, HIT"), "MISS, HIT, HIT")


if __name__ == "__main__":
    unittest.main()

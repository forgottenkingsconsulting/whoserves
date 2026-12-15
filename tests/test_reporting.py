import unittest
from itertools import product
from pathlib import Path

from whoserves.attribution import attribute, attribute_path, load_registry

from whoserves.report import (advertises_h3, attribution_explanation, dns_attribution_lines, evidence_matrix,
                              family_match_summary, filter_headers, header_inventory, short)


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

    def test_family_summary_all_single_and_paired_masks(self):
        registry = load_registry()
        labels = ("DNS", "ASN", "HTTP headers")
        ips = ("192.0.2.10", "2001:db8::10")
        for masks in [(mask,) for mask in range(8)] + list(product(range(8), repeat=2)):
            with self.subTest(masks=masks):
                dns, results = {}, {}
                network = {"addresses": {}, "descriptions": {}}
                for index, mask in enumerate(masks):
                    ip = ips[index]
                    dns[("A", "AAAA")[index]] = {
                        "chain": ["example.com", "edge.cloudflare.net" if mask & 1 else "edge.example.com"],
                        "addresses": [ip], "issue": None}
                    network["addresses"][ip] = {"origins": [{"asns": [13335 if mask & 2 else 64496]}]}
                    results[("h1", "h2")[index]] = {
                        "metrics": {"remote_ip": ip}, "response_received": True,
                        "outcome": "response", "headers": {"cf-ray": ["synthetic-XYZ"]} if mask & 4 else {}}
                results["h3"] = {"outcome": "error", "metrics": {"remote_ip": ips[0]},
                                 "response_received": False, "headers": {"cf-ray": ["synthetic-XYZ"]}}
                report = attribute("example.com", results, dns, network, registry)
                counts = [mask.bit_count() for mask in masks]
                lo, hi = min(counts), max(counts)
                count = str(lo) if lo == hi else f"{lo}-{hi}"
                if hi == 0:
                    self.assertEqual(report["state"], "UNKNOWN")
                    expected = "0/3"
                elif lo == 0:
                    self.assertEqual(report["state"], "PARTIAL")
                    expected = f"{count}/3 (some responses unclassified)"
                elif len(set(masks)) > 1:
                    expected = f"{count}/3 (varies by protocol)"
                else:
                    names = ", ".join(label for bit, label in enumerate(labels) if masks[0] & (1 << bit))
                    expected = f"{count}/3 ({names})"
                self.assertEqual(family_match_summary(report), expected)
                self.assertEqual(report["observed_paths"], len(masks))

    def test_family_summary_conflict_multiple_no_response_and_service(self):
        registry = load_registry()
        ip, other = "192.0.2.10", "198.51.100.20"
        network = {"addresses": {ip: {"origins": [{"asns": [13335]}]},
                                 other: {"origins": [{"asns": [54113]}]}}, "descriptions": {}}
        def response(address, headers=None):
            return {"metrics": {"remote_ip": address}, "response_received": True,
                    "outcome": "response", "headers": headers or {}}
        multiple = attribute("example.com", {"h1": response(ip), "h2": response(other)}, {}, network, registry)
        self.assertEqual(multiple["state"], "MULTIPLE")
        self.assertEqual(family_match_summary(multiple), "See protocol results")
        conflict = attribute("example.com", {"h1": response(ip), "h2": response(other, {"cf-ray": ["synthetic-XYZ"]})}, {}, network, registry)
        self.assertEqual(conflict["state"], "CONFLICT")
        self.assertEqual(family_match_summary(conflict), "See protocol results")
        absent = attribute("example.com", {"h1": {"outcome": "skipped"}}, {}, network, registry)
        self.assertEqual(absent["state"], "NOT_OBSERVED")
        self.assertEqual(family_match_summary(absent), "N/A")
        service = attribute("cdn.jsdelivr.net", {"h1": response(ip, {"x-jsd-version": ["1.0"]})}, {}, {"addresses": {}, "descriptions": {}}, registry)
        self.assertEqual(service["paths"]["h1"]["services"][0]["state"], "VERIFIED")
        self.assertEqual(service["state"], "UNKNOWN")
        self.assertEqual(family_match_summary(service), "0/3")
        dns = {"A": {"chain": ["example.com", "edge.cloudflare.net"], "addresses": [ip], "issue": None}}
        secondary = attribute("example.com", {"h1": response(ip, {"x-served-by": ["cache-xyz12345-XYZ"]})}, dns, network, registry)
        self.assertEqual(secondary["paths"]["h1"]["secondary_candidates"]["fastly"]["families"], ["headers"])
        self.assertEqual(family_match_summary(secondary), "2/3 (DNS, ASN)")
        # Unavailable DNS/ASN do not shrink the denominator; multiple header
        # signatures still represent only one family.
        header_only = response(ip, {"cf-ray": ["synthetic-XYZ"], "server": ["cloudflare"]})
        unavailable = attribute("example.com", {"h1": header_only}, {}, {"addresses": {}, "descriptions": {}}, registry)
        self.assertEqual(family_match_summary(unavailable), "1/3 (HTTP headers)")
        # Three usable responses can have a different family set only on the
        # final protocol. The range includes that response, not a union.
        triple = attribute("example.com", {"h1": response(ip), "h2": response(ip),
                                           "h3": header_only}, dns, network, registry)
        self.assertEqual(triple["state"], "VERIFIED")
        self.assertEqual(family_match_summary(triple), "2-3/3 (varies by protocol)")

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

    def test_verbose_dns_attribution_linkage_and_missing_evidence(self):
        registry = load_registry()
        ip, ip6 = "192.0.2.10", "2001:db8::10"
        headers = {"x-served-by": ["cache-xyz12345-XYZ"]}
        def response(peer):
            return {"metrics": {"remote_ip": peer}, "response_received": True,
                    "outcome": "response", "headers": headers}
        def mapping(chain, addresses, status="NOERROR", issue=None):
            return dict(chain=chain, addresses=addresses, status=status, issue=issue)
        network = {"addresses": {peer: {"origins": [{"asns": [54113]}]}
                                 for peer in (ip, ip6)}, "descriptions": {}}
        for chain, expected, count in ((["example.com"], "NO MATCH", 2),
                                       (["example.com", "edge.map.fastly.net"], "MATCH", 3),
                                       (["edge.map.fastly.net"], "MATCH", 3)):
            with self.subTest(chain=chain):
                dns = {"A": mapping(chain, [ip]), "AAAA": mapping(chain, [ip6])}
                attribution = attribute(chain[0], {"h1": response(ip), "h2": response(ip6),
                                                    "h3": {"outcome": "skipped"}}, dns, network, registry)
                self.assertEqual(attribution["state"], "VERIFIED")
                self.assertTrue(family_match_summary(attribution).startswith(f"{count}/3"))
                text = "\n".join(dns_attribution_lines(dns, attribution))
                for protocol in ("H1", "H2"):
                    self.assertIn(f"{protocol} | Fastly: {expected} (", text)
                self.assertIn("A: 1 address observed; lookup status: NOERROR", text)
                self.assertIn("AAAA: 1 address observed; lookup status: NOERROR", text)
                self.assertIn("CNAME chain: " + (" -> ".join(chain) if len(chain) > 1 else "none observed"), text)
                self.assertIn("DNS linked to connected IP", text)
                self.assertIn("H3: NOT_OBSERVED (no usable HTTP response)", text)
        cases = (
            ({}, "A lookup not collected"),
            ({"A": mapping(["example.com"], [], "SERVFAIL", "SERVFAIL")}, "A mapping unavailable: SERVFAIL"),
            ({"A": mapping(["example.com", "edge.map.fastly.net"], [], issue="CNAME loop")}, "A mapping unavailable: CNAME loop"),
            ({"A": mapping(["example.com"], [])}, "no mapped A addresses observed"),
            ({"A": mapping(["example.com"], ["192.0.2.20"])}, "connected IP not in mapped A addresses"),
        )
        for dns, reason in cases:
            with self.subTest(reason=reason):
                attribution = attribute("example.com", {"h1": response(ip)}, dns, network, registry)
                text = "\n".join(dns_attribution_lines(dns, attribution))
                self.assertIn("H1 | Fastly: UNAVAILABLE", text)
                self.assertIn(reason, text)
                if reason.endswith("SERVFAIL"):
                    self.assertIn("CNAME chain: not established", text)
                    self.assertNotIn("CNAME chain: none observed", text)
                if reason.endswith("CNAME loop"):
                    self.assertIn("Observed CNAME chain (mapping incomplete)", text)

    def test_verbose_dns_attribution_candidates_and_sanitization(self):
        registry = load_registry()
        ip = "192.0.2.10"
        dns = {"A": {"chain": ["example.com", "edge.map.fastly.net"],
                     "addresses": [ip], "status": "NOERROR", "issue": None}}
        network = {"addresses": {ip: {"origins": [{"asns": [54113]}]}}, "descriptions": {}}
        response = {"metrics": {"remote_ip": ip}, "response_received": True,
                    "outcome": "response", "headers": {"cf-ray": ["example-XYZ"]}}
        attr = attribute("example.com", {"h1": response}, dns, network, registry)
        text = "\n".join(dns_attribution_lines(dns, attr))
        self.assertIn("H1 | Fastly: MATCH", text)
        self.assertIn("H1 | Cloudflare (secondary): NO MATCH", text)
        # Competing ASN, rather than a secondary header-only candidate.
        network["addresses"][ip]["origins"][0]["asns"] = [13335]
        attr = attribute("example.com", {"h1": response}, dns, network, registry)
        self.assertEqual(attr["state"], "CONFLICT")
        text = "\n".join(dns_attribution_lines(dns, attr))
        self.assertIn("H1 | Fastly: MATCH", text)
        self.assertIn("H1 | Cloudflare: NO MATCH", text)
        dns["A"]["chain"] = ["example.com"]
        response["headers"] = {}
        attr = attribute("example.com", {"h1": response}, dns, {"addresses": {}, "descriptions": {}}, registry)
        text = "\n".join(dns_attribution_lines(dns, attr))
        self.assertIn("H1 | No registered provider: NO MATCH (no registered DNS signature matched;", text)
        # Render untrusted fields through the existing terminal sanitizer.
        row = evidence_matrix(attr["paths"]["h1"])
        row["rows"][0]["display"] = "bad\x1b[31m"
        attr["paths"]["h1"]["evidence_matrix"] = row
        dns["A"]["chain"].append("bad\nname")
        dns["A"]["status"] = "BAD\rSTATUS"
        text = "\n".join(dns_attribution_lines(dns, attr))
        for raw, escaped in (("\x1b", r"\u001b"), ("bad\nname", r"bad\u000aname"),
                             ("BAD\rSTATUS", r"BAD\u000dSTATUS")):
            self.assertNotIn(raw, text)
            self.assertIn(escaped, text)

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

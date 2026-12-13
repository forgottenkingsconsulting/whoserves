import copy
import unittest
from itertools import combinations, permutations, product

from whoserves.attribution import (
    attribute,
    domain_match,
    load_registry,
)


IP = "192.0.2.133"
HOST = "www.example.com"

DNS = {
    "A": {
        "chain": [HOST, "edge.map.fastly.net"],
        "addresses": [IP],
        "issue": None,
    }
}

NETWORK = {
    "addresses": {
        IP: {
            "origins": [{
                "asns": [54113],
            }],
            "ptr": {"answers": []},
        },
    },
    "descriptions": {},
}

HTTP = {
    "outcome": "body_limited",
    "response_received": True,
    "metrics": {"remote_ip": IP},
    "headers": {
        "x-served-by": ["cache-xyz12345-XYZ"],
        "x-timer": ["S123,VS0,VE18"],
    },
}

EMPTY_NETWORK = {
    "addresses": {},
    "descriptions": {},
}


class TestAttribution(unittest.TestCase):

    def setUp(self):
        self.registry = load_registry()
        self.http = copy.deepcopy(HTTP)

    def identify(self, dns=None, network=None):
        return attribute(
            HOST,
            {"h2": self.http},
            DNS if dns is None else dns,
            NETWORK if network is None else network,
            self.registry,
        )

    def test_registry(self):
        self.assertEqual(len(self.registry["networks"]), 10)
        self.assertEqual(len(self.registry["services"]), 3)

    def test_dns_suffix(self):
        self.assertTrue(
            domain_match("edge.map.fastly.net", ".fastly.net")
        )
        self.assertTrue(
            domain_match("fastly.net", ".fastly.net")
        )

    def test_misleading_domain(self):
        for name in (
            "notfastly.net",
            "fastly.net.example.com",
        ):
            self.assertFalse(domain_match(name, ".fastly.net"))

    def test_verified(self):
        result = self.identify()
        self.assertEqual(result["state"], "VERIFIED")
        self.assertEqual(result["provider"], "fastly")

        match = result["paths"]["h2"]["candidates"]["fastly"]
        self.assertEqual(match["votes"], 3)

    def test_headers_one_vote(self):
        result = self.identify({}, EMPTY_NETWORK)
        self.assertEqual(result["state"], "LIKELY")

        match = result["paths"]["h2"]["candidates"]["fastly"]
        self.assertEqual(match["votes"], 1)

    def test_unlinked_dns(self):
        dns = copy.deepcopy(DNS)
        dns["A"]["addresses"] = ["192.0.2.1"]

        result = self.identify(dns, EMPTY_NETWORK)
        self.assertEqual(result["state"], "LIKELY")
        self.assertFalse(result["paths"]["h2"]["dns_linked"])

    def test_dns_asn_with_secondary_headers(self):
        self.http["headers"] = {"cf-ray": ["example-XYZ"]}

        result = self.identify()
        self.assertEqual(result["state"], "VERIFIED")
        self.assertEqual(result["provider"], "fastly")
        path = result["paths"]["h2"]
        self.assertEqual(path["candidates"]["fastly"]["families"], ["asn", "dns"])
        self.assertEqual(path["secondary_candidates"]["cloudflare"]["families"], ["headers"])

    def test_single_direct_family_and_other_headers_conflict(self):
        self.http["headers"] = {"cf-ray": ["example-XYZ"]}
        result = self.identify(network=EMPTY_NETWORK)
        self.assertEqual(result["state"], "CONFLICT")
        self.assertIsNone(result["provider"])
        self.assertEqual(result["paths"]["h2"]["secondary_candidates"], {})

    def test_unknown(self):
        self.http["headers"] = {"server": ["nginx"]}
        result = self.identify({}, EMPTY_NETWORK)
        self.assertEqual(result["state"], "UNKNOWN")

    def test_weak_ptr_hint(self):
        self.http["headers"] = {}

        network = {
            "addresses": {
                IP: {
                    "ptr": {
                        "status": "NOERROR",
                        "answers": [{
                            "type": "PTR",
                            "value": "fastly.example.com.",
                        }],
                    },
                },
            },
            "descriptions": {},
        }

        result = self.identify({}, network)
        self.assertEqual(result["state"], "UNKNOWN")
        self.assertIn("fastly", result["paths"]["h2"]["hints"])

    def test_not_observed(self):
        self.http["response_received"] = False
        result = self.identify()
        self.assertEqual(result["state"], "NOT_OBSERVED")

    def test_multiple_paths(self):
        other = copy.deepcopy(HTTP)
        other["metrics"]["remote_ip"] = "198.51.100.1"
        other["headers"] = {"cf-ray": ["example-XYZ"]}

        result = attribute(
            HOST,
            {"h2": self.http, "h3": other},
            DNS, NETWORK, self.registry,
        )

        self.assertEqual(result["state"], "MULTIPLE")
        self.assertEqual(
            result["providers"], ["cloudflare", "fastly"]
        )

    def test_partial(self):
        other = copy.deepcopy(HTTP)
        other["metrics"]["remote_ip"] = "192.0.2.1"
        other["headers"] = {}

        result = attribute(
            HOST,
            {"h2": self.http, "h3": other},
            DNS, NETWORK, self.registry,
        )

        self.assertEqual(result["state"], "PARTIAL")

    def test_all_registered_family_combinations(self):
        # Synthetic evidence exercises the real registry, not external endpoints.
        # CloudFront and Sucuri deliberately have no voting ASN signature.
        fixtures = {
            "akamai": ("edge.akamaiedge.net", 16625, "server", "AkamaiGHost"),
            "cloudflare": ("edge.cdn.cloudflare.net", 13335, "cf-ray", "test-XYZ"),
            "cloudfront": ("edge.cloudfront.net", None, "x-amz-cf-pop", "XYZ50-P1"),
            "fastly": ("edge.map.fastly.net", 54113, "x-served-by", "cache-xyz12345-XYZ"),
            "sucuri": ("edge.sucuri.net", None, "x-sucuri-cache", "HIT"),
        }
        original = tuple(fixtures)
        fixtures.update({
            "meta": ("edge.c10r.facebook.com", 32934, None, None),
            "yahoo": ("edge.yahoodns.net", 10310, None, None),
            "google": ("edge.ghs.googlehosted.com", 15169, "server", "gws"),
            "microsoft": ("edge.azurefd.net", 8075, None, None),
            "apple": ("edge.aaplimg.com", 714, None, None),
        })
        self.assertEqual(set(fixtures), set(self.registry["networks"]))
        # Keep the original exhaustive matrix. Add every feasible two-provider
        # combination involving a new profile, without exponential growth.
        def choices(key):
            _, asn, header, _ = fixtures[key]
            return [mask for mask in range(8)
                    if (asn or not mask & 2) and (header or not mask & 4)]

        def cases():
            for masks in product(*(choices(key) for key in original)):
                yield dict(zip(original, masks))
            for pair in combinations(fixtures, 2):
                if all(key in original for key in pair):
                    continue
                for masks in product(*(choices(key) for key in pair)):
                    yield dict(zip(pair, masks))
            yield {"meta": 3, "fastly": 4, "cloudflare": 4}
            yield {"yahoo": 3, "google": 2, "fastly": 4}
            yield {"apple": 3, "microsoft": 1, "sucuri": 4}

        for case in cases():
            active = {key: mask for key, mask in case.items() if mask}
            chain, asns, headers = [HOST], [], {}
            for key, mask in active.items():
                domain, asn, header, value = fixtures[key]
                if mask & 1:
                    chain.append(domain)
                if mask & 2:
                    asns.append(asn)
                if mask & 4:
                    headers.setdefault(header, []).append(value)
            # This matrix isolates family combinations without asserting a
            # provider-specific terminal name. Ordered chains are tested below.
            chain.append("terminal.example.com")
            dns = {"A": {"chain": chain, "addresses": [IP], "issue": None}}
            network = {"addresses": {IP: {"origins": [{"asns": asns}]}},
                       "descriptions": {}}
            self.http["headers"] = headers
            result = self.identify(dns, network)
            path = result["paths"]["h2"]

            # Decision table: only masks 3, 5, 6, 7 can corroborate a primary.
            # All other active providers must be header-only (mask 4).
            verified = [key for key, mask in active.items()
                        if mask in (3, 5, 6, 7)
                        and all(other == 4 for k, other in active.items() if k != key)]
            if not active:
                state, provider = "UNKNOWN", None
            elif verified:
                state, provider = "VERIFIED", verified[0]
            elif len(active) == 1:
                state, provider = "LIKELY", next(iter(active))
            else:
                state, provider = "CONFLICT", None
            secondary = set(active) - {provider} if state == "VERIFIED" else set()
            context = f"evidence masks={active}"
            self.assertEqual((path["state"], path["provider"]), (state, provider), context)
            rule = {"UNKNOWN": "no_match", "LIKELY": "single_family",
                    "CONFLICT": "unresolved_conflict"}.get(state,
                        "secondary_headers" if secondary else "corroborated")
            self.assertEqual(path["decision_rule"], rule, context)
            self.assertEqual((result["state"], result["provider"]), (state, provider), context)
            self.assertEqual(set(path["secondary_candidates"]), secondary, context)
            self.assertEqual(set(path["candidates"]), set(active) - secondary, context)
            for key, candidate in (path["candidates"] | path["secondary_candidates"]).items():
                families = {name for bit, name in ((1, "dns"), (2, "asn"), (4, "headers"))
                            if active[key] & bit}
                self.assertEqual(set(candidate["families"]), families, context)
                self.assertEqual(candidate["votes"], len(families), context)
                self.assertEqual({e["family"] for e in candidate["evidence"]}, families, context)

    def test_ordered_provider_pairs(self):
        # Exercise both DNS orders for every distinct provider pair. The
        # terminal provider can win only when its own numeric ASN corroborates.
        profiles = self.registry["networks"]
        self.http["headers"] = {}
        for earlier, terminal in permutations(profiles, 2):
            first, last = profiles[earlier], profiles[terminal]
            chain = [HOST, "edge." + first["cname_patterns"][0].lstrip("."),
                     "edge." + last["cname_patterns"][0].lstrip(".")]
            dns = {"A": {"chain": chain, "addresses": [IP], "issue": None}}
            first_asns, last_asns = first.get("asns", []), last.get("asns", [])
            cases = [([], None)]
            if first_asns:
                cases.append(([first_asns[0]], None))
            if last_asns:
                cases.extend([([last_asns[0]], terminal),
                              ([last_asns[0], 64496], None)])
            if first_asns and last_asns:
                cases.append(([first_asns[0], last_asns[0]], None))
            for asns, expected in cases:
                with self.subTest(earlier=earlier, terminal=terminal, asns=asns):
                    network = {"addresses": {IP: {"origins": [{"asns": asns}]}},
                               "descriptions": {}}
                    path = self.identify(dns, network)["paths"]["h2"]
                    self.assertEqual((path["state"], path["provider"]),
                                     ("VERIFIED", expected) if expected else ("CONFLICT", None))
                    self.assertEqual(set(path["secondary_candidates"]),
                                     {earlier} if expected else set())
                    self.assertEqual(set(path["candidates"]),
                                     {terminal} if expected else {earlier, terminal})
                    if expected:
                        self.assertEqual(path["secondary_candidates"][earlier]["families"], ["dns"])
                        self.assertEqual(path["candidates"][terminal]["families"], ["asn", "dns"])

    def test_ordered_chain_preserves_unresolved_evidence(self):
        chain = [HOST, "edge.map.fastly.net", "edge.akamaiedge.net"]
        dns = {"A": {"chain": chain, "addresses": [IP], "issue": None}}
        network = {"addresses": {IP: {"origins": [{"asns": [16625]}]}},
                   "descriptions": {}}
        # Earlier DNS + headers is corroborated competing evidence, not
        # a DNS-only alias. An unrelated header-only match can be secondary.
        self.http["headers"] = {"x-served-by": ["cache-xyz12345-XYZ"]}
        self.assertEqual(self.identify(dns, network)["state"], "CONFLICT")
        self.http["headers"] = {"cf-ray": ["test-XYZ"]}
        path = self.identify(dns, network)["paths"]["h2"]
        self.assertEqual((path["state"], path["provider"]), ("VERIFIED", "akamai"))
        self.assertEqual(set(path["secondary_candidates"]), {"fastly", "cloudflare"})
        self.http["headers"] = {}
        # Unknown terminal or overlapping terminal signatures cannot resolve
        # competing DNS providers. Broken linkage cannot cast any DNS vote.
        dns["A"]["chain"] = chain + ["terminal.example.com"]
        self.assertEqual(self.identify(dns, network)["state"], "CONFLICT")
        dns["A"]["chain"] = chain
        self.registry["networks"]["fastly"]["cname_patterns"].append(".akamaiedge.net")
        self.assertEqual(self.identify(dns, network)["state"], "CONFLICT")
        for issue, addresses in (("CNAME loop", [IP]), (None, ["192.0.2.1"])):
            dns["A"].update(issue=issue, addresses=addresses)
            path = self.identify(dns, network)["paths"]["h2"]
            self.assertEqual((path["state"], path["provider"]), ("LIKELY", "akamai"))
            self.assertFalse(path["dns_linked"])
            self.assertEqual(path["secondary_candidates"], {})

    def test_ordered_chain_multiple_earlier_aliases_ipv6(self):
        ip = "2001:db8::1"
        self.http["metrics"]["remote_ip"] = ip
        self.http["headers"] = {}
        chain = [HOST, "edge.aaplimg.com", "edge.map.fastly.net", "edge.yahoodns.net"]
        dns = {"AAAA": {"chain": chain, "addresses": [ip], "issue": None}}
        network = {"addresses": {ip: {"origins": [{"asns": [10310, 14779]}]}},
                   "descriptions": {}}
        path = self.identify(dns, network)["paths"]["h2"]
        self.assertEqual((path["state"], path["provider"]), ("VERIFIED", "yahoo"))
        self.assertEqual(set(path["secondary_candidates"]), {"apple", "fastly"})
        self.assertEqual(path["candidates"]["yahoo"]["votes"], 2)

    def test_no_cross_path_corroboration(self):
        first = copy.deepcopy(HTTP)
        second = copy.deepcopy(HTTP)
        first["headers"] = {}
        second["metrics"]["remote_ip"] = "198.51.100.1"
        result = attribute(HOST, {"h1": first, "h2": second}, DNS,
                           EMPTY_NETWORK, self.registry)
        self.assertEqual(result["state"], "LIKELY")
        self.assertEqual(result["provider"], "fastly")
        self.assertEqual([p["state"] for p in result["paths"].values()], ["LIKELY", "LIKELY"])

    def test_service_layer(self):
        result = attribute(
            "cdn.jsdelivr.net",
            {"h2": self.http},
            {}, NETWORK, self.registry,
        )

        self.assertEqual(result["provider"], "fastly")
        self.assertEqual(
            result["paths"]["h2"]["services"][0]["provider"],
            "jsdelivr",
        )


if __name__ == "__main__":
    unittest.main()

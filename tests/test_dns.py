import unittest
from unittest.mock import PropertyMock, patch

from whoserves.dns import (
    dns_name,
    parse_answer,
    delivery_mapping,
    origin_query_name,
    collect_network,
    query,
)


EXAMPLE_DNS = """
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1234
www.example.com. 60 IN CNAME edge.map.fastly.net.
edge.map.fastly.net. 30 IN A 192.0.2.133
"""


def answer(kind, value, owner="test.example"):
    return {
        "status": "NOERROR",
        "answers": [{
            "name": owner,
            "ttl": 60,
            "type": kind,
            "value": value,
        }],
        "error": None,
    }


class TestDNS(unittest.TestCase):

    def test_name(self):
        self.assertEqual(
            dns_name("WWW.EXAMPLE.COM."),
            "www.example.com",
        )

    def test_invalid_names(self):
        for name in ("-x", "@server", "a..b", "a b", "a\nb"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    dns_name(name)

    def test_answer(self):
        result = parse_answer(EXAMPLE_DNS)
        self.assertEqual(result["status"], "NOERROR")
        self.assertEqual(len(result["answers"]), 2)
        self.assertEqual(result["answers"][0]["ttl"], 60)

    def test_mapping(self):
        result = delivery_mapping(
            "www.example.com", parse_answer(EXAMPLE_DNS), "A"
        )
        self.assertEqual(result["chain"], [
            "www.example.com", "edge.map.fastly.net",
        ])
        self.assertEqual(
            result["addresses"], ["192.0.2.133"]
        )

    def test_unrelated_address(self):
        response = parse_answer(
            EXAMPLE_DNS + "unrelated.example. 60 IN A 192.0.2.1\n"
        )
        result = delivery_mapping(
            "www.example.com", response, "A"
        )
        self.assertEqual(
            result["addresses"], ["192.0.2.133"]
        )

    def test_cname_loop(self):
        response = parse_answer("""
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1
a.example. 60 IN CNAME b.example.
b.example. 60 IN CNAME a.example.
""")
        result = delivery_mapping(
            "a.example", response, "A"
        )
        self.assertEqual(result["issue"], "CNAME loop")
        self.assertEqual(result["addresses"], [])

    def test_nxdomain(self):
        result = parse_answer(
            ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1"
        )
        self.assertEqual(result["status"], "NXDOMAIN")
        self.assertEqual(result["answers"], [])

    def test_origin_ipv4(self):
        self.assertEqual(
            origin_query_name("192.0.2.133"),
            "133.2.0.192.origin.asn.cymru.com",
        )

    def test_origin_ipv6(self):
        name = origin_query_name("2001:db8::1")
        prefix = name.removesuffix(".origin6.asn.cymru.com")
        self.assertEqual(len(prefix.split(".")), 32)
        self.assertTrue(prefix.startswith("1.0.0.0."))

    @patch("whoserves.dns.run_bounded")
    def test_query_timeout(self, runner):
        runner.side_effect = TimeoutError("command timed out")
        result = query("example.com", "A")
        self.assertEqual(result["status"], "ERROR")

    @patch("whoserves.dns.run_bounded")
    def test_retry_recovery(self, runner):
        for first in ((9, "private output", "private error"),
                      (0, EXAMPLE_DNS.replace("NOERROR", "SERVFAIL"), ""),
                      TimeoutError("private error")):
            for kind in ("A", "AAAA", "PTR", "TXT"):
                with self.subTest(first=first, kind=kind):
                    runner.reset_mock()
                    value = {"A": "192.0.2.133", "AAAA": "2001:db8::1",
                             "PTR": "edge.example.", "TXT": '"synthetic record"'}[kind]
                    recovered_answer = (EXAMPLE_DNS.splitlines()[1] + "\n"
                                        + f"www.example.com. 60 IN {kind} {value}\n")
                    runner.side_effect = [first, (0, recovered_answer, "")]
                    result = query("www.example.com", kind, "192.0.2.53")
                    self.assertEqual(result["status"], "NOERROR")
                    self.assertEqual(len(result["answers"]), 1)
                    self.assertEqual(result["answers"][0]["value"], value)
                    self.assertEqual(result["attempt_count"], 2)
                    self.assertTrue(result["retry_recovered"])
                    self.assertIsNone(result["attempt_skipped_reason"])
                    self.assertNotIn("private", str(result))
                    self.assertEqual([a["timeout_seconds"] for a in result["attempts"]], [2, 3])
                    self.assertTrue(all(a["elapsed_seconds"] >= 0 for a in result["attempts"]))
                    self.assertEqual(result["attempts"][-1]["status"], "NOERROR")
                    for call, timeout in zip(runner.call_args_list, (2, 3)):
                        self.assertIn("@192.0.2.53", call.args[0])
                        self.assertIn("+tries=1", call.args[0])
                        self.assertIn(f"+time={timeout}", call.args[0])
                        self.assertEqual(call.kwargs["timeout"], timeout + 3)

    @patch("whoserves.dns.run_bounded")
    def test_retry_not_used_for_valid_negative_or_local_error(self, runner):
        for reply in ((0, EXAMPLE_DNS, ""),
                      (0, EXAMPLE_DNS.splitlines()[1], ""),
                      (0, EXAMPLE_DNS.replace("NOERROR", "NXDOMAIN"), ""),
                      (0, EXAMPLE_DNS.replace("NOERROR", "REFUSED"), ""),
                      (0, "malformed", ""), (1, "", ""),
                      OSError("private"), ValueError("command output limit exceeded")):
            with self.subTest(reply=reply):
                runner.reset_mock()
                runner.side_effect = [reply]
                result = query("www.example.com", "A")
                runner.assert_called_once()
                self.assertEqual(result["attempt_count"], 1)
                self.assertFalse(result["retry_recovered"])

    @patch("whoserves.dns.run_bounded")
    def test_retry_exhaustion_and_negative_recovery(self, runner):
        for final, state, recovered in (
            ((9, "", ""), "ERROR", False),
            ((0, EXAMPLE_DNS.replace("NOERROR", "SERVFAIL"), ""), "SERVFAIL", False),
            ((0, EXAMPLE_DNS.splitlines()[1].replace("NOERROR", "NXDOMAIN"), ""), "NXDOMAIN", True),
        ):
            with self.subTest(state=state):
                runner.reset_mock()
                runner.side_effect = [(9, "", ""), final]
                result = query("www.example.com", "A")
                self.assertEqual(result["status"], state)
                self.assertEqual(result["attempt_count"], 2)
                self.assertEqual(result["retry_recovered"], recovered)
                self.assertEqual(result["attempts"][0]["dig_exit_code"], 9)
                self.assertEqual(runner.call_count, 2)

    @patch("whoserves.dns.budget_remaining")
    @patch("whoserves.dns.run_bounded")
    def test_retry_respects_deadline(self, runner, remaining):
        remaining.return_value = 0
        result = query("www.example.com", "A")
        runner.assert_not_called()
        self.assertEqual(result["attempt_count"], 0)
        self.assertEqual(result["error"], "investigation deadline reached")
        remaining.side_effect = [1, 0]
        runner.return_value = (9, "", "")
        result = query("www.example.com", "A")
        runner.assert_called_once()
        self.assertEqual(result["attempt_count"], 1)
        self.assertEqual(result["error"], "dig exit code 9")
        self.assertEqual(result["attempt_skipped_reason"], "investigation deadline reached")

    @patch("whoserves.dns.query")
    def test_private_ip(self, lookup):
        # Real standard-library classification: private and documentation ranges.
        for ip in ("172.31.255.254", "192.0.2.133", "2001:db8::1"):
            with self.subTest(ip=ip):
                result = collect_network([ip])
                lookup.assert_not_called()
                self.assertEqual(len(result["skipped"]), 1)

    @patch("whoserves.dns.query")
    def test_asn_disabled(self, lookup):
        lookup.return_value = answer("PTR", "host.example.")
        # TEST-NET is non-global; simulate only the classification for this mocked lookup.
        with patch("ipaddress.IPv4Address.is_global", new_callable=PropertyMock,
                   return_value=True):
            collect_network(["192.0.2.133"], lookup_asn=False)
        lookup.assert_called_once()

    @patch("whoserves.dns.query")
    def test_description_deduplication(self, lookup):
        lookup.side_effect = [
            answer("PTR", "cache.example."),
            answer(
                "TXT",
                '"64496 | 192.0.2.128/25 | US | arin | 2000-01-01"',
                origin_query_name("192.0.2.133"),
            ),
            answer(
                "TXT",
                '"64496 | US | arin | 2000-02-01 | EXAMPLE"',
                "as64496.asn.cymru.com",
            ),
            answer("PTR", "cache2.example."),
            answer(
                "TXT",
                '"64496 | 192.0.2.128/25 | US | arin | 2000-01-01"',
                origin_query_name("192.0.2.134"),
            ),
        ]

        # No external queries: DNS is mocked and TEST-NET simulates public inputs.
        with patch("ipaddress.IPv4Address.is_global", new_callable=PropertyMock,
                   return_value=True):
            result = collect_network([
                "192.0.2.133",
                "192.0.2.133",
                "192.0.2.134",
            ])

        self.assertEqual(lookup.call_count, 5)
        self.assertEqual(len(result["addresses"]), 2)
        self.assertEqual(len(result["descriptions"]), 1)


if __name__ == "__main__":
    unittest.main()

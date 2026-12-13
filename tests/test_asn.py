import unittest

from whoserves.asn import parse_origin, parse_description


class TestASN(unittest.TestCase):

    # Synthetic origin record with a non-octet prefix.
    def test_origin(self):
        result = parse_origin(
            "192.0.2.133",
            "64496 | 192.0.2.128/25 | US | arin | 2000-01-01",
        )
        self.assertEqual(result["asns"], [64496])
        self.assertEqual(result["ip"], "192.0.2.133")
        self.assertEqual(result["prefix"], "192.0.2.128/25")
        self.assertEqual(result["country"], "US")
        self.assertEqual(result["registry"], "arin")
        self.assertEqual(result["prefix_allocated"], "2000-01-01")

    # Synthetic AS description record.
    def test_description(self):
        result = parse_description(
            64496,
            "64496 | US | arin | 2000-02-01 | EXAMPLE - Example Network, US",
        )
        self.assertEqual(result["asn"], 64496)
        self.assertEqual(result["as_name"], "EXAMPLE - Example Network, US")
        self.assertEqual(result["asn_allocated"], "2000-02-01")

    def test_multiple_origins(self):
        result = parse_origin(
            "192.0.2.1",
            "64496 64497 | 192.0.2.0/24 | NA | NA | NA",
        )
        self.assertEqual(result["asns"], [64496, 64497])

    def test_ipv6(self):
        result = parse_origin(
            "2001:db8::1",
            "64496 | 2001:db8::/32 | NA | NA | NA",
        )
        self.assertEqual(result["prefix"], "2001:db8::/32")

    def test_invalid_prefix(self):
        with self.assertRaises(ValueError):
            parse_origin(
                "192.0.2.1",
                "64496 | 192.0.2.128/25 | US | arin | 2000-01-01",
            )

    def test_malformed_response(self):
        with self.assertRaises(ValueError):
            parse_origin("192.0.2.1", "invalid response")

    def test_wrong_asn(self):
        with self.assertRaises(ValueError):
            parse_description(
                64496,
                "64497 | US | arin | NA | TEST",
            )


if __name__ == "__main__":
    unittest.main()

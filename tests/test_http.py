import unittest

from whoserves.http import classify_result


class TestHTTP(unittest.TestCase):

    def test_success(self):
        result = classify_result(
            "h2", 0,
            {"http_code": 200, "http_version": "2"},
            True,
        )
        self.assertEqual(result["outcome"], "response")
        self.assertTrue(result["protocol_matched"])

    # Synthetic successful response with a confirmed body limit.
    def test_body_limit(self):
        result = classify_result(
            "h2", 63,
            {"http_code": 200, "http_version": "2"},
            True, limit_confirmed=True,
        )
        self.assertTrue(result["response_received"])
        self.assertTrue(result["protocol_matched"])
        self.assertTrue(result["body_limited"])
        self.assertEqual(result["outcome"], "body_limited")

    # do not accept a size error without complete headers
    def test_incomplete_headers(self):
        result = classify_result(
            "h2", 63,
            {"http_code": 200, "http_version": "2"},
            False,
        )
        self.assertEqual(result["outcome"], "error")

    # HTTP 403 does not mean HTTP/2 is unsupported
    def test_forbidden(self):
        result = classify_result(
            "h2", 0,
            {"http_code": 403, "http_version": "2"},
            True,
        )
        self.assertTrue(result["response_received"])
        self.assertTrue(result["protocol_matched"])
        self.assertEqual(result["http_status"], 403)

    def test_protocol_fallback(self):
        result = classify_result(
            "h2", 0,
            {"http_code": 200, "http_version": "1.1"},
            True,
        )
        self.assertFalse(result["protocol_matched"])

    def test_timeout(self):
        result = classify_result(
            "h2", 28, {}, False,
        )
        self.assertEqual(result["outcome"], "error")
        self.assertFalse(result["response_received"])

    def test_tls_failure(self):
        result = classify_result(
            "h3", 60, {}, False,
        )
        self.assertEqual(result["outcome"], "error")
        self.assertFalse(result["response_received"])

    def test_http3(self):
        result = classify_result(
            "h3", 0,
            {"http_code": 200, "http_version": "3"},
            True,
        )
        self.assertTrue(result["protocol_matched"])


if __name__ == "__main__":
    unittest.main()

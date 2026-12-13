import json
import sys
import unittest
from unittest.mock import patch

from whoserves.http import (
    measure_http, parse_capture, body_limit_reached,
)
from whoserves.process import run_bounded


# Synthetic curl capture; no recorded endpoint data.
CAPTURE = (
    json.dumps({
        "x-served-by": ["cache-xyz-test12345-XYZ"],
        "x-cache": ["MISS, HIT, HIT"],
        "alt-svc": ['h3=":443"'],
        "content-length": ["1000000"],
    })
    + "\nWHOSERVES_METRICS\n"
    + "http_code=200\n"
    + "http_version=2\n"
    + "remote_ip=192.0.2.133\n"
    + "size_download=0\n"
    + "time_starttransfer=0.125\n"
    + "remote_port=443\n"
    + "time_namelookup=0.001\n"
    + "time_connect=0.01\n"
    + "time_appconnect=0.02\n"
    + "time_pretransfer=0.021\n"
    + "time_total=0.126\n"
    + "ssl_verify_result=0\n"
)


class TestCollection(unittest.TestCase):

    def test_capture(self):
        metrics, headers, complete = parse_capture(CAPTURE)

        self.assertTrue(complete)
        self.assertEqual(metrics["http_code"], "200")
        self.assertEqual(metrics["remote_ip"], "192.0.2.133")
        self.assertEqual(headers["x-cache"], ["MISS, HIT, HIT"])

    def test_failed_capture_peer_validation(self):
        capture = CAPTURE.replace("http_code=200", "http_code=0")
        metrics, _, complete = parse_capture(capture)
        self.assertFalse(complete)
        self.assertEqual(metrics["remote_ip"], "192.0.2.133")
        with self.assertRaises(ValueError):
            parse_capture(capture.replace("remote_ip=192.0.2.133", "remote_ip=invalid"))
        metrics, _, complete = parse_capture(capture.replace("remote_ip=192.0.2.133", "remote_ip="))
        self.assertFalse(complete)
        self.assertEqual(metrics["remote_ip"], "")

    def test_incomplete_capture(self):
        with self.assertRaises(ValueError):
            parse_capture("invalid output")

    def test_invalid_header_structure(self):
        with self.assertRaises(ValueError):
            parse_capture('[]\nWHOSERVES_METRICS\nhttp_code=200'.replace(
                "\\n", "\n"
            ))

    def test_unknown_length_body_limit(self):
        self.assertTrue(
            body_limit_reached({"size_download": "65536"}, {})
        )

    @patch("whoserves.http.run_bounded")
    def test_unexplained_size_error(self, runner):
        capture = CAPTURE.replace("1000000", "1024")
        runner.return_value = (63, capture, "Size error")
        result = measure_http(
            "curl", "https://www.example.com/", "h2"
        )
        self.assertEqual(result["outcome"], "error")
        self.assertFalse(result["body_limited"])

    @patch("whoserves.http.run_bounded")
    def test_limited_measurement(self, runner):
        runner.return_value = (
            63, CAPTURE, "Maximum file size exceeded"
        )

        result = measure_http(
            "curl", "https://www.example.com/", "h2"
        )

        self.assertTrue(result["body_limited"])
        self.assertTrue(result["protocol_matched"])
        self.assertIsNone(result["error"])

        command = runner.call_args.args[0]

        self.assertEqual(command[1], "--disable")
        self.assertIn("--max-filesize", command)
        self.assertIn("--noproxy", command)
        self.assertNotIn("--insecure", command)
        self.assertNotIn("--location", command)

    def test_invalid_urls(self):
        for url in (
            "file:///etc/passwd",
            "ftp://example.com",
            "https://user:password@example.com",
            "https://example.com\n",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    measure_http("curl", url, "h2")

    def test_process_output(self):
        rc, stdout, stderr = run_bounded(
            [sys.executable, "-B", "-c", "print('hello')"]
        )

        self.assertEqual(rc, 0)
        self.assertEqual(stdout.strip(), "hello")
        self.assertEqual(stderr, "")

    def test_output_limit(self):
        with self.assertRaises(ValueError):
            run_bounded(
                [
                    sys.executable, "-B", "-c",
                    "print('x' * 100000)",
                ],
                max_output=1024,
            )

    def test_timeout(self):
        with self.assertRaises(TimeoutError):
            run_bounded(
                [
                    sys.executable, "-B", "-c",
                    "import time; time.sleep(5)",
                ],
                timeout=0.5,
            )


if __name__ == "__main__":
    unittest.main()

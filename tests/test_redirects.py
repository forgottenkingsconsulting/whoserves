import sys
import unittest

from whoserves.cli import normalize_target
from whoserves.process import (
    investigation_budget,
    run_bounded,
)
from whoserves.redirects import redirect_target, public_url


class TestRedirects(unittest.TestCase):

    def resolve(self, current, locations, cross=False):
        return redirect_target(
            current, locations, normalize_target,
            allow_cross_origin=cross,
        )

    def test_relative_redirect(self):
        self.assertEqual(
            self.resolve(
                "https://example.com/a/", ["../b"]
            ),
            ("example.com", "https://example.com/b"),
        )

    def test_https_upgrade(self):
        self.assertEqual(
            self.resolve(
                "http://example.com/",
                ["https://example.com/"],
            ),
            ("example.com", "https://example.com/"),
        )

    def test_https_downgrade(self):
        with self.assertRaises(ValueError):
            self.resolve(
                "https://example.com/",
                ["http://example.com/"],
                cross=True,
            )

    def test_cross_origin_blocked(self):
        with self.assertRaises(ValueError):
            self.resolve(
                "https://example.com/",
                ["https://other.example/"],
            )

    def test_cross_origin_allowed(self):
        self.assertEqual(
            self.resolve(
                "https://example.com/",
                ["https://other.example/"],
                cross=True,
            ),
            ("other.example", "https://other.example/"),
        )

    def test_non_http_redirect(self):
        with self.assertRaises(ValueError):
            self.resolve(
                "https://example.com/",
                ["file:///etc/passwd"],
                cross=True,
            )

    def test_credentials_blocked(self):
        with self.assertRaises(ValueError):
            self.resolve(
                "https://example.com/",
                ["https://user:secret@other.example/"],
                cross=True,
            )

    def test_ambiguous_location(self):
        with self.assertRaises(ValueError):
            self.resolve(
                "https://example.com/",
                ["/one", "/two"],
            )

    def test_query_not_reported(self):
        self.assertEqual(
            public_url("https://example.com/a?secret=value#fragment"),
            "https://example.com/a",
        )

    def test_shared_deadline(self):
        with investigation_budget(0.2):
            with self.assertRaises(TimeoutError):
                run_bounded(
                    [sys.executable, "-c",
                     "import time; time.sleep(5)"],
                    timeout=10,
                )

    def test_expired_budget(self):
        with investigation_budget(0):
            with self.assertRaises(TimeoutError):
                run_bounded([sys.executable, "--version"])


if __name__ == "__main__":
    unittest.main()

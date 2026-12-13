import unittest
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from whoserves.attribution import load_registry
from whoserves.cli import normalize_target, expected_provider, main
from whoserves.report import filter_headers, safe, milliseconds


class TestCLI(unittest.TestCase):

    def test_hostname(self):
        self.assertEqual(
            normalize_target("WWW.EXAMPLE.COM"),
            ("www.example.com", "https://www.example.com/"),
        )

    def test_url(self):
        self.assertEqual(
            normalize_target("https://example.com/path?a=1"),
            ("example.com", "https://example.com/path?a=1"),
        )

    def test_ipv6_literal(self):
        self.assertEqual(
            normalize_target("https://[2001:db8::1]/"),
            ("2001:db8::1", "https://[2001:db8::1]/"),
        )

    def test_invalid_targets(self):
        for target in (
            "file:///etc/passwd",
            "https://user:password@example.com",
            "https://example.com\n",
            "https://example.com:99999",
            "https://example.com\\test",
        ):
            with self.subTest(target=target):
                with self.assertRaises(ValueError):
                    normalize_target(target)

    def test_sensitive_headers(self):
        headers = {
            "set-cookie": ["secret"],
            "authorization": ["secret"],
            "x-served-by": ["cache-example"],
            "alt-svc": ['h3=":443"'],
            "unrelated": ["value"],
        }

        result = filter_headers(headers, load_registry())

        self.assertEqual(
            set(result), {"x-served-by", "alt-svc"}
        )

    def test_extra_header_values_require_investigation_json(self):
        for flag in ("--include-header-values", "--include-sensitive-header-values"):
            for args in (["example.com"], ["--doctor", "--json"], ["--list-providers", "--json"]):
                with self.subTest(flag=flag, args=args), redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as exc:
                        main([flag, *args])
                    self.assertEqual(exc.exception.code, 2)

    def test_sensitive_header_warning_is_stderr_only(self):
        for flag in (None, "--include-header-values", "--include-sensitive-header-values"):
            out, err = io.StringIO(), io.StringIO()
            with self.subTest(flag=flag), redirect_stdout(out), redirect_stderr(err), \
                    patch("whoserves.cli.curl_capabilities", return_value={"dig_available": True}), \
                    patch("whoserves.cli.investigate", return_value={}) as investigate, \
                    patch("whoserves.cli.evaluate", return_value={"exit_code": 0}):
                self.assertEqual(main(["example.com", "--json"] + ([flag] if flag else [])), 0)
                self.assertEqual(json.loads(out.getvalue()), {"qualification": {"exit_code": 0}})
                sensitive = flag == "--include-sensitive-header-values"
                self.assertEqual("WARNING:" in err.getvalue(), sensitive)
                self.assertEqual(investigate.call_args.args[0].include_sensitive_header_values, sensitive)

    def test_terminal_controls(self):
        self.assertNotIn("\x1b", safe("\x1b[31m"))
        self.assertNotIn("\n", safe("one\ntwo"))

    def test_timing(self):
        self.assertEqual(milliseconds(0.1025), "102.5 ms")

    def test_provider_alias(self):
        self.assertEqual(
            expected_provider("cf", load_registry()),
            ("networks", "cloudflare"),
        )


if __name__ == "__main__":
    unittest.main()

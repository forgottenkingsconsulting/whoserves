import unittest
from types import SimpleNamespace

from whoserves.cli import evaluate, numeric_metrics, skipped
from whoserves.http import METRICS


def response(status=200, matched=True):
    return {
        "outcome": "response",
        "http_status": status,
        "protocol_matched": matched,
    }


class TestQualification(unittest.TestCase):

    def check(self, result, state="VERIFIED",
              provider="fastly", expected=None,
              required=None, statuses=None,
              follow=False, redirect=None):

        args = SimpleNamespace(
            require_protocol=required or [],
            require_h3=False,
            require_status=statuses or [],
            follow_redirects=follow,
        )

        report = {
            "http": {"h2": result},
            "attribution": {
                "state": state,
                "provider": provider,
                "paths": {},
            },
            "redirects": {
                "h2": redirect or {
                    "state": "not_redirect",
                    "hops": [],
                }
            },
        }

        return evaluate(
            report, args, expected
        )["exit_code"]

    def test_diagnostic_success(self):
        self.assertEqual(self.check(response()), 0)

    def test_unknown_attribution(self):
        self.assertEqual(
            self.check(
                response(),
                state="UNKNOWN",
                provider=None,
            ),
            0,
        )

    def test_http_403_diagnostic(self):
        self.assertEqual(self.check(response(403)), 0)

    def test_required_status_pass(self):
        self.assertEqual(
            self.check(response(), statuses=[200]), 0
        )

    def test_required_status_fail(self):
        self.assertEqual(
            self.check(response(403), statuses=[200]), 20
        )

    def test_required_protocol_fallback(self):
        self.assertEqual(
            self.check(
                response(matched=False),
                required=["h2"],
            ),
            20,
        )

    def test_required_protocol_unavailable(self):
        self.assertEqual(
            self.check(
                skipped("h2", "unsupported"),
                required=["h2"],
            ),
            10,
        )

    def test_expected_provider_pass(self):
        self.assertEqual(
            self.check(
                response(),
                expected=("networks", "fastly"),
            ),
            0,
        )

    def test_expected_provider_mismatch(self):
        self.assertEqual(
            self.check(
                response(),
                expected=("networks", "cloudflare"),
            ),
            20,
        )

    def test_expected_provider_uncertain(self):
        self.assertEqual(
            self.check(
                response(),
                state="LIKELY",
                expected=("networks", "fastly"),
            ),
            10,
        )

    def test_terminal_status(self):
        self.assertEqual(
            self.check(
                response(302),
                statuses=[200],
                follow=True,
                redirect={
                    "state": "complete",
                    "hops": [{"http": response(200)}],
                },
            ),
            0,
        )

    def test_blocked_redirect(self):
        self.assertEqual(
            self.check(
                response(302),
                follow=True,
                redirect={
                    "state": "blocked",
                    "hops": [],
                },
            ),
            10,
        )

    def test_missing_metrics(self):
        result = numeric_metrics({})
        self.assertEqual(set(result), set(METRICS))
        self.assertTrue(
            all(value is None for value in result.values())
        )

    def test_numeric_metrics(self):
        result = numeric_metrics({
            "http_code": "200",
            "time_starttransfer": "0.125",
            "size_download": "65536",
        })

        self.assertEqual(result["http_code"], 200)
        self.assertEqual(result["time_starttransfer"], 0.125)
        self.assertEqual(result["size_download"], 65536)


if __name__ == "__main__":
    unittest.main()

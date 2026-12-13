import contextlib
import io
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from test_collection import CAPTURE
from whoserves.cli import evaluate, main, normalize_target, skipped
from whoserves.dns import query, txt_records
from whoserves.http import measure_http, parse_capture
from whoserves.report import advertises_h3


class TestAudit(unittest.TestCase):
    def test_incomplete_metrics(self):
        with self.assertRaises(ValueError):
            parse_capture('{}\nWHOSERVES_METRICS\nhttp_code=200\nhttp_version=2\n')

    def test_bad_ip(self):
        with self.assertRaises(ValueError):
            parse_capture(CAPTURE.replace('192.0.2.133', 'not-an-ip'))

    def test_bad_port(self):
        with self.assertRaises(ValueError):
            parse_capture(CAPTURE.replace('remote_port=443', 'remote_port=-1'))

    def test_nonfinite_time(self):
        with self.assertRaises(ValueError):
            parse_capture(CAPTURE.replace('0.125', 'nan'))

    def test_negative_time(self):
        with self.assertRaises(ValueError):
            parse_capture(CAPTURE.replace('0.125', '-0.1'))

    def test_duplicate_metric(self):
        with self.assertRaises(ValueError):
            parse_capture(CAPTURE + 'http_code=200\n')

    @patch('whoserves.http.run_bounded')
    def test_http10_curl_version(self, runner):
        runner.return_value = 63, CAPTURE.replace('http_version=2', 'http_version=1'), ''
        result = measure_http('curl', 'http://example.com/', 'h1')
        self.assertEqual(result['outcome'], 'body_limited')
        self.assertEqual(result['negotiated_protocol'], 'h1.0')
        self.assertFalse(result['protocol_matched'])

    def test_unrecognized_protocol(self):
        with self.assertRaises(ValueError):
            parse_capture(CAPTURE.replace('http_version=2', 'http_version=9'))

    @patch('whoserves.http.run_bounded')
    def test_connection_failure(self, runner):
        capture = CAPTURE.replace('http_code=200', 'http_code=000')
        capture = capture.replace('http_version=2', 'http_version=0')
        capture = capture.replace('remote_port=443', 'remote_port=-1')
        capture = capture.replace('remote_ip=192.0.2.133', 'remote_ip=')
        runner.return_value = 7, capture, 'connection failed'
        result = measure_http('curl', 'https://example.com/', 'h2')
        self.assertEqual(result['curl_exit_code'], 7)
        self.assertEqual(result['error'], 'connection failed')
        self.assertFalse(result['response_received'])

    @patch('whoserves.http.run_bounded')
    def test_cleartext_tls_not_applicable(self, runner):
        runner.return_value = 0, CAPTURE.replace('http_version=2', 'http_version=1.1'), ''
        result = measure_http('curl', 'http://example.com/', 'h1')
        self.assertEqual(result['metrics']['time_appconnect'], '')
        self.assertEqual(result['metrics']['ssl_verify_result'], '')

    def test_status_unobserved(self):
        args = SimpleNamespace(require_protocol=[], require_h3=False,
                               require_status=[200], follow_redirects=False)
        for other in (skipped('h2', 'unsupported'), {'outcome': 'error'}):
            report = {'http': {'h1': {'outcome': 'response', 'http_status': 200}, 'h2': other}}
            self.assertEqual(evaluate(report, args, None)['exit_code'], 10)

    def test_h3_withdrawn(self):
        self.assertFalse(advertises_h3({'alt-svc': ['h3=":443";ma=0']}))

    def test_h3_quoted_text(self):
        self.assertFalse(advertises_h3({'alt-svc': ['h2=":443";note="a, h3=\\\":443\\\""']}))

    def test_h3_quoted_comma_and_expiry(self):
        self.assertTrue(advertises_h3({'alt-svc': ['h2=":443";note="a,b", h3=":443";ma=30']}))
        self.assertFalse(advertises_h3({'alt-svc': ['h3=":443";note="a;ma=3";ma=0']}))

    def test_h3_unclosed_quote(self):
        self.assertFalse(advertises_h3({'alt-svc': ['h2=":443";note="a, h3=":443"']}))

    def test_txt_owner(self):
        response = {'status': 'NOERROR', 'answers': [
            {'type': 'TXT', 'name': 'other.example', 'value': '"bad"'},
            {'type': 'TXT', 'name': 'test.example', 'value': '"good"'},
        ]}
        self.assertEqual(list(txt_records(response, 'test.example')), ['good'])

    @patch('whoserves.dns.run_bounded')
    def test_ptr_owner(self, runner):
        runner.return_value = 0, (';; status: NOERROR,\n'
                                  'unrelated.example. 60 IN PTR bogus.example.\n'
                                  '133.2.0.192.in-addr.arpa. 60 IN PTR valid.example.\n'), ''
        self.assertEqual(len(query('133.2.0.192.in-addr.arpa', 'PTR')['answers']), 1)

    def test_ambiguous_hosts(self):
        for host in ('127.1', '0177.0.0.1', '0x7f000001', '2130706433', '[v1.foo]', '[::1]junk'):
            with self.subTest(host=host), self.assertRaises(ValueError):
                normalize_target('http://' + host + '/')

    def test_usage_before_dependency(self):
        for argv in (['file:///etc/passwd'], ['example.com', '--expected-provider', 'nonsense'],
                     ['example.com', '--resolver', 'bad']):
            with self.subTest(argv=argv), patch('whoserves.cli.curl_capabilities') as caps:
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
                    main(argv)
                self.assertEqual(err.exception.code, 2)
                caps.assert_not_called()


if __name__ == '__main__':
    unittest.main()

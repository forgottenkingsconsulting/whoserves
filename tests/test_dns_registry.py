import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from whoserves.attribution import attribute, load_registry, validate_registry
from whoserves.dns import delivery_mapping, parse_answer, query


HEADER = ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n'
IP = '192.0.2.10'


class TestDNSRegistry(unittest.TestCase):
    def test_multiple_statuses(self):
        with self.assertRaises(ValueError):
            parse_answer(HEADER + HEADER)

    def test_truncated_response(self):
        with self.assertRaises(ValueError):
            parse_answer(HEADER + ';; flags: qr tc rd ra; QUERY: 1, ANSWER: 1\n')

    def test_txt_not_status(self):
        result = parse_answer(HEADER + 'example.com. 60 IN TXT "status: SERVFAIL,"\n')
        self.assertEqual(result['status'], 'NOERROR')

    def test_invalid_ttl(self):
        result = parse_answer(HEADER + 'example.com. 4294967296 IN A 192.0.2.1\n')
        self.assertEqual(result['answers'], [])

    def test_cname_address_conflict(self):
        data = HEADER + ('example.com. 60 IN CNAME cdn.fastly.net.\n'
                         'example.com. 60 IN A 192.0.2.1\n'
                         'cdn.fastly.net. 60 IN A 192.0.2.10\n')
        result = delivery_mapping('example.com', parse_answer(data), 'A')
        self.assertEqual(result['addresses'], [])
        self.assertEqual(result['issue'], 'CNAME conflicts with address records')

    def test_invalid_cname(self):
        data = HEADER + ('example.com. 60 IN CNAME bad..fastly.net.\n'
                         'bad..fastly.net. 60 IN A 192.0.2.10\n')
        result = delivery_mapping('example.com', parse_answer(data), 'A')
        self.assertEqual(result['addresses'], [])
        self.assertEqual(result['issue'], 'invalid CNAME target')

    def test_scoped_ipv6(self):
        data = HEADER + 'example.com. 60 IN AAAA fe80::1%eth0\n'
        result = delivery_mapping('example.com', parse_answer(data), 'AAAA')
        self.assertEqual(result['addresses'], [])

    def test_dns_negative_status(self):
        for status in ('NXDOMAIN', 'SERVFAIL', 'REFUSED'):
            with self.subTest(status=status):
                data = HEADER.replace('NOERROR', status) + 'example.com. 60 IN A 192.0.2.10\n'
                result = delivery_mapping('example.com', parse_answer(data), 'A')
                self.assertEqual(result['addresses'], [])
                self.assertEqual(result['issue'], status)

    @patch('whoserves.dns.run_bounded', return_value=(9, 'private URL', 'private token'))
    def test_dns_error_privacy(self, runner):
        result = query('example.com', 'A')
        self.assertEqual({key: result[key] for key in ('status', 'answers', 'error')},
                         {'status': 'ERROR', 'answers': [], 'error': 'dig exit code 9'})
        self.assertEqual(result['attempt_count'], 2)
        self.assertNotIn('private', str(result))

    def test_failed_ptr_no_hint(self):
        network = {'addresses': {IP: {'ptr': {'status': 'SERVFAIL', 'answers': [
            {'type': 'PTR', 'value': 'fastly.example.com.'} ]}}}, 'descriptions': {}}
        result = attribute('example.com', {'h2': response({})}, {}, network, load_registry())
        self.assertEqual(result['paths']['h2']['hints'], {})

    def test_registry_bad_shape(self):
        for value in (None, [], {'schema_version': True}, {'schema_version': 1, 'networks': []}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_registry(value)

    def test_registry_bad_profile_fields(self):
        for field, value in [('asns', [True]), ('header_names', 'cf-ray'),
                             ('header_values', {'server': 'cloudflare'}),
                             ('header_regex', {'server': ['(']}),
                             ('cname_patterns', ['.bad..net'])]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                registry = load_registry()
                registry['networks']['cloudflare'][field] = value
                validate_registry(registry)

    def test_registry_alias_collision(self):
        registry = load_registry()
        registry['services']['fastly'] = copy.deepcopy(registry['networks']['fastly'])
        with self.assertRaises(ValueError):
            validate_registry(registry)

    def test_registry_duplicate_json_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'providers.json'
            path.write_text('{"schema_version":1,"schema_version":2}')
            with self.assertRaises(ValueError):
                load_registry(path)


def response(headers):
    return {'outcome': 'response', 'response_received': True,
            'metrics': {'remote_ip': IP}, 'headers': headers}


class TestProviderCoverage(unittest.TestCase):
    def setUp(self):
        self.registry = load_registry()
        self.network = {'addresses': {}, 'descriptions': {}}

    def test_all_network_profiles(self):
        fixtures = [
            ('akamai', 'edge.akamaiedge.net', {'server': ['AkamaiGHost']}),
            ('cloudflare', 'edge.cdn.cloudflare.net', {'cf-ray': ['test-XYZ']}),
            ('cloudfront', 'd123.cloudfront.net', {'x-amz-cf-pop': ['XYZ50-P1']}),
            ('fastly', 'edge.map.fastly.net', {'x-served-by': ['cache-xyz12345-XYZ']}),
            ('sucuri', 'edge.sucuri.net', {'x-sucuri-cache': ['HIT']}),
        ]
        self.assertEqual({p for p, _, _ in fixtures} | {"meta", "yahoo", "google", "microsoft", "apple"},
                         set(self.registry['networks']))
        for provider, cname, headers in fixtures:
            with self.subTest(provider=provider):
                dns = {'A': {'chain': ['example.com', cname], 'addresses': [IP], 'issue': None}}
                result = attribute('example.com', {'h2': response(headers)}, dns, self.network, self.registry)
                self.assertEqual((result['provider'], result['state']), (provider, 'VERIFIED'))
                dns['A']['chain'][1] += '.example.org'
                result = attribute('example.com', {'h2': response(headers)}, dns, self.network, self.registry)
                self.assertEqual(result['state'], 'LIKELY')

    def test_all_service_profiles(self):
        fixtures = {'godaddy_cdn': 'asset.secureservercdn.net',
                    'google_gstatic': 'fonts.gstatic.com', 'jsdelivr': 'cdn.jsdelivr.net'}
        self.assertEqual(set(fixtures), set(self.registry['services']))
        for provider, host in fixtures.items():
            with self.subTest(provider=provider):
                result = attribute(host, {'h2': response({})}, {}, self.network, self.registry)
                self.assertEqual(result['state'], 'UNKNOWN')
                services = result['paths']['h2']['services']
                self.assertEqual([(s['provider'], s['state']) for s in services], [(provider, 'LIKELY')])
                result = attribute(host + '.example.org', {'h2': response({})}, {}, self.network, self.registry)
                self.assertEqual(result['paths']['h2']['services'], [])


if __name__ == '__main__':
    unittest.main()

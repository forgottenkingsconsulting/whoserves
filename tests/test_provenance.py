import unittest

from whoserves.attribution import attribute, load_registry
from whoserves.report import filter_headers


IP = '192.0.2.10'
EMPTY_NETWORK = {'addresses': {}, 'descriptions': {}}


def observe(headers, network=EMPTY_NETWORK, dns=None, host='example.com'):
    response = {'outcome': 'response', 'response_received': True,
                'metrics': {'remote_ip': IP}, 'headers': headers}
    return attribute(host, {'h2': response}, dns or {}, network,
                     load_registry())['paths']['h2']


class TestProvenance(unittest.TestCase):
    def test_operator_profiles_and_dns_boundaries(self):
        for provider, domain, asns in (
            ('meta', 'edge.c10r.facebook.com', [32934]),
            ('yahoo', 'edge.yahoodns.net', [10310, 14779]),
            ('google', 'edge.ghs.googlehosted.com', [15169]),
            ('microsoft', 'edge.azurefd.net', [8075]),
            ('apple', 'edge.aaplimg.com', [714]),
        ):
            for asn in asns:
                with self.subTest(provider=provider, asn=asn):
                    network = {'addresses': {IP: {'origins': [{'asns': [asn]}]}},
                               'descriptions': {}}
                    dns = {'A': {'chain': ['example.com', domain],
                                 'addresses': [IP], 'issue': None}}
                    path = observe({}, network, dns)
                    self.assertEqual((path['provider'], path['state']), (provider, 'VERIFIED'))
                    self.assertEqual(path['candidates'][provider]['families'], ['asn', 'dns'])
                    dns['A']['chain'][1] += '.example.org'
                    path = observe({}, network, dns)
                    self.assertEqual((path['provider'], path['state']), (provider, 'LIKELY'))
                    dns['A']['chain'][1] = domain
                    dns['A']['addresses'] = []
                    self.assertEqual(observe({}, network, dns)['state'], 'LIKELY')

    def test_generic_headers_and_brand_names_are_not_operator_votes(self):
        for host in ('www.facebook.com', 'www.yahoo.com', 'www.google.com',
                     'www.microsoft.com', 'www.apple.com'):
            with self.subTest(host=host):
                dns = {'A': {'chain': [host], 'addresses': [IP], 'issue': None}}
                self.assertEqual(observe({'server': ['ATS', 'nginx', 'Microsoft-IIS']},
                                         dns=dns, host=host)['state'], 'UNKNOWN')
        self.assertEqual(observe({'server': ['not gws']})['state'], 'UNKNOWN')
        self.assertEqual(observe({'server': ['gws']})['provider'], 'google')

    def test_yahoo_multiple_asns_count_once(self):
        network = {'addresses': {IP: {'origins': [{'asns': [10310]}, {'asns': [14779]}]}},
                   'descriptions': {}}
        path = observe({'server': ['ATS']}, network)
        self.assertEqual((path['provider'], path['state']), ('yahoo', 'LIKELY'))
        self.assertEqual(path['candidates']['yahoo']['votes'], 1)

    def test_operator_hint_is_not_provider_evidence(self):
        network = {'addresses': {IP: {'origins': [{'asns': [64496, 64497]}, {'asns': [64496]}]}},
                   'descriptions': {64496: {'description': {'as_name': 'Example Networks'}},
                                    '64497': {'description': None}}}
        path = observe({}, network)
        self.assertEqual((path['state'], path['provider'], path['candidates']), ('UNKNOWN', None, {}))
        self.assertEqual(path['origin_candidates'], [{'asn': 64496, 'as_name': 'Example Networks'},
                                                     {'asn': 64497, 'as_name': None}])
        self.assertEqual(observe({})['origin_candidates'], [])
        # An AS description by itself cannot make a known provider vote.
        network['descriptions'][64496]['description']['as_name'] = 'Google'
        self.assertEqual(observe({}, network)['state'], 'UNKNOWN')

    def test_unregistered_prefixed_headers_do_not_vote_or_leak(self):
        for name in ('x-akamai-private', 'fastly-private', 'x-fastly-private',
                     'x-sucuri-private', 'x-jsd-private'):
            with self.subTest(name=name):
                headers = {name: ['arbitrary value']}
                path = observe(headers)
                self.assertEqual(path['state'], 'UNKNOWN')
                self.assertEqual(path['services'], [])
                self.assertEqual(filter_headers(headers, load_registry()), {})

    def test_arbitrary_prefix_cannot_upgrade_asn_to_verified(self):
        network = {'addresses': {IP: {'origins': [{'asns': [54113]}]}},
                   'descriptions': {}}
        path = observe({'x-fastly-private': ['arbitrary']}, network)
        self.assertEqual((path['provider'], path['state']), ('fastly', 'LIKELY'))

    def test_exact_headers_remain_voting_evidence(self):
        for provider, headers in (
            ('akamai', {'akamai-grn': ['0.example']}),
            ('sucuri', {'x-sucuri-cache': ['HIT'], 'x-sucuri-id': ['14012']}),
            ('fastly', {'x-served-by': ['cache-xyz12345-XYZ']}),
        ):
            with self.subTest(provider=provider):
                path = observe(headers)
                self.assertEqual((path['provider'], path['state']),
                                 (provider, 'LIKELY'))
                self.assertEqual(filter_headers(headers, load_registry()), headers)
        path = observe({'x-jsd-version-type': ['version']}, host='cdn.jsdelivr.net')
        self.assertEqual([(s['provider'], s['state']) for s in path['services']],
                         [('jsdelivr', 'VERIFIED')])

    def test_general_amazon_asn_does_not_upgrade_cloudfront(self):
        network = {'addresses': {IP: {'origins': [{'asns': [16509]}]}},
                   'descriptions': {}}
        dns = {'A': {'chain': ['d1.awsstatic.com'], 'addresses': [IP], 'issue': None}}
        path = observe({'x-cache': ['Hit from cloudfront'],
                        'via': ['1.1 example.cloudfront.net (CloudFront)'],
                        'x-amz-cf-pop': ['XYZ50-P8'], 'x-amz-cf-id': ['test']},
                       network, dns, 'd1.awsstatic.com')
        self.assertEqual((path['provider'], path['state']), ('cloudfront', 'LIKELY'))

    def test_retired_and_weak_header_rules_do_not_vote(self):
        for name, value in (
            ('cf-request-id', 'legacy'),
            ('via', '1.1 fastly'),
            ('x-sucuri-block', 'GEO02'),
            ('server', 'Cloudproxy'),
            ('x-cdn', 'sucuri'),
        ):
            with self.subTest(name=name, value=value):
                self.assertEqual(observe({name: [value]})['state'], 'UNKNOWN')

    def test_retired_headers_cannot_corroborate_known_asn(self):
        for asn, headers, provider in (
            (13335, {'cf-request-id': ['legacy']}, 'cloudflare'),
            (54113, {'via': ['1.1 fastly']}, 'fastly'),
        ):
            with self.subTest(asn=asn):
                network = {'addresses': {IP: {'origins': [{'asns': [asn]}]}},
                           'descriptions': {}}
                path = observe(headers, network)
                self.assertEqual((path['provider'], path['state']), (provider, 'LIKELY'))

    def test_dns_associated_akamai_asn_is_not_voting(self):
        network = {'addresses': {IP: {'origins': [{'asns': [21342]}]}},
                   'descriptions': {}}
        self.assertEqual(observe({}, network)['state'], 'UNKNOWN')
        path = observe({'akamai-grn': ['0.example']}, network)
        self.assertEqual((path['provider'], path['state']), ('akamai', 'LIKELY'))

    def test_supported_headers_remain_after_pruning(self):
        for provider, headers in (
            ('cloudflare', {'cf-ray': ['example-XYZ']}),
            ('fastly', {'x-timer': ['S123.4,VS0,VE1']}),
            ('sucuri', {'server': ['Sucuri/Cloudproxy']}),
        ):
            with self.subTest(provider=provider):
                path = observe(headers)
                self.assertEqual((path['provider'], path['state']), (provider, 'LIKELY'))
        self.assertEqual(filter_headers({'cf-request-id': ['legacy'],
                                         'x-sucuri-block': ['GEO02'],
                                         'x-cdn': ['sucuri']}, load_registry()), {})
        self.assertEqual(filter_headers({'via': ['1.1 fastly'],
                                         'server': ['Cloudproxy']}, load_registry()),
                         {'via': ['1.1 fastly'], 'server': ['Cloudproxy']})

# Provider signatures

The bundled [`providers.json`](../whoserves/providers.json) is the authoritative list of implemented rules. It is versioned with the application; the canonical registry fingerprint is included in investigation JSON. This page describes the initial registry and its evidence basis, not a definitive list of all provider infrastructure.

## Delivery networks

Domain suffixes below must be linked to the connected address. Header names, tokens and regular expressions are voting evidence within the same header family. AS names and reverse-DNS hints do not vote. See [Attribution](attribution.md).

| Network | DNS suffixes | Numeric origin ASNs | HTTP signatures |
|---|---|---|---|
| Akamai | edgekey.net, edgesuite.net, akamaiedge.net, akamai.net, akamaihd.net | 12222, 16625, 20940, 34164, 35994 | akamai-cache-status, akamai-grn, Server token akamaighost |
| Cloudflare | cloudflare.net, cdn.cloudflare.net | 13335 | cf-cache-status, cf-mitigated, cf-ray, Server token cloudflare |
| Amazon CloudFront | cloudfront.net | None | x-amz-cf-id, x-amz-cf-pop, Server token cloudfront, Via tokens cloudfront.net or (cloudfront), X-Cache token from cloudfront |
| Fastly | fastly.net, fastlylb.net, map.fastly.net, sni.global.fastly.net, shared.global.fastly.net, global.ssl.fastly.net, edgecompute.app | 54113 | Value-aware x-served-by and x-timer regular expressions |
| Sucuri CDN / WAF | sucuri.net | None | x-sucuri-cache, x-sucuri-id, Server token sucuri |
| Meta | c10r.facebook.com | 32934 | None |
| Yahoo | yahoodns.net | 10310, 14779 | None |
| Google | ghs.googlehosted.com | 15169 | Exact Server value gws |
| Microsoft | azurefd.net | 8075 | None |
| Apple | aaplimg.com | 714 | None |

Network attribution identifies the delivery network serving an observed HTTP response. It does not necessarily identify a specific CDN product or service. Ordinary website brand names are not voting DNS signatures, and an organization's website may be served by a third-party delivery network.

## Evidence basis and limitations

The following references were used during initial registry review. Documentation confirms particular uses, not perpetual or exclusive signatures. Some domain and ASN associations are historical or routing-registry corroboration rather than provider guarantees.

- **Akamai:** [edge hostname configuration](https://techdocs.akamai.com/terraform/docs/pm-rc-edge-hostname), [enhanced debug headers](https://techdocs.akamai.com/property-mgr/docs/enhanced-debug), [shared domains](https://www.akamai.com/blog/developers/adding-akamai-shared-domains-to-the-public-suffix-list), and [AS-AKAMAI routing object](https://www.radb.net/query/?keywords=AS-AKAMAI). AS20940 and edgekey.net were observed with Akamai-GRN in live tests. Other numeric ASNs are routing-registry associations, not independently established HTTP-delivery-exclusive networks. Historical media/infrastructure suffixes are broad affiliation signals.
- **Cloudflare:** [HTTP headers](https://developers.cloudflare.com/fundamentals/reference/http-headers/), [cache responses](https://developers.cloudflare.com/cache/concepts/cache-responses/), [challenge detection](https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/), [partial CNAME setup](https://developers.cloudflare.com/dns/zone-setups/partial-setup/), and [prefix documentation](https://developers.cloudflare.com/api/addressing/prefixes/methods/list/). AS13335 and specific headers were observed together. Customer-origin ASNs are possible; lack of AS13335 does not exclude Cloudflare.
- **CloudFront:** [developer guide](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/), [custom origin response behavior](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/RequestAndResponseBehaviorCustomOrigin.html), and [functions tutorial](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/functions-tutorial.html). Live CloudFront header and PTR observations with direct address records yielded LIKELY, not VERIFIED. General Amazon ASN membership is not a CloudFront-specific vote. The registry does not maintain a CloudFront prefix database.
- **Fastly:** [traffic routing](https://www.fastly.com/documentation/guides/concepts/routing-traffic-to-fastly/), [X-Served-By](https://www.fastly.com/documentation/reference/http/http-headers/X-Served-By/), [X-Timer](https://www.fastly.com/documentation/reference/http/http-headers/X-Timer/), and [IP ranges](https://quic.fastly.com/documentation/guides/getting-started/concepts/fastly-ip-address-ranges/). Fastly's documented domains, AS54113 and matching headers were observed together. The fastlylb.net association also draws on public suffix records and provider documentation hosting. The bounded full-match expressions in the registry are local heuristics, not official header grammars; unusual or changed formats may not match. Generic X-Served-By, X-Cache or Varnish tokens do not identify Fastly by themselves.
- **Sucuri:** [CDN documentation](https://docs.sucuri.net/website-firewall/sucuri-cdn/) and [cache/ID headers](https://docs.sucuri.net/website-firewall/troubleshooting/investigating-cache-headers/). The Sucuri domain, exact headers and Server: Sucuri/Cloudproxy were observed together. AS30148 was observed but remains non-voting; network affiliation alone does not establish service scope.

- **Meta:** [PeeringDB AS32934](https://www.peeringdb.com/asn/32934) and [observed infrastructure DNS](https://internetdata.io/m.facebook.com). The c10r suffix is a narrow observed association, not an official exhaustive domain list.
- **Yahoo:** [PeeringDB AS10310](https://www.peeringdb.com/asn/10310), [AS14779 routing data](https://bgp.he.net/AS14779) and [DNS association](https://www.netify.ai/resources/domains/yahoodns.net). Generic ATS software is not a Yahoo signature. Both ASNs together still contribute just one family.
- **Google:** [PeeringDB AS15169](https://www.peeringdb.com/net/433), [documented CNAME](https://knowledge.workspace.google.com/admin/support/troubleshooting/cname-record-values) and [historical public HTTP observation](https://urlscan.io/result/0308cbfd-6b6b-4f0c-85b6-0941fa6fb5f7/). Exact gws is an observed heuristic, not a guaranteed or authenticated header. The Google profile does not establish Google Cloud CDN or GStatic product use.
- **Microsoft:** [global network AS8075](https://learn.microsoft.com/en-us/azure/internet-peering/overview-peering-service) and [documented Front Door CNAME](https://learn.microsoft.com/en-us/azure/frontdoor/front-door-custom-domain). Generic IIS and Azure hosting alone are not proof of a particular CDN service.
- **Apple:** [PeeringDB AS714](https://www.peeringdb.com/net?asn=714), [observed DNS association](https://who.is/dns/apple.com) and [routing corroboration](https://bgp.he.net/dns/usnyc3-ntp-001.aaplimg.com). The aaplimg suffix is an observed association, not an exhaustive list or proof of Apple Edge Cache.

Network profiles have synthetic regression coverage and supporting live observations from development testing. These observations are representative, not exhaustive validation of every signature or delivery configuration. The rules are intentionally non-exhaustive and are not provider ground truth.

## Service identities

| Service | Domain signals | Header signals | Evidence notes |
|---|---|---|---|
| GoDaddy CDN | secureservercdn.net | None | [GoDaddy documentation](https://help-center.dc-aws.godaddy.com/help/cdn-image-indexing-and-yoast-seo-32176); root probe failed TLS validation, so positive live HTTP validation is outstanding. |
| Google GStatic | gstatic.com | None | [Google documentation](https://developers.google.com/maps/documentation/javascript/content-security-policy); Earlier live GStatic responses identified the service independently of network attribution. Google ASN ownership is not proof of GStatic. |
| jsDelivr | jsdelivr.net, jsdelivr.com, esm.run | x-jsd-version, x-jsd-version-type | [Service docs](https://www.jsdelivr.com/documentation), [network](https://www.jsdelivr.com/network), [ESM](https://www.jsdelivr.com/esm), [community header observations](https://github.com/jsdelivr/jsdelivr/issues/18679). Header names are observed signals, not a stable official contract. Live observations include both Fastly and Cloudflare delivery. |

## Signature maintenance

Prefer established provider-controlled delivery domains, numeric ASN associations and specific documented headers. Avoid individual addresses, POP identifiers, software versions and arbitrary header prefixes. Internal naming and header formats can evolve, so prefer conservative matching with graceful confidence degradation. Removed or hidden signatures mean missing evidence, not evidence against a provider. Review rules when a reproducible change is observed or during release preparation. Validate both positive and negative cases before accepting new rules, and document evidence sources and limitations. Registry updates ship with application releases; there is no automatic signature download.

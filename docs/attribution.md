# Attribution model

WhoServes evaluates each usable HTTP response independently, using the actual connected IP address. It does not infer provider identity from a hostname alone or combine evidence from unrelated connections.

## Evidence families

| Family | Voting evidence |
|---|---|
| DNS | Matching registered domain suffix in the DNS chain linked to the connected IP |
| Headers | Registered header names or matching header values/regular expressions |
| ASN | Registered numeric origin ASN for the connected IP |

Multiple matches within one family count as one vote. PTR names and AS descriptions are non-voting hints. DNS observations that cannot be linked to the connected address do not vote. Routing-origin data is obtained through Team Cymru DNS lookups and can be missing, stale or ambiguous. AS affiliation alone does not establish the delivered product.

## Confidence states

| State | Meaning |
|---|---|
| VERIFIED | One provider has at least two corroborating families, after secondary-signal handling |
| LIKELY | One provider has one family, or aggregate observations include lower-confidence agreement |
| UNKNOWN | A usable response exists but no registered voting evidence identifies the network |
| CONFLICT | Competing provider evidence remains unresolved |
| MULTIPLE | Usable responses identify different providers without a conflict within an individual response |
| PARTIAL | A provider is identified on some usable responses and others remain UNKNOWN |
| NOT_OBSERVED | No usable response was collected (or a particular probe was skipped or failed) |

Aggregate VERIFIED requires all usable initial HTTP responses to be VERIFIED for the same provider. Failed and skipped probes remain visible and are not counted as observed responses; use qualification requirements to require specific protocols to succeed.

When multiple providers match, if exactly one has DNS or ASN evidence and that provider has at least two corroborating families (DNS + ASN, DNS + headers, ASN + headers, or all three), other header-only candidates are preserved as secondary signals. A single direct family is not enough to dismiss competing headers, and competing DNS or ASN evidence is never demoted by this header-only rule.

A separate ordered-chain rule can resolve multiple DNS matches. The chain must be linked to the actual connected address, with no mapping issue. The terminal name (the owner of its address record) must match exactly one network profile, and every observed origin ASN must match that same profile. It must have both DNS and ASN votes. Competing candidates must each have only DNS evidence from earlier names, or only header evidence. They are retained with their original evidence as secondary candidates. An unrecognized or ambiguous terminal name, missing or competing origin ASNs (including unregistered origins), or any competing multi-family candidate prevents this exception. Otherwise unresolved competing candidates remain CONFLICT. DNS alias order is not a physical HTTP delivery path. Secondary signals do not establish additional delivery hops.

Service identities are reported independently using service domains and headers. They can coexist with a known or unknown delivery network. For example, jsDelivr may be served by Fastly or Cloudflare at different vantage points or times. A service VERIFIED state requires two service evidence families; domain-only recognition is LIKELY.

## Reading the decision in the output

Each usable initial HTTP response and followed redirect response shows the DNS, ASN and HTTP header match status and family count for every matching candidate, including secondary candidates, followed by the actual decision reason. `MATCH` is a vote; `NO MATCH` is no registered signature match for that candidate (including profiles lacking a rule); `UNAVAILABLE` indicates no linked DNS chain or usable origin ASN. HTTP headers are evaluated for usable responses, even when none match. Neither non-match nor unavailability proves that a provider is absent. The aggregate reason is shown separately and never pools evidence across responses. See the [README decision matrices](../README.md#attribution-decision-matrix) for every single-provider combination and the competing-provider rules. Raw observed values and matched signatures remain in the evidence sections. PTR and ASN descriptions are non-voting context.

Verbose `DNS ATTRIBUTION` explains the DNS vote for each initial HTTP response. A successful lookup can provide addresses without exposing any registered DNS signature. A CNAME is not required: a directly queried provider hostname can also match if its address mapping is linked to the connected IP. A missing, failed or unlinked lookup is `UNAVAILABLE`, not proof of a non-match. The section reports existing observations only; it does not infer zone boundaries, alias flattening or authoritative DNS ownership.

For example, a website's zone apex may return A and AAAA records without exposing a provider-identifying DNS name, while its `www` hostname may expose a CNAME matching a registered delivery network signature. If both responses have matching ASN and HTTP header evidence for the same network, both can be VERIFIED, with 2/3 family matches for the apex and 3/3 for the `www` hostname when its DNS evidence is linked to the connected IP. A redirect between the hostnames does not contribute evidence to the original response. This is an illustrative example, not a guaranteed result.

## Unclassified networks and operator leads

A provider need not be registered for the measurement to be useful. Each usable response has associated observed origin ASN candidates and available AS descriptions. Responses with UNKNOWN attribution display these as routing leads in the text output, including separately attributed redirect hops. A single described origin can suggest a likely origin operator; multiple origins are retained rather than ranked by arbitrary rules. This does not change the attribution state, add votes, imply IP ownership or identify a specific CDN product. No ASN evidence means no operator lead is fabricated. DNS, PTR and selected HTTP headers remain available for manual investigation. No additional network requests are made to derive these leads. See [Automation](automation.md) for JSON fields.

## Scope and durability

VERIFIED means corroboration according to the bundled registry, not authenticated provider identity. Evidence can be correlated, forged, forwarded, hidden or changed; a CDN can use customer-owned ASNs, multiple networks or private delivery configurations. Missing signatures are not proof that a provider is absent. Prefer lower confidence over a speculative identification. See [Provider signatures](providers.md) for the specific rules and limitations.

Failed transfers (including followed redirect hops) can retain curl-reported peer IPs and their PTR/routing context. Failed-only peers are explicitly labeled as diagnostic context in the NETWORK section. They remain NOT_OBSERVED with no provider votes, origin candidates or evidence-matrix rows. A peer shared with a usable response can support that usable response only. DNS-only addresses may be enriched as separately labeled diagnostic context, but are not substituted for a missing curl peer and never establish attribution for that failed transfer.

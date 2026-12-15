# WhoServes

**Internet endpoint diagnostics and delivery-network attribution for Linux.**

WhoServes helps network, CDN and SRE engineers investigate which delivery network is serving an HTTP endpoint, how the connection behaves, and what evidence supports that conclusion.

It combines DNS, ASN and HTTP header evidence with protocol negotiation and connection timing measurements. Results describe the observed endpoint from the measurement vantage point, not the entire infrastructure behind a website.

## Quick start

Requirements: Linux, Python 3.12 or later, curl 8.4.0 or later, and `dig`. HTTP/2 and HTTP/3 require a curl build that supports them. WhoServes has no third-party Python runtime dependencies.

Install from the local release wheel using pipx:

```bash
pipx install ./whoserves-0.1.0-py3-none-any.whl
whoserves --doctor
whoserves www.example.com
```

See [Installation](docs/installation.md) for an isolated virtual environment alternative and native dependency guidance. Obtain the wheel and its checksum from the project release artifacts. These commands install a local file; no PyPI publication is assumed.

## What it measures

- HTTP/1.1, HTTP/2 and HTTP/3, including requested versus negotiated protocol, HTTP status, connection/TLS timings and time to first byte.
- DNS A/AAAA and linked DNS names, connected IP addresses, routing origin ASNs and prefixes, and reverse DNS when available.
- Delivery-network attribution and separately reported service identities, with evidence and confidence states.
- HTTP/3 advertisements, cache-related headers, access restrictions and redirect responses.
- Explicit protocol, HTTP status and provider qualification, with JSON reports and process exit codes for automation.

WhoServes uses bounded GET requests (up to 64 KiB of response-body data per request). It does not perform full-page performance benchmarking or execute page scripts.

## Output modes

- Standard text: attribution, matching evidence families, delivery network, usable HTTP response count and supporting observations.
- Verbose text (`-v`, `--verbose`): expanded diagnostic evidence, observed values, matching signatures and decision explanations. The `DNS ATTRIBUTION` section explains address counts, lookup status, CNAME chains and DNS votes for initial HTTP responses, including non-matching and unavailable evidence.
- JSON (`--json`): structured observations, attribution, evidence matrices and qualification results for automation. Use the documented fields rather than parsing text output; the JSON keys `attribution.paths` and `attribution.observed_paths` retain their existing names for compatibility. See [Automation](docs/automation.md).

Successful DNS resolution does not necessarily establish a DNS family match. A DNS signature must match a registered domain linked to the connected IP address. See [Attribution](docs/attribution.md) for the explanation and an illustrative example.

## How attribution works

WhoServes answers a practical question: **which delivery network is serving this endpoint, and what evidence supports that conclusion?**

### What is collected?

| Evidence family | What WhoServes collects | What it tells us |
|---|---|---|
| DNS | DNS records and CNAME chains linked to the connected IP address | Whether the endpoint's DNS chain matches a known provider's domains |
| ASN | Numeric BGP origin ASN and network prefix for the connected IP address | Which autonomous system originates the network prefix |
| HTTP headers | Provider-specific response header names and values | Which delivery or caching providers may have handled the response |

Each family contributes at most one vote per provider, regardless of how many signatures match. Reverse DNS and ASN descriptions provide context but do not vote. DNS evidence must be linked to the actual connected address; the numeric origin ASN is compared with the provider registry.

### How is a provider identified?

- **VERIFIED:** At least two distinct evidence families agree on one provider, with no unresolved competing provider evidence.
- **LIKELY:** Only one evidence family identifies a provider, with no competing provider evidence on that connection.
- **CONFLICT:** Competing evidence cannot be resolved under the attribution rules.
- **UNKNOWN:** A usable HTTP response was received, but no registered voting evidence identifies the provider.

If exactly one provider has DNS or ASN evidence and at least two agreeing families, competing header-only matches are retained as secondary provider signals. A header may have been inherited, forwarded or cached; it does not by itself establish another delivery hop. Competing DNS or ASN evidence is never demoted by this header-only rule.

DNS aliases also have an order. If the final DNS name that resolves to the connected address uniquely matches a provider, and every observed origin ASN matches that same provider, earlier DNS-only matches and other header-only matches may be retained as secondary signals. A customer or another delivery network can delegate DNS resolution to the actual serving network. This does not prove a physical delivery path. If the terminal name is unrecognized or ambiguous, origin ASNs disagree or are unrecognized, or a competing provider has more than one evidence family, the ordered-chain exception cannot resolve the conflict.

### Attribution decision matrix

These matrices are the authoritative attribution policy. Regression tests read the actual table rows and compare them with the attribution engine and evidence output. Changes to attribution policy must update the matrices, tests and implementation together.

For a usable HTTP response with no unresolved competing provider evidence, the matrix covers every combination of the three evidence families.

| DNS match | ASN match | HTTP header match | Families | Attribution |
|:---:|:---:|:---:|:---:|---|
| — | — | — | 0/3 | UNKNOWN |
| ✓ | — | — | 1/3 | LIKELY |
| — | ✓ | — | 1/3 | LIKELY |
| — | — | ✓ | 1/3 | LIKELY |
| ✓ | ✓ | — | 2/3 | VERIFIED |
| ✓ | — | ✓ | 2/3 | VERIFIED |
| — | ✓ | ✓ | 2/3 | VERIFIED |
| ✓ | ✓ | ✓ | 3/3 | VERIFIED |

A check mark means a qualifying registered signature matched. A dash means no qualifying match, not necessarily a failed collection.

Both concise and verbose output show these same three columns for each matching provider, including secondary candidates, and the actual decision rule. `MATCH` means the family voted; `NO MATCH` means it did not match a registered signature for that candidate (a profile may have no rule for that family); `UNAVAILABLE` means there was no linked DNS chain or usable origin ASN to evaluate. A non-match is not proof of absence. Reverse DNS and AS descriptions remain context, not votes. When no provider matches, the row summarizes the lack of registered matches. For example, an ASN-only result reads:

```text
Provider: DNS=NO MATCH | ASN=MATCH | HTTP headers=NO MATCH | 1/3
LIKELY: one family matches; one more matching family is needed for VERIFIED, with no unresolved conflict.
```

#### Competing providers

Evaluate these rules in order for each observed connection: if there are multiple candidates, first apply the header-only exception described above; if it does not resolve the conflict, apply the ordered-chain exception. If neither resolves it, the result is CONFLICT, regardless of the vote counts. If there is one remaining candidate, use the single-provider matrix; if there are none, use UNKNOWN. With no usable response, use NOT_OBSERVED instead. The following representative competing-provider cases apply to a single usable HTTP response. A and B represent different registered delivery networks; none means no matching voting evidence. All cases are covered by the synthetic attribution regression suite (where the provider registry supports the relevant evidence families).

| Provider A evidence | Provider B evidence | Result |
|---|---|---|
| DNS | None | A LIKELY |
| ASN | None | A LIKELY |
| Headers | None | A LIKELY |
| DNS + ASN | None | A VERIFIED |
| DNS + headers | None | A VERIFIED |
| ASN + headers | None | A VERIFIED |
| All three | None | A VERIFIED |
| DNS + ASN | Headers | A VERIFIED; B secondary |
| DNS + headers | Headers | A VERIFIED; B secondary |
| ASN + headers | Headers | A VERIFIED; B secondary |
| All three | Headers | A VERIFIED; B secondary |
| DNS | Headers | CONFLICT |
| DNS | ASN | CONFLICT |
| Terminal DNS + ASN | Earlier DNS only | A VERIFIED; B secondary |
| Terminal DNS + ASN | Earlier DNS + headers | CONFLICT |
| Earlier DNS + ASN | Terminal DNS | CONFLICT |
| Terminal DNS | Earlier DNS | CONFLICT |
| Terminal DNS + ASN | Competing ASN | CONFLICT |
| DNS + ASN | DNS (no qualifying terminal corroboration) | CONFLICT |
| Headers | Headers | CONFLICT |
| None | None | UNKNOWN |

The same rules apply to any number of matching providers, not just two. Evidence is evaluated separately for each HTTP connection, not pooled across protocols or redirect destinations. An overall VERIFIED result requires every usable initial HTTP response to be attributed with VERIFIED confidence for the same provider. The `HTTP responses` summary counts usable initial responses out of selected HTTP protocols, including usable redirect and HTTP error-status responses; it does not count distinct IPs, routing paths or followed redirect hops. Failed or skipped probes are not counted as observed responses; the report shows their status separately. The `Family matches` summary shows the matching evidence families or their per-response count range without pooling votes; see [usage](docs/usage.md#interpretation) for mixed and unclassified results. Overall results can also be PARTIAL (known and unknown usable responses), MULTIPLE (different identified providers without a conflict within any individual response), or NOT_OBSERVED (no usable response).

The bundled [provider registry](whoserves/providers.json) defines the recognized delivery networks and separately reported service identities. Network attribution does not necessarily identify a specific CDN product or service. Not every network profile has signatures in all three evidence families. Use `whoserves --list-providers` to list recognized provider keys and see [Provider signatures](docs/providers.md) for their evidence basis and limitations.

### When a network is not recognized

UNKNOWN does not mean the investigation failed. WhoServes still reports the connected addresses, DNS records, BGP origin ASNs and available AS descriptions, reverse DNS, HTTP status, selected response headers and timing data. If a usable response with UNKNOWN attribution has a routing origin, the report highlights it as an operator lead. A single described origin is shown as a likely origin operator; multiple or undescribed origins are shown as possibilities rather than arbitrarily choosing one. These leads are routing evidence, not formal LIKELY or VERIFIED delivery-network attribution. They do not count as provider votes or satisfy an expected-provider requirement. Use `--verbose` for additional evidence or `--json` for automation. Header values are filtered by default, independently of attribution success. JSON includes the observed header-name inventory, omitted/protected value names and structured evidence matrices for each initial HTTP probe and followed redirect hop. Use `--json --include-header-values` to export additional captured values for independent analysis; known sensitive header names remain protected. For authorized debugging only, `--json --include-sensitive-header-values` explicitly exports all captured values from usable responses, including cookies, authentication headers and raw redirect locations, and implies the additional-values option. A warning goes to stderr; protect the JSON output. Review reports before sharing: arbitrary values can still contain sensitive data. WhoServes provides evidence even when it cannot identify a provider; external enrichment is operator-controlled and does not change its attribution decision.

When no usable HTTP response is observed, WhoServes still enriches valid peer IPs reported by curl, including failed TLS connections. The NETWORK section labels failed-only peer data as diagnostic context; it does not establish provider attribution or turn a failure into a successful qualification. No peer is inferred from DNS alone. If an attempted hostname has failed transfers and no reported peer, its valid linked A/AAAA addresses may be enriched separately as DNS-resolved diagnostic context, not attribution evidence. Actual usable peers and failed peers take priority over these addresses within the shared lookup budget. Some curl versions or failure modes do not report a peer. Usable response peers take priority under existing enrichment limits. Partial HTTP transfers retain diagnostic status, negotiated protocol, available timing and body/header observations without becoming usable responses. If curl returns a damaged capture, independently valid fields are retained and capture defects are reported; malformed captures are never usable responses. Text output explains unavailable DNS and routing evidence, retries and skipped enrichment; followed redirects retain their own DNS context.

Initial HTTP probes are prioritized before independent DNS and optional redirect chains. Under a constrained deadline, supported probes share time, with a small forward-DNS reserve for hostnames; effective request timeouts can be reduced and reported. The overall deadline is not extended, and later evidence may remain unavailable. See [Usage](docs/usage.md).

DNS collection is bounded: a two-second initial dig attempt and one conditional three-second retry for timeout/no reply or SERVFAIL, within the investigation deadline. Successful and valid negative answers are not retried. JSON preserves the attempt history and final result for forward DNS, PTR and ASN lookups; missing evidence remains explicit. See [Automation](docs/automation.md).

VERIFIED means evidence corroboration under the bundled rules, not cryptographic authentication of provider identity or proof of the site's complete delivery architecture. Results describe the observed endpoint from the measurement vantage point. Signatures may change, and evidence can be missing or misleading.

See [Attribution](docs/attribution.md) for the full methodology and [Provider signatures](docs/providers.md) for the rules and maintenance policy.

## Diagnostic completeness matrix

A failed investigation must remain informative. This table specifies minimum diagnostic evidence for representative failure and degraded-observation scenarios, when that evidence has been safely collected. Both concise and verbose text reports must explain the retained evidence or its absence; JSON preserves structured observations and provenance. These are acceptance cases, not a promise that every network failure yields every measurement. The attribution matrices above remain authoritative for provider identification.

The expected aggregate state and exit code below assume no additional operator qualification requirements, except explicitly requested redirect following, and no other usable responses unless stated. The test suite reads this table and exercises the collection/reporting pipeline for each row; the lower-level regression tests enforce detailed parsing, lookup limits, privacy, deadlines and protocol scheduling.

| Diagnostic scenario | Minimum text evidence (when available) | Aggregate attribution | Exit code |
|---|---|---|---|
| TLS rejection with peer | certificate verification failed; TLS verify result; Failed connection context only; AS13335; PTR: peer.example. | NOT_OBSERVED | 20 |
| Connection failure without peer | connection failed; No connected IP available; DNS-resolved context only; AS13335; PTR: peer.example. | NOT_OBSERVED | 20 |
| Name does not exist | host resolution failed; NXDOMAIN; No connected IP available | NOT_OBSERVED | 20 |
| DNS retry exhausted | DNS query timed out; 2 attempts; No connected IP available | NOT_OBSERVED | 20 |
| DNS retry recovered | retry recovered; HTTP=200 | UNKNOWN | 0 |
| Partial HTTP transfer | Partial HTTP evidence: status 200; Negotiated: HTTP/1.1; TTFB:; Body bytes received: 4; x-cache: HIT; not attribution evidence | NOT_OBSERVED | 20 |
| Damaged capture | Capture defects; invalid_metric:time_total; Partial HTTP evidence: status 302; TTFB:; not attribution evidence | NOT_OBSERVED | 20 |
| Origin lookup unavailable | Origin lookup: SERVFAIL; No usable origin records; PTR: peer.example. | UNKNOWN | 0 |
| Origin lookup disabled | Origin lookup disabled (--no-asn); PTR: peer.example. | UNKNOWN | 0 |
| Non-public peer | enrichment skipped: not a public unicast address | UNKNOWN | 0 |
| Enrichment limit reached | enrichment skipped: IP lookup limit reached | UNKNOWN | 0 |
| Failed followed redirect | Redirect (H1): error; Hop DNS:; SERVFAIL; diagnostic context only | UNKNOWN | 10 |
| Unsupported local protocol | local curl lacks protocol support | NOT_OBSERVED | 10 |
| Measurement budget exhausted | insufficient measurement budget remaining; investigation deadline reached | NOT_OBSERVED | 10 |
| Mixed failed and usable probes | certificate verification failed; HTTP=200; only usable responses qualify for attribution | UNKNOWN | 0 |

The AS number and hostname in the first two rows are synthetic test fixture evidence, not required values for real targets. Failed and skipped probes must have no attribution candidates, origin candidates or voting matrix rows. Diagnostic enrichment cannot turn an unsuccessful investigation into success. Failed or malformed captures cannot trigger redirect follow-up or broaden header export, even with sensitive-value opt-in. Missing evidence, including data discarded by resource guards, must not be fabricated. Initial probes retain priority under the shared deadline; later operations remain best-effort.

## Examples

```bash
# Inspect the evidence supporting the result
whoserves www.example.com --verbose

# Measure one protocol using IPv4
whoserves --ipv4 --protocols h2 www.example.com

# Require actual HTTP/3 negotiation and a successful HTTP response
whoserves --protocols h3 --require-h3 --require-status 200 www.example.com

# Qualify an expected delivery network for an authorized endpoint
whoserves --list-providers
read -r -p "Endpoint: " target
read -r -p "Expected provider key: " provider
whoserves --protocols h2 --require-protocol h2 \
  --expected-provider "$provider" --require-status 200 "$target"

# Machine-readable output
whoserves --json www.example.com
```

The examples use reserved example names or an operator-supplied endpoint. Substitute your own authorized target; protocol support, status and delivery network may vary. An expected-provider check does not force the attribution result.

## Test data and network independence

The application does not use fixed operational IP addresses. Targets and optional resolver addresses are operator-supplied; DNS answers and connected addresses are collected at runtime. Provider attribution signatures are maintained in the versioned registry, not in IP address lists.

Regression fixtures are synthetic. Fixed addresses in tests are restricted to standards-defined ranges: IPv4/IPv6 documentation networks (RFC 5737 and RFC 3849) for parsing and attribution, IPv4 private space (RFC 1918) for non-public lookup suppression, IPv6 link-local space (RFC 4291) for scope rejection, and IPv4/IPv6 loopback for local HTTP/TLS tests. Malformed and legacy numeric loopback spellings are retained to test input rejection. No external network requests are needed by the regression suite. Tests that simulate public address enrichment mock DNS and the global-address classification explicitly, since documentation ranges are not globally routable. The production classifier is not changed; separate tests exercise actual non-public classification.

## Documentation

- [Installation and removal](docs/installation.md)
- [Command-line usage](docs/usage.md)
- [Attribution model](docs/attribution.md)
- [Provider signatures and maintenance](docs/providers.md)
- [JSON reports and automation](docs/automation.md)
- [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

[Apache License 2.0](LICENSE).

Developed under the [Forgotten Kings Consulting](https://www.forgottenkings.net/) brand.

*Engineering first. Evidence always.*

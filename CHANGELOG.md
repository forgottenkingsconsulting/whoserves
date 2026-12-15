# Changelog

## 0.1.0

Initial Linux release of WhoServes.

### Endpoint measurements

- Bounded HTTP/1.1, HTTP/2 and HTTP/3 GET requests, requested and negotiated protocols, status codes, timing milestones, body-byte counts, cache indicators and HTTP/3 advertisements. HTTP/2 and HTTP/3 depend on local curl capabilities.
- IPv4/IPv6 selection, forward DNS and linked CNAME chains, connected addresses, routing-origin ASNs and prefixes, AS descriptions and reverse DNS.
- Optional bounded redirect investigation with separate evidence for each hop; cross-origin follow-up requires explicit opt-in.

### Evidence and attribution

- Conservative delivery-network attribution using DNS, ASN and HTTP header evidence, per-response decision matrices, aggregate outcomes, secondary signals and separate service identities. The text summary reports usable HTTP responses and matching evidence families without pooling evidence across responses.
- Verbose DNS attribution explains mapped address counts, lookup outcomes, observed CNAME chains and per-response DNS votes without additional queries or changes to attribution policy.
- Versioned registry of network profiles and service identities. Responses with UNKNOWN attribution can report routing-origin leads without claiming provider attribution.
- Failed transfers retain valid peer, timing, TLS and partial HTTP diagnostics; DNS-only public address context is explicitly distinguished from observed peers. Neither becomes attribution evidence for an unusable transfer.
- Missing or malformed capture fields are identified while independently valid observations are retained. Damaged captures remain unusable and cannot initiate redirect follow-up.
- Initial protocol probes share the bounded measurement budget before independent forward DNS, optional redirects and network enrichment. Conditional DNS retries expose attempt history and outcome.

### Automation and safety

- Explicit protocol, HTTP status and expected-provider qualification, machine-readable exit codes and JSON schema version 1 with evidence matrices and provenance.
- Filtered response headers by default; explicit JSON export options for additional values and known sensitive values, with a warning for sensitive export.
- Mandatory TLS verification, bounded subprocesses and lookup limits, no automatic HTTP downgrade, and no application telemetry service.
- Native Linux CLI, Python 3.12 or later, curl 8.4 or later and dig; no third-party Python runtime dependencies. Pure-Python wheel and Apache-2.0 license.

### Validation

- Development and release-candidate testing on Linux x86-64 and ARM64, with Python 3.12 and 3.13, IPv4 and IPv6, HTTP/1.1, HTTP/2 and HTTP/3, and failed-connection diagnostics.
- Regression coverage includes executable README attribution and diagnostic matrices. Development CI passed on GitHub-hosted Ubuntu 24.04 with Python 3.12 and 3.13.
- Development installation, upgrade and removal were exercised using venv/pip, with installation and upgrade also tested using pipx. Release-candidate wheel installation and removal were exercised on ARM64.

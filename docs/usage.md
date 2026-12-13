# Command-line usage

```bash
whoserves --help
whoserves --list-providers
whoserves --doctor
whoserves www.example.com
```

Supply a hostname, IP literal or HTTP(S) URL. A bare hostname defaults to HTTPS; URL credentials are rejected. IPv6 URL literals must be bracketed. Each selected protocol is measured separately. HTTP/2 may fall back; HTTP/3 uses curl's strict HTTP/3-only mode. An HTTP error status can still establish that a protocol was negotiated.

| Option | Meaning |
|---|---|
| `--verbose`, `-v` | Expanded timing, DNS, network and evidence detail |
| `--json` | Machine-readable investigation report; mutually exclusive with verbose |
| `--include-header-values` | Export additional captured response header values; requires investigation `--json`; review for sensitive data |
| `--include-sensitive-header-values` | Export all captured response header values from usable responses, including sensitive values; implies `--include-header-values`, requires investigation `--json`, warns on stderr; protect output |
| `--doctor` | Check curl build/capabilities and dig availability |
| `--list-providers` | List recognized provider keys |
| `--curl PATH` | Select a trusted curl executable |
| `--protocols h1,h2,h3` | Comma-separated selection; default all three |
| `--ipv4`, `--ipv6` | Restrict HTTP connections to one address family; DNS reporting may still include both |
| `--resolver IP` | Custom DNS resolver; requires a curl build with c-ares support |
| `--no-asn` | Disable routing-origin ASN lookup; DNS and PTR collection still operate |
| `--connect-timeout N` | Connection timeout, default 5 seconds |
| `--max-time N` | Per-request curl timeout, default 15 seconds |
| `--deadline N` | Investigation budget, default 60 seconds (1–300); excludes initial capability check and final reporting |
| `--require-protocol h2` | Require a selected protocol to actually negotiate; repeatable |
| `--require-h3` | Shorthand for requiring HTTP/3 |
| `--require-status 200` | Require an allowed HTTP status across selected paths; repeat to allow several statuses |
| `--expected-provider KEY` | Require verified network or service identity (`--expected-cdn` is an alias) |
| `--follow-redirects` | Follow up to five redirects per selected protocol |
| `--allow-cross-origin` | Opt in to cross-origin redirects; requires `--follow-redirects` |
| `--version` | Display application version |

Timeouts are integer seconds and must satisfy `1 <= connect-timeout <= max-time <= 60`. Required protocols must be selected. HTTP status requirements accept values 200–599.

DNS collection uses one two-second dig attempt per query, with one conditional three-second retry only for no reply, command timeout or SERVFAIL. Valid negative answers, refusal, invalid output and execution errors are not retried. Each invocation is constrained by the overall investigation deadline; JSON reports attempt history and the final outcome. This applies to forward DNS, PTR and ASN enrichment, not curl's internal DNS resolution.

## Interpretation

Timings are cumulative milestones from curl request start, not additive phase durations. TLS timings are not applicable to cleartext HTTP. Time to first byte is a single endpoint observation, not a page-load or throughput benchmark. A local protocol skip is not evidence that the remote server lacks support. Alt-Svc advertisement is not proof of successful HTTP/3 negotiation.

`body_limited` is an intentional bounded response with usable headers and confirmed limit evidence. Curl exit 63 may be expected in this case. If an advertised content length exceeds the cap, curl may stop before downloading any body. Otherwise it may receive up to 65,536 body bytes. These counts exclude transport overhead and are not wire-traffic measurements. Redirects can increase the total because each request has its own cap.

Redirects are reported but not followed by default. Following allows same-origin redirects and normal same-host HTTP-to-HTTPS upgrades; cross-origin destinations require explicit opt-in. HTTPS-to-HTTP downgrades, invalid destinations, loops and excessive redirect chains are blocked or reported. Attribution for the original response remains separate from redirect-hop attribution.

Only investigate endpoints you are authorized to access. See [Security](../SECURITY.md) and [Automation](automation.md).

A failed connection can still expose a peer IP, PTR and origin ASN in the NETWORK section, explicitly as context rather than attribution evidence. Use `--verbose` for curl exit and available TLS verification result. TLS verification remains mandatory; there is no insecure retry or automatic HTTP fallback. If curl does not report a peer, forward DNS is still displayed but is not used as a substitute for a connected address.

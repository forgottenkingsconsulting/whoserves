# JSON and automation

```bash
read -r -p "Endpoint: " target
whoserves --json --protocols h2 --require-protocol h2 \
  --require-status 200 --expected-provider fastly "$target" > report.json
rc=$?
printf 'WhoServes exit: %s\n' "$rc"
```

The provider requirement is a qualification check, not a provider selection mechanism. Internet endpoint behavior may change between runs. Without explicit requirements, a usable HTTP response (including an error status) can be a successful diagnostic even if attribution is unknown.

## Process exit codes

| Code | Meaning |
|---:|---|
| 0 | Diagnostic completed and any explicit requirements satisfied |
| 2 | Invalid command-line usage |
| 10 | Inconclusive qualification, unavailable required evidence or incomplete investigation |
| 20 | Failed qualification or no usable HTTP response after an attempted measurement |
| 30 | Local dependency, configuration or operational error caught by the CLI |

Failures take precedence over unresolved requirements. A required protocol must negotiate as requested on the initial response. Required status applies to every selected protocol and, if redirects are followed, its terminal response. Missing status is unresolved; disallowed status fails. Expected network must be aggregate VERIFIED; a different VERIFIED network fails, insufficient evidence is unresolved. For expected services, every usable initial HTTP response must contain the expected VERIFIED service. Attempted probes that error make provider qualification unresolved, while locally skipped probes alone need not do so. Select and require every protocol you actually need.

## Schema version 1

Investigation JSON contains the following top-level fields. `--doctor --json` emits a separate capability object, not an investigation report.

| Field | Content |
|---|---|
| `schema_version`, `version`, `timestamp_utc` | Report schema, application version, UTC investigation start |
| `registry` | Registry schema and SHA-256 of canonical JSON (sorted keys, compact separators), not raw file checksum |
| `target`, `url`, `query_present` | Host, report URL without query/fragment, query presence flag |
| `engine`, `policy`, `runtime`, `units` | Local capabilities, collection settings, elapsed seconds/deadline status and measurement units |
| `dns`, `network` | DNS and network enrichment, including explicitly labeled DNS-only address context |
| `http` | Initial response results keyed by selected protocol |
| `redirects` | Per-protocol redirect state, destination and separately attributed hops |
| `attribution` | Aggregate state, provider(s), usable initial response count (`observed_paths`) and per-protocol evidence (`paths`) |
| `total_body_bytes` | Sum of reported curl body bytes across collected requests |
| `qualification` | `exit_code`, `failed`, `unresolved` |

Each HTTP result includes outcome, requested/negotiated protocol, match flag, status, curl exit code, filtered headers, metrics and observed signals. Timing metrics are numeric seconds; byte counts are numeric bytes. Null or absent fields denote unavailable or inapplicable measurements; skipped probes may have empty metric objects. Do not coerce missing values to zero. Use `outcome` to distinguish `response`, `body_limited`, `error` and `skipped`. Additive `capture_issues` lists fixed defect codes for completed curl subprocess captures (empty when structurally valid; absent for skips, process-guard failures and older reports). Codes include `missing_metrics_marker`, `invalid_header_object`, `invalid_header_entry`, `missing_metric:<field>`, `invalid_metric:<field>`, `duplicate_metric:<field>` and `invalid_connected_endpoint`. Field names are limited to known curl metrics. Valid independent fields and complete valid header entries survive, but malformed or ambiguous values are discarded; invalid metrics serialize as null. Any capture defect forces `outcome=error`, even for curl exit zero or 63. The original curl exit code is retained; no additional request is made, and no damaged capture can trigger a redirect, attribution or expanded header export. Process guards still reject oversized or interrupted captures, and arbitrary truncated JSON fragments are not reconstructed.

Per-protocol attribution objects (including redirect hops) include an additive `origin_candidates` array of `{asn, as_name}` objects. `as_name` is the observed ASN description or null. The array is deduplicated by numeric ASN and may be empty. These routing leads are available even for unregistered networks; they do not modify provider confidence, candidate votes or qualification. The existing schema version and exit-code meanings are unchanged. `secondary_candidates` preserves earlier DNS-only or header-only evidence when the attribution rules resolve a competing signal. These candidates do not satisfy provider qualification. DNS chain order is available in the linked DNS mapping; see [Attribution](attribution.md) for the ordered-chain policy.

Each initial probe attribution object (and each followed redirect hop attribution object) also includes an additive `decision_rule` string recording the branch taken: `not_observed`, `no_match`, `single_family`, `corroborated`, `secondary_headers`, `ordered_dns`, or `unresolved_conflict`. This explains the existing state; it does not modify votes or qualification. Candidate `families` and `votes` expose the same matrix as the text output. `dns_linked` and `origin_candidates` indicate whether linked DNS and origin evidence were available for usable responses. Older schema-1 reports may lack the decision rule; consumers should tolerate additive fields.

### Failed connection context

`network.address_context` is an additive schema-1 map keyed by normalized IP address reported by curl for a non-skipped transfer. Each entry has boolean `usable_response` and `failed_response`, indicating whether any initial or followed redirect transfer at that peer had the respective outcome. Both may be true. This map includes peers whose enrichment was skipped; inspect `network.addresses` for collected records and `network.skipped` for explicit skip reasons. Per-transfer `metrics.remote_ip` links to the context (normalize IP spelling for joins). No DNS-only peer inference is performed. Additive `network.dns_address_context` maps normalized linked DNS addresses to the hostnames for which a failed transfer occurred and no peer was reported across attempted transfers. Only valid successful DNS mappings matching the selected address family qualify. These addresses share `network.addresses` and `network.skipped` with actual peers, are enriched last within the same limits/deadline, and may overlap with an actual peer for another hostname. They never populate `address_context` solely by DNS resolution or qualify as attribution evidence for a transfer with no reported peer. An empty map means no DNS-only candidates were selected. Older reports may lack this map. Failed-only data does not populate attribution candidates or votes, and does not change the usable-response requirement or exit-code definitions. Usable peers are enriched first, within the existing lookup limits and deadline; extra enrichment can consume remaining investigation time. Non-public addresses are excluded from PTR and routing-origin enrichment, and `--no-asn` still disables origin/description lookups. Failed transfers may retain an HTTP status, negotiated protocol, selected headers and timing/body metrics. These are partial diagnostics, not a usable response; evaluate `outcome` rather than inferring success from the presence of an HTTP status. Text output exposes these observations and relevant DNS/enrichment failures without changing JSON fields or qualification.

### DNS collection resilience

Initial supported HTTP probes run before independent forward DNS and followed redirect chains. `policy.measurement_order` records `initial_http_then_dns_then_redirects_then_network`; `policy.initial_dns_reserve_seconds` records the best-effort forward-DNS reserve (up to five seconds and one quarter of the remaining starting budget for hostnames; zero for IP literals). Initial probes share the remaining initial-measurement time sequentially, redistributing unused time. Each executed HTTP measurement includes additive `effective_max_time_seconds`, `effective_connect_timeout_seconds` and `budget_limited` fields; curl timeouts can be reduced to fit a local share or overall remaining deadline. Skipped probes may lack these fields. The overall deadline remains shared, so later DNS, redirect and enrichment evidence can still be unavailable. This scheduling policy does not change attribution rules or exit-code definitions.

Every performed DNS lookup (forward A/AAAA, PTR, origin TXT and ASN-description TXT, including redirect DNS) contains additive `attempt_count`, `attempts`, `retry_recovered` and `attempt_skipped_reason` fields. The existing `status`, `answers` and `error` describe only the final attempted response; no evidence from failed attempts is pooled. The attempt list is ordered and contains `status`, `error`, `error_kind`, `dig_exit_code` (null if unavailable), `timeout_seconds` and `elapsed_seconds` for each invocation. A SERVFAIL has status SERVFAIL even when dig exits 0. `retry_recovered` is true when a second invocation returns NOERROR or NXDOMAIN, not necessarily when usable records were recovered. If the investigation deadline prevents a first or second invocation, `attempt_skipped_reason` records that fact; an unstarted query has zero attempts and status ERROR. No raw dig error streams are exported. A normal successful or negative lookup makes one invocation; only a no-reply exit (9), command timeout or SERVFAIL triggers one retry, with a three-second dig timeout instead of two. Each invocation is also bounded by its outer subprocess limit (five or six seconds) and the remaining investigation deadline. `policy.dns_timeout_seconds`, `policy.dns_retry_timeout_seconds` and `policy.dns_max_attempts` describe this policy. These are additive schema-1 fields; no change to confidence rules or exit-code meanings.

### Evidence export independent of attribution

Every initial HTTP result and followed hop includes `header_inventory`:

| Field | Meaning |
|---|---|
| `capture_state` | `observed` for a usable response, `partial` for captured headers without a usable response, otherwise `unavailable` |
| `observed_names` | Sorted names in the bounded parsed curl header object, not a guarantee of complete wire capture |
| `omitted_value_names` | Names whose values were not exported |
| `sensitive_value_names` | Captured names identified by the sensitive-name heuristic, including exported names |
| `protected_value_names` | Known sensitive or URL-bearing header names whose values were excluded |
| `additional_values` | Extra header values, as arrays of strings, only when explicitly requested for a usable response |

The existing `headers` object retains selected diagnostic and registered signature values. `--json --include-header-values` exports other captured values in `header_inventory.additional_values` without adding requests or attribution votes. `policy.additional_header_values` records the selection. Known sensitive names (including cookie, authentication, token and session-related names) and raw redirect URLs remain excluded in this mode; arbitrary other values may still contain secrets. `--json --include-sensitive-header-values` implies additional-value export and includes these protected values for usable responses. `policy.sensitive_header_values` records the explicit opt-in; `protected_value_names` still identifies values withheld, while `sensitive_value_names` identifies heuristic matches even when exported. The union of `headers` and `header_inventory.additional_values` then contains all values in the bounded parsed header object for a usable response. Partial or unavailable responses do not export additional values. A warning is emitted on stderr; stdout remains JSON. Raw Location values may contain query strings or credentials; ordinary report URLs remain sanitized. No request headers, cookie jars, or credentials from the local machine are collected. Protect the output as sensitive. Review evidence before storage or sharing. Do not assume this is a complete HTTP capture or comprehensive redaction.

Each `attribution.paths[protocol]` and `redirects[protocol].hops[].attribution` includes `evidence_matrix` with `available` booleans for `dns`, `asn`, `headers`, `total_families` (3), and `rows`. Each row has `provider`, `display`, `role` (`candidate`, `secondary`, `unclassified`), `cells` keyed by family (`MATCH`, `NO_MATCH`, `UNAVAILABLE`) and `matching_families`. A usable response with no provider match has one unclassified row with null provider; NOT_OBSERVED has no rows. DNS availability means a chain linked to the connected IP, ASN availability means usable origin records, and header availability means a usable response. Nonmatching evidence may include a profile with no signature for that family. Secondary rows are not alternative primary decisions. Use the attribution object's `state`, `provider` and `decision_rule` together with the matrix; do not sum votes across responses or count secondary matches as primary votes. The matrix is a projection of the existing policy, not an independent classifier. These fields are additive to schema 1.

```bash
whoserves --json "$target" | jq '.attribution.paths | map_values(.evidence_matrix)'
whoserves --json --include-header-values "$target" | jq '.http | map_values(.header_inventory)'
# Authorized debugging only; output may contain secrets.
whoserves --json --include-sensitive-header-values "$target"
```


Example parser using only Python's standard library:

```python
import json

with open("report.json", encoding="utf-8") as stream:
    report = json.load(stream)
assert report["schema_version"] == 1
print(report["attribution"]["state"])
print(report["qualification"]["exit_code"])
for protocol, result in report["http"].items():
    print(protocol, result["outcome"], result["metrics"].get("time_starttransfer"))
```

Capture the process exit code independently and handle empty/invalid output: usage or local errors can emit diagnostics to stderr rather than a report. Keep the raw report alongside version and registry fingerprint when reproducibility matters. Do not treat provider signatures as an authorization mechanism or service-level guarantee. Review reports for sensitive details before sharing.

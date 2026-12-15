"""Render diagnostic reports without generating network traffic."""

import re
from urllib.parse import urlsplit

USEFUL_HEADERS = {
    "server", "via", "age", "alt-svc", "content-type",
    "content-length", "cache-control", "x-cache",
    "x-cache-hits", "date",
}

SENSITIVE_HEADERS = {
    "cookie", "set-cookie", "authorization",
    "proxy-authorization", "authentication-info",
    "proxy-authentication-info",
}

PROTOCOL_NAMES = {
    "h1.0": "HTTP/1.0",
    "h1": "HTTP/1.1",
    "h2": "HTTP/2",
    "h3": "HTTP/3",
}


def protected_header(name):
    """Known sensitive names; arbitrary header values may still contain secrets."""
    name = name.lower()
    return (name in SENSITIVE_HEADERS
            or name in {"location", "content-location", "link", "refresh",
                        "www-authenticate", "proxy-authenticate"}
            or any(word in name for word in
                   ("cookie", "auth", "token", "secret", "password", "credential",
                    "session", "api-key", "api_key", "apikey")))


def filter_headers(headers, registry):
    # retain operational headers and registered provider signatures
    names = set(USEFUL_HEADERS)
    prefixes = set()

    for kind in ("networks", "services"):
        for profile in registry[kind].values():
            names.update(profile.get("header_names", []))
            names.update(profile.get("header_values", {}))
            names.update(profile.get("header_regex", {}))
            prefixes.update(profile.get("header_prefixes", []))

    return {
        name: values
        for name, values in headers.items()
        if not protected_header(name)
        and (
            name in names
            or any(name.startswith(prefix) for prefix in prefixes)
        )
    }


def header_inventory(raw, retained, include_values=False, observed=False,
                     include_sensitive=False):
    """Expose captured header names without widening the attribution input."""
    # Header values are arbitrary remote data; this is not a secret detector.
    protected = {name for name in raw if protected_header(name)}
    extra = {name: value for name, value in raw.items()
             if (include_values or include_sensitive) and observed and name not in retained
             and (include_sensitive or name not in protected)}
    return {
        "capture_state": "observed" if observed else "partial" if raw else "unavailable",
        "observed_names": sorted(raw),
        "sensitive_value_names": sorted(protected),
        "protected_value_names": sorted(protected - retained.keys() - extra.keys()),
        "omitted_value_names": sorted(raw.keys() - retained.keys() - extra.keys()),
        "additional_values": extra,
    }


def safe(value):
    # never print terminal control characters from remote evidence
    value = str(value)
    if value.isprintable():
        return value
    return "".join(
        char if char.isprintable() else f"\\u{ord(char):04x}"
        for char in value
    )


def short(value, limit=120):
    # keep concise output readable
    value = safe(value)
    return value if len(value) <= limit else value[:limit - 3] + "..."


def split_quoted(value, delimiter):
    # split only outside quoted strings
    parts = []
    start = 0
    quoted = escaped = False
    for i, char in enumerate(value):
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == delimiter and not quoted:
            parts.append(value[start:i])
            start = i + 1
    if quoted or escaped:
        return []
    parts.append(value[start:])
    return parts


def advertises_h3(headers):
    # an active advertisement is not proof of negotiation
    for value in headers.get("alt-svc", []):
        for alternative in split_quoted(value, ","):
            parts = split_quoted(alternative, ";")
            match = re.fullmatch(
                r'\s*h3\s*=\s*"([^"\\]+)"\s*', parts[0], re.IGNORECASE
            ) if parts else None
            if not match:
                continue
            authority = match.group(1)
            if not re.fullmatch(
                r"(?:[a-zA-Z0-9.-]*|\[[0-9a-fA-F:.]+\]):[0-9]+", authority
            ):
                continue
            try:
                port = urlsplit("//" + authority).port
            except ValueError:
                continue
            if not port:
                continue
            ages = []
            for parameter in parts[1:]:
                key, sep, age = parameter.partition("=")
                if key.strip().lower() == "ma":
                    ages.append(age.strip().strip('"') if sep else "")
            if not ages or (len(ages) == 1 and ages[0].isascii()
                            and ages[0].isdigit() and ages[0].strip("0")):
                return True
    return False


def milliseconds(value):
    return f"{value * 1000:.1f} ms" if value is not None else "n/a"


def origin_leads(path):
    return [f"AS{item['asn']}" + (" " + short(item["as_name"])
                                 if item.get("as_name") else "")
            for item in path.get("origin_candidates", [])]


FAMILY_LABELS = (("dns", "DNS"), ("asn", "ASN"), ("headers", "HTTP headers"))

RULE_EXPLANATIONS = {
    "corroborated": "VERIFIED: at least two families match one provider.",
    "single_family": "LIKELY: one family matches; one more matching family is needed for VERIFIED, with no unresolved conflict.",
    "secondary_headers": "VERIFIED: one corroborated DNS/ASN provider; competing header-only matches are secondary.",
    "ordered_dns": "VERIFIED: unique terminal DNS provider and all observed origin ASNs agree; earlier DNS-only or header-only matches are secondary.",
    "unresolved_conflict": "CONFLICT: competing provider matches cannot be resolved by the secondary-signal rules.",
    "no_match": "UNKNOWN: no registered provider matches any voting family.",
    "not_observed": "NOT_OBSERVED: no usable HTTP response.",
}

AGGREGATE_EXPLANATIONS = {
    "VERIFIED": "All usable initial HTTP responses are attributed to the same provider with VERIFIED confidence.",
    "LIKELY": "All usable initial HTTP responses identify the same provider; at least one is only LIKELY.",
    "UNKNOWN": "No usable initial HTTP response identifies a registered provider.",
    "CONFLICT": "At least one usable initial HTTP response has unresolved competing evidence.",
    "MULTIPLE": "Different providers are identified across usable initial HTTP responses, with no conflict within an individual response.",
    "PARTIAL": "Some usable initial HTTP responses identify a provider; others are UNKNOWN.",
    "NOT_OBSERVED": "No usable initial HTTP response was observed.",
}


def evidence_matrix(path):
    """Project actual votes into the documented matrix, without reclassification."""
    observed = path["state"] != "NOT_OBSERVED"
    available = {"dns": observed and path.get("dns_linked", False),
                 "asn": observed and bool(path.get("origin_candidates")),
                 "headers": observed}
    rows = []
    if observed:
        candidates = [(key, item, "candidate") for key, item in path["candidates"].items()]
        candidates += [(key, item, "secondary") for key, item in
                       path.get("secondary_candidates", {}).items()]
        if not candidates:
            candidates = [(None, {"display": "No registered provider", "families": [],
                                  "votes": 0}, "unclassified")]
        for key, item, role in candidates:
            rows.append({
                "provider": key, "display": item["display"], "role": role,
                "cells": {family: "MATCH" if family in item["families"] else
                          "NO_MATCH" if available[family] else "UNAVAILABLE"
                          for family, _ in FAMILY_LABELS},
                "matching_families": item["votes"],
            })
    return {"available": available, "rows": rows, "total_families": len(FAMILY_LABELS)}


def family_match_summary(attribution):
    """Summarize primary network votes without pooling independent responses."""
    state = attribution["state"]
    total = len(FAMILY_LABELS)
    if state == "NOT_OBSERVED":
        return "N/A"
    if state in ("CONFLICT", "MULTIPLE"):
        return "See protocol results"
    if state == "UNKNOWN":
        return f"0/{total}"

    provider = attribution["provider"]
    matches = [tuple(label for family, label in FAMILY_LABELS
                     if family in path["candidates"].get(provider, {}).get("families", ()))
               for path in attribution["paths"].values()
               if path["state"] != "NOT_OBSERVED"]
    low, high = min(map(len, matches)), max(map(len, matches))
    count = f"{low}-{high}" if low != high else str(low)
    if state == "PARTIAL":
        return f"{count}/{total} (some responses unclassified)"
    if any(match != matches[0] for match in matches[1:]):
        return f"{count}/{total} (varies by protocol)"
    return f"{count}/{total} ({', '.join(matches[0])})"


def attribution_explanation(path):
    """Render the same evidence matrix exposed in JSON."""
    matrix = path.get("evidence_matrix") or evidence_matrix(path)
    lines = []
    for row in matrix["rows"]:
        cells = [f"{label}=" + row["cells"][family].replace("_", " ")
                 for family, label in FAMILY_LABELS]
        name = safe(row["display"]) + (" (secondary)" if row["role"] == "secondary" else "")
        lines.append(f"{name}: " + " | ".join(cells)
                     + f" | {row['matching_families']}/{matrix['total_families']}")
    lines.append(RULE_EXPLANATIONS[path["decision_rule"]])
    return lines


def lookup_details(result):
    """Explain unavailable or recovered evidence using existing bounded fields."""
    details = []
    if result.get("error"):
        details.append(safe(result["error"]))
    issue = result.get("issue")
    if issue and issue != result.get("status"):
        details.append(safe(issue))
    if result.get("retry_recovered"):
        details.append("retry recovered")
    elif result.get("attempt_count", 0) > 1:
        details.append(f"{result['attempt_count']} attempts")
    if result.get("attempt_skipped_reason"):
        details.append(safe(result["attempt_skipped_reason"]))
    return "; ".join(dict.fromkeys(details))


def dns_lines(dns, verbose=False):
    lines = []
    for kind, result in dns.items():
        status = safe(result.get("status", "unknown"))
        addresses = result.get("addresses", [])
        if verbose:
            lines.append(f"{kind}: {status}")
            for record in result.get("answers", []):
                lines.append(f"  {safe(record['name'])} {record['ttl']} "
                             f"{safe(record['type'])} {safe(record['value'])}")
        else:
            lines.append(f"{kind}: " + (short(", ".join(addresses)) if addresses
                                        else f"{status} (no addresses)"))
        chain = result.get("chain", [])
        if len(chain) > 1 and not verbose:
            lines.append(f"  CNAME chain: {safe(' -> '.join(chain))} (DNS only)")
        details = lookup_details(result)
        if details:
            lines.append("  " + details)
    return lines


def dns_attribution_lines(dns, attribution):
    """Explain existing initial-response DNS votes without reclassification."""
    lines = []
    for kind in ("A", "AAAA"):
        result = dns.get(kind)
        if result is None:
            lines.append(f"{kind}: not collected")
            continue
        count = len(result.get("addresses", []))
        status = result.get("status", "unknown")
        noun = "address" if count == 1 else "addresses"
        lines.append(f"{kind}: {count} {noun} observed; lookup status: {safe(status)}")
        chain = result.get("chain", [])
        if len(chain) > 1:
            label = "Observed CNAME chain (mapping incomplete)" if result.get("issue") else "CNAME chain"
            lines.append(f"  {label}: {safe(' -> '.join(chain))}")
        elif status == "NOERROR" and not result.get("issue"):
            lines.append("  CNAME chain: none observed")
        else:
            lines.append("  CNAME chain: not established")
        details = lookup_details(result)
        if details:
            lines.append("  " + details)

    for protocol, path in attribution["paths"].items():
        prefix = safe(protocol.upper())
        if path["state"] == "NOT_OBSERVED":
            lines.append(f"{prefix}: NOT_OBSERVED (no usable HTTP response)")
            continue
        matrix = path.get("evidence_matrix") or evidence_matrix(path)
        if matrix["available"]["dns"]:
            context = "DNS linked to connected IP"
        else:
            ip = path.get("remote_ip") or ""
            kind = "AAAA" if ":" in ip else "A"
            result = dns.get(kind)
            if result is None:
                context = f"{kind} lookup not collected"
            elif result.get("issue"):
                context = f"{kind} mapping unavailable: {safe(result['issue'])}"
            elif result.get("status") != "NOERROR":
                context = f"{kind} lookup status: {safe(result.get('status', 'unknown'))}"
            elif not result.get("addresses"):
                context = f"no mapped {kind} addresses observed"
            elif ip not in result["addresses"]:
                context = f"connected IP not in mapped {kind} addresses"
            else:
                context = "no usable DNS chain linked to connected IP"
        for row in matrix["rows"]:
            cell = row["cells"]["dns"]
            name = safe(row["display"])
            if row["role"] == "secondary":
                name += " (secondary)"
            reason = {
                "MATCH": "registered DNS signature matched",
                "NO_MATCH": ("no registered DNS signature matched" if row["role"] == "unclassified"
                             else "no registered DNS signature matched this candidate"),
                "UNAVAILABLE": "DNS evidence not linked to this response",
            }[cell]
            lines.append(f"{prefix} | {name}: {cell.replace('_', ' ')} ({reason}; {context})")
    return lines


def failure_details(result, verbose=False):
    """Retain diagnostic measurements without declaring a usable response."""
    metrics = result["metrics"]
    lines = []
    status = result.get("http_status")
    if result.get("capture_issues"):
        lines.append("Capture defects (valid fields retained; not attribution evidence): "
                     + safe(", ".join(result["capture_issues"])))
    if result.get("budget_limited"):
        lines.append(f"Request timeout reduced by measurement budget: {result['effective_max_time_seconds']} s")
    if status:
        lines.append(f"Partial HTTP evidence: status {status} (not a usable response; not attribution evidence)")
    if result.get("negotiated_protocol"):
        protocol = result["negotiated_protocol"]
        lines.append("Negotiated: " + safe(PROTOCOL_NAMES.get(protocol, protocol)))
    for label, key in (("DNS done", "time_namelookup"),
                       ("Connected", "time_connect"), ("TLS done", "time_appconnect"),
                       ("Ready", "time_pretransfer"), ("TTFB", "time_starttransfer"),
                       ("Elapsed", "time_total")):
        value = metrics.get(key)
        # Curl reports zero for milestones it has not reached.
        if value is not None and value > 0 and (verbose or key in ("time_connect", "time_starttransfer", "time_total")):
            lines.append(f"{label}: {milliseconds(value)}")
    if metrics.get("size_download") is not None and (status or metrics["size_download"]):
        lines.append(f"Body bytes received: {metrics['size_download']}")
    if status or result.get("headers"):
        for header in ("content-length", "x-cache", "cf-cache-status", "x-sucuri-cache"):
            for value in result.get("headers", {}).get(header, []):
                lines.append(f"  {header}: {short(value)} (reported header)")
    if result.get("curl_exit_code") is not None:
        lines.append(f"curl exit:  {result['curl_exit_code']}")
    verify = metrics.get("ssl_verify_result")
    if verify not in (None, 0, "0", ""):
        lines.append(f"TLS verify result: {safe(verify)}")
    return lines


def render(report, verbose=False):
    attribution = report["attribution"]

    lines = [
        f"WHOSERVES {report['version']}",
        "Forgotten Kings Consulting",
        "",
        f"Target:         {safe(report['target'])}",
        f"Timestamp:      {report['timestamp_utc']}",
        f"Attribution:    {attribution['state']}",
        f"Family matches: {family_match_summary(attribution)}",
    ]

    displays = {}

    for path in attribution["paths"].values():
        for key, candidate in path["candidates"].items():
            displays[key] = candidate["display"]

    providers = attribution["providers"]

    if providers:
        names = ", ".join(displays.get(key, key) for key in providers)
    else:
        names = "Unclassified" if attribution["state"] == "UNKNOWN" else "Unknown"

    lines.append(f"Network:        {safe(names)}")
    lines.append(
        f"HTTP responses: {attribution['observed_paths']}"
        f"/{len(report['http'])} observed"
    )
    # Show leads near the conclusion, but never use them as provider votes.
    unknown = [path for path in attribution["paths"].values()
               if path["state"] == "UNKNOWN"]
    leads = sorted({lead for path in unknown for lead in origin_leads(path)})
    if leads:
        label = ("Likely origin operator (unclassified responses; origin ASN only):"
                 if len(leads) == 1 and any(
                     item.get("as_name") for path in unknown
                     for item in path.get("origin_candidates", [])
                 ) else "Possible operator(s) (unclassified responses; origin ASN only):")
        lines.append(label)
        lines.extend("  " + lead for lead in leads)
        lines.append("  Routing hints, not verified delivery-network attribution.")
    lines.append("Reason:         " + AGGREGATE_EXPLANATIONS[attribution["state"]])
    lines.extend(["", "HTTP PROTOCOLS"])

    for protocol, result in report["http"].items():
        name = PROTOCOL_NAMES[protocol]
        metrics = result["metrics"]
        outcome = result["outcome"]

        if outcome == "skipped":
            lines.append(f"[SKIP] {name:9} {safe(result['error'])}")
            continue

        if outcome not in ("response", "body_limited"):
            peer = metrics.get("remote_ip")
            suffix = f" IP={safe(peer)}" if peer else ""
            lines.append(
                f"[ERROR] {name:9} {safe(result['error'] or outcome)}{suffix}"
            )
            lines.extend("       " + detail for detail in failure_details(result, verbose))
            continue

        status = result["http_status"]
        ip = metrics.get("remote_ip") or "n/a"
        ttfb = milliseconds(metrics.get("time_starttransfer"))

        label = "OK" if result["protocol_matched"] else "FALLBACK"

        path = attribution["paths"][protocol]
        negotiated = result["negotiated_protocol"]
        negotiated = PROTOCOL_NAMES.get(negotiated, negotiated)

        lines.append(
            f"[{label}] {name:9} "
            f"HTTP={status} IP={safe(ip)} TTFB={ttfb}"
        )

        if result.get("budget_limited") and verbose:
            lines.append(f"       Request timeout reduced by measurement budget: {result['effective_max_time_seconds']} s")

        if not result["protocol_matched"]:
            lines.append(
                f"       Negotiated: {safe(negotiated)}"
            )

        provider = path.get("provider")
        display = displays.get(provider, provider or (
            "Unclassified" if path["state"] == "UNKNOWN" else "Unknown"
        ))
        lines.append(f"       {safe(display)} | {path['state']}")
        lines.extend("       " + line for line in attribution_explanation(path))

        if path["state"] == "UNKNOWN":
            for lead in origin_leads(path):
                lines.append("       Origin hint: " + lead)

        cache = []

        for header in ("x-cache", "cf-cache-status", "x-sucuri-cache"):
            for value in result["headers"].get(header, []):
                cache.append(f"{header}={short(value)}")

        if cache:
            lines.append("       Cache: " + "; ".join(cache))

        if result["body_limited"] and not verbose:
            lines.append("       Response body intentionally limited")

        signals = result["signals"]
        if signals["redirect_status"] is not None:
            lines.append("       Redirection response")

        if signals["access_or_rate_limit_status"] is not None:
            lines.append("       Access restriction or rate limit indicated")

        if signals["challenge_indicated"]:
            lines.append("       Challenge header detected")

        if verbose:
            lines.extend([
                "       Negotiated: " + str(result["negotiated_protocol"]),
                "       Timing milestones (from request start):",
                *(f"       {label:12}" + milliseconds(metrics.get(key))
                  for label, key in (
                      ("DNS done:", "time_namelookup"),
                      ("Connected:", "time_connect"),
                      ("TLS done:", "time_appconnect"),
                      ("Ready:", "time_pretransfer"),
                      ("First byte:", "time_starttransfer"),
                      ("Elapsed:", "time_total"),
                  )),
                "       Body bytes: " + str(metrics.get("size_download")),
                "       Outcome:    " + outcome,
                "       curl exit:  " + str(result["curl_exit_code"]),
            ])

    advertised = [
        protocol.upper()
        for protocol, result in report["http"].items()
        if result["signals"]["http3_advertised"] is True
    ]

    if advertised:
        lines.append(
            "HTTP/3 advertised via Alt-Svc: "
            + ", ".join(advertised)
        )

    redirects = report.get("redirects", {})

    for protocol, redirect in redirects.items():
        if redirect["state"] in ("not_redirect", "not_observed"):
            continue

        lines.append(
            f"Redirect ({protocol.upper()}): {redirect['state']}"
        )

        if redirect["destination"]:
            lines.append(
                "  Destination: " + short(redirect["destination"])
            )

        if redirect["reason"]:
            lines.append(
                "  Reason: " + safe(redirect["reason"])
            )

        for index, hop in enumerate(redirect["hops"], 1):
            path = hop["attribution"]
            lines.append(
                f"  Hop {index}: {short(hop['url'])} "
                f"HTTP={hop['http']['http_status']} "
                f"{safe(path['provider'] or 'unknown')} "
                f"{path['state']}"
            )

            if path["state"] == "NOT_OBSERVED":
                peer = hop["http"]["metrics"].get("remote_ip")
                if peer:
                    lines.append(f"    IP={safe(peer)} (diagnostic context only)")
                if hop["http"].get("error"):
                    lines.append("    Error: " + safe(hop["http"]["error"]))
                lines.extend("    " + detail for detail in failure_details(hop["http"], verbose))
            if hop.get("dns"):
                lines.append("    Hop DNS:")
                lines.extend("      " + detail for detail in dns_lines(hop["dns"], verbose))
            lines.extend("    " + line for line in attribution_explanation(path))
            if path["state"] == "UNKNOWN":
                for lead in origin_leads(path):
                    lines.append("    Origin hint (not attribution): " + lead)

    lines.extend(["", "DELIVERY NETWORK EVIDENCE"])

    # avoid repeating identical evidence in the concise report
    seen = set()

    for protocol, path in attribution["paths"].items():
        if verbose:
            lines.append(
                f"{protocol.upper()} {safe(path['remote_ip'])}: "
                f"{path['state']}"
            )

        for key, candidate in path["candidates"].items():
            if verbose:
                lines.append(
                    f"  {safe(candidate['display'])}: "
                    f"{candidate['votes']}/3 matching families"
                )

            for item in candidate["evidence"]:
                family = item["family"]
                field = item.get("field") or family

                unique = (key, family, field)

                if not verbose and unique in seen:
                    continue

                seen.add(unique)

                line = (
                    f"  {safe(candidate['display'])} | "
                    f"{safe(field)}: "
                    f"{safe(item['observed']) if verbose else short(item['observed'])}"
                )

                if verbose:
                    line += f" [match: {safe(item['signature'])}]"

                lines.append(line)

        if verbose:
            for key, hints in path["hints"].items():
                for hint in hints:
                    lines.append(
                        f"  Hint ({safe(key)}): "
                        f"{safe(hint['observed'])}"
                    )

    secondary_seen = set()

    for protocol, path in attribution["paths"].items():
        for key, candidate in path.get(
            "secondary_candidates", {}
        ).items():
            for item in candidate["evidence"]:
                field = item.get("field") or item["family"]
                unique = (key, field, item["observed"])

                if not verbose and unique in secondary_seen:
                    continue

                secondary_seen.add(unique)

                lines.append(
                    f"  Secondary ({protocol.upper()}) | "
                    f"{safe(candidate['display'])} | "
                    f"{safe(field)}: "
                    f"{short(item['observed'])}"
                )

    if secondary_seen:
        lines.append(
            "  Secondary signals do not establish additional delivery hops."
        )

    if not seen:
        lines.append("  No matching voting evidence")

    services = set()

    for path in attribution["paths"].values():
        for service in path["services"]:
            services.add((
                service["display"], service["state"]
            ))

    if services:
        lines.extend(["", "SERVICE LAYER"])

        for display, state in sorted(services):
            lines.append(f"  {safe(display)}: {state}")

    lines.extend(["", "NETWORK"])

    contexts = report["network"].get("address_context", {})
    dns_contexts = report["network"].get("dns_address_context", {})

    def dns_context_line(ip):
        return ("DNS-resolved context only for " + safe(", ".join(dns_contexts[ip]))
                + "; no connected IP available for those targets; not attribution evidence.")

    if dns_contexts and not contexts:
        lines.append("  No connected IP available; showing DNS-resolved diagnostic context.")
    for ip, record in report["network"]["addresses"].items():
        context = contexts.get(ip, {})
        failed_only = context.get("failed_response") and not context.get("usable_response")
        lines.append(f"  {safe(ip)}")
        if ip in dns_contexts:
            lines.append("    " + dns_context_line(ip))
        if failed_only:
            lines.append("    Failed connection context only — no usable HTTP response; not attribution evidence.")
        elif context.get("failed_response"):
            lines.append("    Shared with a failed transfer; only usable responses qualify for attribution.")

        for origin in record["origins"]:
            for asn in origin["asns"]:
                desc = report["network"]["descriptions"].get(
                    asn, {}
                ).get("description") or {}

                lines.append(
                    f"    AS{asn} {safe(desc.get('as_name') or '')}"
                )
                lines.append(f"    Prefix: {safe(origin['prefix'])}")

        origin_lookup = record.get("origin_lookup")
        ptr = record["ptr"]
        if (verbose or failed_only or ip in dns_contexts or not record["origins"]
                or (origin_lookup and lookup_details(origin_lookup))
                or ptr.get("status") != "NOERROR" or lookup_details(ptr)
                or not ptr.get("answers")):
            if origin_lookup is not None:
                lines.append(f"    Origin lookup: {safe(origin_lookup['status'])}; "
                             f"parse errors: {record.get('parse_errors', 0)}")
                details = lookup_details(origin_lookup)
                if details:
                    lines.append("    Origin lookup detail: " + details)
                if not record["origins"]:
                    lines.append("    No usable origin records")
            elif "origin_lookup" in record:
                lines.append("    Origin lookup disabled (--no-asn)" if not report.get("policy", {}).get("asn_lookup", True)
                             else "    Origin lookup not performed")
            lines.append(f"    PTR status: {safe(ptr['status'])}")
            details = lookup_details(ptr)
            if details:
                lines.append("    PTR detail: " + details)
            answers = [answer for answer in ptr["answers"] if answer["type"] == "PTR"]
            for answer in answers:
                lines.append(f"    PTR: {safe(answer['value'])}")
            if not answers:
                lines.append("    No PTR records observed")
        for asn in sorted({asn for origin in record["origins"] for asn in origin["asns"]}):
            description = report["network"]["descriptions"].get(asn)
            if not description or not description.get("description"):
                lookup = (description or {}).get("lookup")
                detail = "not collected (lookup limit or unavailable)"
                if lookup:
                    detail = safe(lookup["status"])
                    extra = lookup_details(lookup)
                    if extra:
                        detail += "; " + extra
                lines.append(f"    AS{asn} description unavailable: {detail}")

    for record in report["network"].get("skipped", []):
        lines.append(f"  {safe(record['ip'])} — enrichment skipped: {safe(record['reason'])}")
        if record["ip"] in dns_contexts:
            lines.append("    " + dns_context_line(record["ip"]))
    if not report["network"]["addresses"] and not report["network"].get("skipped") and not dns_contexts:
        lines.append("  No connected IP available for enrichment." if not contexts else
                     "  Connected IP enrichment unavailable.")

    if report["dns"]:
        lines.extend(["", "DNS" if verbose else "DNS ADDRESSES"])
        lines.extend("  " + detail for detail in dns_lines(report["dns"], verbose))
    elif verbose:
        lines.extend(["", "DNS", "  No hostname DNS evidence collected."])

    if verbose:
        lines.extend(["", "DNS ATTRIBUTION"])
        lines.extend("  " + detail for detail in
                     dns_attribution_lines(report["dns"], attribution))
        lines.extend(["", "HTTP HEADERS"])

        for protocol, result in report["http"].items():
            lines.append(f"  {protocol.upper()}")

            for name, values in sorted(result["headers"].items()):
                for value in values:
                    lines.append(f"    {safe(name)}: {safe(value)}")
            omitted = result.get("header_inventory", {}).get("omitted_value_names", [])
            if omitted:
                lines.append("    Header values omitted: " + safe(", ".join(omitted)))

    lines.extend([
        "",
        f"Response body bytes: {report['total_body_bytes']}",
        f"Investigation elapsed: {report['runtime']['elapsed_seconds']:.3f} s",
        "Attribution applies to the observed HTTP responses at this vantage point.",
    ])

    if report["runtime"]["deadline_reached"]:
        lines.append("[WARN] Investigation deadline reached; results may be partial")

    for message in report["qualification"]["failed"]:
        lines.append(f"[FAIL] {safe(message)}")

    for message in report["qualification"]["unresolved"]:
        lines.append(f"[REVIEW] {safe(message)}")

    return "\n".join(lines)

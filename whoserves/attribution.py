"""Identify delivery networks from collected evidence."""

import ipaddress
import json
import re
from pathlib import Path

from whoserves.dns import dns_name


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate provider registry key")
        result[key] = value
    return result


def string_list(value):
    return isinstance(value, list) and all(
        isinstance(item, str) and item and item.isprintable()
        for item in value
    )


def validate_registry(registry):
    if (not isinstance(registry, dict) or type(registry.get("schema_version")) is not int
            or registry["schema_version"] != 1):
        raise ValueError("unsupported provider registry version")

    aliases = {}
    list_fields = (
        "aliases", "cname_patterns", "host_patterns", "ptr_patterns",
        "as_name_patterns", "header_names", "header_prefixes", "references",
    )
    for kind in ("networks", "services"):
        profiles = registry.get(kind)
        if not isinstance(profiles, dict):
            raise ValueError("invalid provider registry group")
        for key, profile in profiles.items():
            if not isinstance(profile, dict) or not re.fullmatch(r"[a-z0-9_]+", key):
                raise ValueError("invalid provider registry profile")
            display = profile.get("display")
            if not isinstance(display, str) or not display.strip() or not display.isprintable():
                raise ValueError("invalid provider display name")
            for field in list_fields:
                if not string_list(profile.get(field, [])):
                    raise ValueError(f"invalid provider field: {field}")
            if "note" in profile and not isinstance(profile["note"], str):
                raise ValueError("invalid provider note")
            for alias in [key] + profile.get("aliases", []):
                if alias != alias.lower() or aliases.setdefault(alias, (kind, key)) != (kind, key):
                    raise ValueError("ambiguous or invalid provider alias")
            for field in ("cname_patterns", "host_patterns"):
                for pattern in profile.get(field, []):
                    dns_name(pattern.removeprefix("."))
            asns = profile.get("asns", [])
            if not isinstance(asns, list) or any(
                type(asn) is not int or not 0 < asn <= 4294967295 for asn in asns
            ):
                raise ValueError("invalid provider ASN list")
            for field in ("header_values", "header_regex"):
                rules = profile.get(field, {})
                if not isinstance(rules, dict) or not all(string_list(v) for v in rules.values()):
                    raise ValueError(f"invalid provider field: {field}")
                if field == "header_regex":
                    for patterns in rules.values():
                        for pattern in patterns:
                            try:
                                re.compile(pattern)
                            except re.error as exc:
                                raise ValueError("invalid provider regex") from exc


def load_registry(path=None):
    # the registry is trusted local package data, not remote input
    path = Path(path) if path else Path(__file__).with_name("providers.json")
    with path.open(encoding="utf-8") as file:
        registry = json.load(file, object_pairs_hook=unique_object)
    validate_registry(registry)
    return registry


def domain_match(name, pattern):
    # match complete DNS labels, not arbitrary substrings
    name = name.lower().rstrip(".")
    pattern = pattern.lower().strip(".")

    return bool(pattern) and (
        name == pattern or name.endswith("." + pattern)
    )


def text_match(value, pattern):
    # avoid matching provider names inside unrelated words
    expression = (
        r"(?<![a-z0-9_-])"
        + re.escape(pattern)
        + r"(?![a-z0-9_-])"
    )

    return bool(re.search(expression, value, re.IGNORECASE))


def evidence(family, observed, signature, field=None):
    return {
        "family": family,
        "field": field,
        "observed": observed,
        "signature": signature,
    }


def domain_evidence(names, patterns, family="dns"):
    matches = []

    for name in names:
        for pattern in patterns:
            if domain_match(name, pattern):
                matches.append(
                    evidence(family, name, pattern)
                )

    return matches


def header_evidence(headers, profile):
    matches = []
    names = profile.get("header_names", [])
    prefixes = profile.get("header_prefixes", [])
    regexes = profile.get("header_regex", {})
    patterns = profile.get("header_values", {})

    for name, values in headers.items():
        rules = [name] if name in names else []
        rules.extend(prefix + "*" for prefix in prefixes if name.startswith(prefix))
        regex_rules = regexes.get(name, [])
        value_rules = patterns.get(name, [])
        if not (rules or regex_rules or value_rules):
            continue

        for value in values:
            matches.extend(evidence("headers", value, rule, name) for rule in rules)

            for pattern in regex_rules:
                if re.fullmatch(pattern, value.strip(), re.IGNORECASE):
                    matches.append(evidence("headers", value, pattern, name))

            for pattern in value_rules:
                if "." in pattern:
                    matched = any(
                        domain_match(token, pattern)
                        for token in re.findall(r"[a-zA-Z0-9.-]+", value)
                    )
                else:
                    matched = text_match(value, pattern)

                if matched:
                    matches.append(evidence("headers", value, pattern, name))

    return matches


def network_evidence(ip, network, profile):
    matches = []
    hints = []

    record = network["addresses"].get(ip, {})

    for origin in record.get("origins", []):
        for asn in origin["asns"]:
            if asn in profile.get("asns", []):
                matches.append(
                    evidence("asn", asn, asn, "origin_asn")
                )

            description = network["descriptions"].get(
                asn, network["descriptions"].get(str(asn), {})
            ).get("description") or {}

            name = description.get("as_name") or ""

            for pattern in profile.get("as_name_patterns", []):
                if text_match(name, pattern):
                    hints.append(
                        evidence("asn_name", name, pattern)
                    )

    # PTR matches are useful hints but do not cast another vote
    ptr = record.get("ptr", {})
    answers = ptr.get("answers", []) if ptr.get("status") == "NOERROR" else []
    for answer in answers:
        if answer["type"] != "PTR":
            continue

        value = answer["value"]

        for pattern in profile.get("ptr_patterns", []):
            if pattern.lower() in value.lower():
                hints.append(
                    evidence("ptr", value, pattern)
                )

    return matches, hints


def linked_dns(ip, dns):
    # only use DNS evidence associated with the connected IP
    kind = "A" if ipaddress.ip_address(ip).version == 4 else "AAAA"

    mapping = dns.get(kind, {})

    if mapping.get("issue") or ip not in mapping.get(
        "addresses", []
    ):
        return []

    return mapping.get("chain", [])


def identify_services(host, chain, headers, registry):
    services = []

    for key, profile in registry["services"].items():
        matches = domain_evidence(
            list(dict.fromkeys([host] + chain)),
            profile.get("host_patterns", []),
        )

        matches.extend(header_evidence(headers, profile))

        if matches:
            families = sorted({
                match["family"] for match in matches
            })

            services.append({
                "provider": key,
                "display": profile["display"],
                "state": (
                    "VERIFIED" if len(families) >= 2
                    else "LIKELY"
                ),
                "evidence": matches,
                "note": profile.get("note"),
            })

    return services


def origin_candidates(ip, network):
    # Routing leads, not registry votes. Keep all observed origins; do not
    # guess a winner, parse an organization name, or claim address ownership.
    record = network["addresses"].get(ip, {})
    asns = sorted({asn for origin in record.get("origins", [])
                   for asn in origin["asns"]})
    descriptions = network["descriptions"]
    return [
        {"asn": asn, "as_name": (descriptions.get(
            asn, descriptions.get(str(asn), {})
        ).get("description") or {}).get("as_name") or None}
        for asn in asns
    ]


def terminal_dns_primary(chain, candidates, origins, registry):
    # A linked CNAME chain is ordered. An earlier matching alias can be
    # delegated to another network; the terminal name owns the address record.
    # Only resolve this ambiguity when the terminal match is unique, every
    # observed origin ASN belongs to it, and competing evidence is limited
    # to earlier DNS names or header-only signals.
    if len(chain) < 2 or not origins:
        return None
    terminal = [key for key, profile in registry["networks"].items()
                if any(domain_match(chain[-1], pattern)
                       for pattern in profile.get("cname_patterns", []))]
    if len(terminal) != 1:
        return None
    primary = terminal[0]
    if not {"dns", "asn"}.issubset(candidates[primary]["families"]):
        return None
    if any(origin["asn"] not in registry["networks"][primary].get("asns", [])
           for origin in origins):
        return None
    if any(match["families"] not in (["dns"], ["headers"])
           for key, match in candidates.items() if key != primary):
        return None
    return primary


def attribute_path(host, result, dns, network, registry):
    ip = result.get("metrics", {}).get("remote_ip")

    output = {
        "remote_ip": ip,
        "state": "NOT_OBSERVED",
        "decision_rule": "not_observed",
        "provider": None,
        "candidates": {},
        "secondary_candidates": {},
        "origin_candidates": [],
        "hints": {},
        "services": [],
    }

    if (
        not ip
        or not result.get("response_received")
        or result.get("outcome") not in (
            "response", "body_limited"
        )
    ):
        return output

    ip = str(ipaddress.ip_address(ip))
    chain = linked_dns(ip, dns)
    headers = result.get("headers", {})

    output["remote_ip"] = ip
    output["dns_linked"] = bool(chain)
    output["origin_candidates"] = origin_candidates(ip, network)

    for key, profile in registry["networks"].items():
        matches = domain_evidence(
            chain, profile.get("cname_patterns", [])
        )

        matches.extend(header_evidence(headers, profile))

        network_matches, hints = network_evidence(
            ip, network, profile
        )

        matches.extend(network_matches)

        if hints:
            output["hints"][key] = hints

        if matches:
            families = sorted({
                match["family"] for match in matches
            })

            output["candidates"][key] = {
                "display": profile["display"],
                "families": families,
                "votes": len(families),
                "evidence": matches,
            }

    candidates = output["candidates"]

    # Separate corroborated delivery from header-only or earlier DNS-only
    # signals. These are independent, narrowly scoped resolution rules.
    if len(candidates) > 1:
        direct = [
            key for key, match in candidates.items()
            if set(match["families"]) & {"dns", "asn"}
        ]
        primary = None
        if len(direct) == 1 and candidates[direct[0]]["votes"] >= 2:
            primary = direct[0]
            output["decision_rule"] = "secondary_headers"
        else:
            primary = terminal_dns_primary(
                chain, candidates, output["origin_candidates"], registry
            )
            if primary is not None:
                output["decision_rule"] = "ordered_dns"
        if primary is not None:
            for key in list(candidates):
                if key != primary:
                    output["secondary_candidates"][key] = candidates.pop(key)

    # count families, not individual signature matches
    if len(candidates) > 1:
        output["state"] = "CONFLICT"
        output["decision_rule"] = "unresolved_conflict"

    elif candidates:
        provider, match = next(iter(candidates.items()))

        output["provider"] = provider
        output["state"] = (
            "VERIFIED" if match["votes"] >= 2 else "LIKELY"
        )

        if output["decision_rule"] == "not_observed":
            output["decision_rule"] = (
                "corroborated" if match["votes"] >= 2 else "single_family"
            )

    else:
        output["state"] = "UNKNOWN"
        output["decision_rule"] = "no_match"

    # service identities do not compete with delivery networks
    output["services"] = identify_services(
        host, chain, headers, registry
    )

    return output


def attribute(host, results, dns, network, registry):
    paths = {
        protocol: attribute_path(
            host, result, dns, network, registry
        )
        for protocol, result in results.items()
    }

    observed = [
        path for path in paths.values()
        if path["state"] != "NOT_OBSERVED"
    ]

    providers = sorted({
        path["provider"]
        for path in observed
        if path["provider"]
    })

    states = {path["state"] for path in observed}

    if not observed:
        state = "NOT_OBSERVED"
    elif "CONFLICT" in states:
        state = "CONFLICT"
    elif len(providers) > 1:
        state = "MULTIPLE"
    elif not providers:
        state = "UNKNOWN"
    elif "UNKNOWN" in states:
        state = "PARTIAL"
    elif states == {"VERIFIED"}:
        state = "VERIFIED"
    else:
        state = "LIKELY"

    return {
        "state": state,
        "provider": (
            providers[0]
            if len(providers) == 1 and state != "CONFLICT"
            else None
        ),
        "providers": providers,
        "paths": paths,
        "observed_paths": len(observed),
    }

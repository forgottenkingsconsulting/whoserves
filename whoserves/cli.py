"""WhoServes command-line interface."""

import argparse
import datetime
import ipaddress
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from urllib.parse import urlsplit, urlunsplit

from whoserves import __version__
from whoserves.attribution import attribute, attribute_path, load_registry
from whoserves.dns import (collect_dns, collect_network, dns_name,
                           DNS_TIMEOUT, DNS_RETRY_TIMEOUT)
from whoserves.http import DEFAULT_MAX_BODY, METRICS, measure_http
from whoserves.process import (
    run_bounded, investigation_budget, budget_remaining,
)
from whoserves.redirects import (
    REDIRECT_CODES, MAX_REDIRECTS, public_url, redirect_target,
)
from whoserves.report import (render, filter_headers, advertises_h3,
                              header_inventory, evidence_matrix)


PROTOCOLS = ("h1", "h2", "h3")
MIN_CURL = (8, 4, 0)
INITIAL_DNS_RESERVE_MAX = 5
MEASUREMENT_BUDGET_ERROR = "insufficient measurement budget remaining"


def normalize_target(value):
    # default to HTTPS when only a hostname is supplied
    if any(c.isspace() or not c.isprintable() for c in value):
        raise ValueError("invalid target characters")

    if "\\" in value:
        raise ValueError("invalid target characters")

    if "://" not in value:
        value = "https://" + value

    parts = urlsplit(value)

    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
    ):
        raise ValueError("expected an HTTP or HTTPS URL without credentials")

    host = parts.hostname

    if parts.netloc.startswith("[") and not re.fullmatch(
        r"\[[0-9a-fA-F:.]+\](?::[0-9]+)?", parts.netloc
    ):
        raise ValueError("invalid bracketed IPv6 authority")

    if "%" in host:
        raise ValueError("invalid hostname")

    try:
        address = ipaddress.ip_address(host)
        host = str(address)
        authority = f"[{host}]" if address.version == 6 else host
    except ValueError:
        host = dns_name(host.encode("idna").decode("ascii"))
        # curl accepts legacy IPv4 spellings that ipaddress rejects
        if all(re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", label)
               for label in host.split(".")):
            raise ValueError("ambiguous numeric hostname")
        authority = host

    if parts.port is not None:
        if not 1 <= parts.port <= 65535:
            raise ValueError("invalid port")
        authority += f":{parts.port}"

    url = urlunsplit((
        parts.scheme,
        authority,
        parts.path or "/",
        parts.query,
        "",
    ))

    return host, url


def curl_capabilities(executable):
    # use the requested binary or discover curl through PATH
    curl = shutil.which(executable)

    if not curl:
        raise ValueError("curl executable not found")

    rc, output, _ = run_bounded(
        [curl, "--disable", "--version"], timeout=5
    )

    match = re.match(r"curl (\d+)\.(\d+)\.(\d+)", output)

    if rc != 0 or not match:
        raise ValueError("unable to identify curl version")

    version = tuple(int(value) for value in match.groups())

    if version < MIN_CURL:
        raise ValueError("curl 8.4.0 or newer is required")

    features = set()

    for line in output.splitlines():
        if line.startswith("Features:"):
            features.update(line.split()[1:])

    supported = ["h1"]

    if "HTTP2" in features:
        supported.append("h2")

    if "HTTP3" in features:
        supported.append("h3")

    return {
        "path": curl,
        "version": ".".join(map(str, version)),
        "build": output.splitlines()[0],
        "protocols": supported,
        "custom_dns": "c-ares/" in output,
        "ipv6": "IPv6" in features,
        "dig_available": bool(shutil.which("dig")),
    }


def skipped(protocol, reason):
    # unavailable local features are not target failures
    return {
        "requested_protocol": protocol,
        "negotiated_protocol": None,
        "protocol_matched": None,
        "http_status": None,
        "curl_exit_code": None,
        "response_received": False,
        "outcome": "skipped",
        "body_limited": False,
        "metrics": {},
        "headers": {},
        "error": reason,
    }


def usable(result):
    return result["outcome"] in ("response", "body_limited")


def expected_provider(value, registry):
    # resolve provider aliases without changing attribution
    value = value.lower()

    for kind in ("networks", "services"):
        for key, profile in registry[kind].items():
            aliases = profile.get("aliases", [])
            if value == key or value in aliases:
                return kind, key

    raise ValueError("unknown expected provider")


def evaluate(report, args, expected):
    # diagnostic success is separate from qualification
    results = report["http"]
    failed = []
    unresolved = []

    if not any(usable(result) for result in results.values()):
        if all(r["outcome"] == "skipped" for r in results.values()):
            if any(r.get("error") == MEASUREMENT_BUDGET_ERROR for r in results.values()):
                unresolved.append("no requested protocol tested within measurement budget")
            else:
                unresolved.append("no requested protocol locally available")
        else:
            failed.append("no usable HTTP response")

    required = set(args.require_protocol)

    if args.require_h3:
        required.add("h3")

    for protocol in sorted(required):
        result = results[protocol]

        if result["outcome"] == "skipped":
            unresolved.append(f"{protocol}: not tested")
        elif not usable(result):
            failed.append(f"{protocol}: no usable response")
        elif not result["protocol_matched"]:
            failed.append(f"{protocol}: protocol not negotiated")

    if args.require_status:
        for protocol, result in results.items():
            if not usable(result):
                unresolved.append(f"{protocol}: HTTP status unavailable")
                continue

            if args.follow_redirects:
                redirect = report["redirects"][protocol]

                if redirect["state"] not in (
                    "complete", "not_redirect"
                ):
                    unresolved.append(
                        f"{protocol}: terminal response unavailable"
                    )
                    continue

                if redirect["hops"]:
                    result = redirect["hops"][-1]["http"]

            if result["http_status"] not in args.require_status:
                failed.append(f"{protocol}: unexpected HTTP status")

    if expected:
        for protocol, result in results.items():
            if result["outcome"] == "error":
                unresolved.append(f"{protocol}: provider not evaluated")

        kind, key = expected
        attribution = report["attribution"]

        if kind == "networks":
            if (
                attribution["state"] == "VERIFIED"
                and attribution["provider"] == key
            ):
                pass
            elif attribution["state"] == "VERIFIED":
                failed.append("expected delivery network not observed")
            else:
                unresolved.append("expected network not conclusively verified")
        else:
            paths = [
                path for path in attribution["paths"].values()
                if path["state"] != "NOT_OBSERVED"
            ]

            if not paths or not all(
                any(
                    service["provider"] == key
                    and service["state"] == "VERIFIED"
                    for service in path["services"]
                )
                for path in paths
            ):
                unresolved.append("expected service not conclusively verified")

    if args.follow_redirects:
        for protocol, redirect in report.get("redirects", {}).items():
            if redirect["state"] not in (
                "complete", "not_redirect", "not_observed"
            ):
                message = f"{protocol}: redirect chain incomplete"

                if message not in unresolved:
                    unresolved.append(message)

    if report.get("runtime", {}).get("deadline_reached"):
        unresolved.append("investigation deadline reached")

    code = 20 if failed else 10 if unresolved else 0

    return {
        "exit_code": code,
        "failed": failed,
        "unresolved": unresolved,
    }


def http_signals(result):
    # distinguish absent signals from unobserved responses
    if not usable(result):
        return {
            "http3_advertised": None,
            "redirect_status": None,
            "access_or_rate_limit_status": None,
            "challenge_indicated": None,
        }

    status = result["http_status"]
    headers = result["headers"]

    return {
        "http3_advertised": advertises_h3(headers),
        "redirect_status": (
            status if status in REDIRECT_CODES
            else None
        ),
        "access_or_rate_limit_status": (
            status if status in (401, 403, 407, 429)
            else None
        ),
        "challenge_indicated": any(
            "challenge" in value.lower()
            for value in headers.get("cf-mitigated", [])
        ),
    }


def numeric_metrics(metrics):
    # use numbers rather than numeric strings in JSON reports
    output = dict.fromkeys(METRICS)
    output.update(metrics)

    for key, value in metrics.items():
        if value == "":
            output[key] = None
        elif key.startswith("time_"):
            output[key] = float(value)
        elif key in (
            "http_code", "remote_port", "size_download",
            "ssl_verify_result",
        ):
            output[key] = int(value)

    return output


def investigate(args, host, url, engine, registry):
    started = datetime.datetime.now(datetime.timezone.utc)
    monotonic_start = time.monotonic()

    dns_cache = {}
    include_sensitive = getattr(args, "include_sensitive_header_values", False)
    include_values = getattr(args, "include_header_values", False) or include_sensitive

    def dns_for(name):
        if name not in dns_cache:
            try:
                ipaddress.ip_address(name)
            except ValueError:
                dns_cache[name] = collect_dns(name, args.resolver)
            else:
                dns_cache[name] = {}

        return dns_cache[name]

    def probe(target, protocol):
        if protocol not in engine["protocols"]:
            result = skipped(protocol, "local curl lacks protocol support")
        elif protocol == "h3" and not target.startswith("https://"):
            result = skipped(protocol, "HTTP/3 requires HTTPS")
        elif budget_remaining() <= 0.1:
            result = skipped(protocol, MEASUREMENT_BUDGET_ERROR)
        else:
            result = measure_http(
                engine["path"], target, protocol,
                resolver=args.resolver,
                family=args.family,
                connect_timeout=args.connect_timeout,
                max_time=args.max_time,
            )

        # keep raw redirect locations only during collection
        locations = result["headers"].get("location", [])

        raw_headers = result["headers"]
        result["headers"] = filter_headers(raw_headers, registry)
        result["header_inventory"] = header_inventory(
            raw_headers, result["headers"],
            include_values=include_values,
            observed=usable(result),
            include_sensitive=include_sensitive,
        )

        result["signals"] = http_signals(result)

        return result, locations

    results = {}
    initial_locations = {}
    redirects = {}
    observations = []
    observation_hosts = {}

    def remember(name, result):
        observations.append(result)
        observation_hosts.setdefault(name, []).append(result)

    # Initial measurements take priority over independent DNS collection and
    # optional redirect chains. Leave a small forward-DNS reserve for names;
    # redistribute unused probe time without introducing concurrency.
    try:
        ipaddress.ip_address(host)
        dns_reserve = 0
    except ValueError:
        dns_reserve = min(INITIAL_DNS_RESERVE_MAX, budget_remaining() / 4)
    eligible = sum(protocol in engine["protocols"] and
                   (protocol != "h3" or url.startswith("https://"))
                   for protocol in args.protocols)
    with investigation_budget(max(0, budget_remaining() - dns_reserve)):
        for protocol in args.protocols:
            if protocol in engine["protocols"] and (protocol != "h3" or url.startswith("https://")):
                with investigation_budget(budget_remaining() / eligible):
                    result, locations = probe(url, protocol)
                eligible -= 1
            else:
                result, locations = probe(url, protocol)
            results[protocol] = result
            initial_locations[protocol] = locations
            remember(host, result)

    dns = dns_for(host)
    for protocol in args.protocols:
        result = results[protocol]
        locations = initial_locations[protocol]
        redirect = {
            "state": "not_observed" if not usable(result)
                     else "not_redirect",
            "destination": None,
            "hops": [],
            "reason": None,
        }

        redirects[protocol] = redirect

        current = url
        visited = {url}

        while usable(result) and result["http_status"] in REDIRECT_CODES:
            try:
                next_host, destination = redirect_target(
                    current, locations, normalize_target,
                    allow_cross_origin=True,
                )

                redirect["destination"] = public_url(destination)

                if not args.follow_redirects:
                    redirect["state"] = "not_followed"
                    break

                next_host, destination = redirect_target(
                    current, locations, normalize_target,
                    allow_cross_origin=args.allow_cross_origin,
                )

            except ValueError as exc:
                redirect["state"] = "blocked"
                redirect["reason"] = str(exc)
                break

            if destination in visited:
                redirect["state"] = "loop"
                break

            if len(redirect["hops"]) >= MAX_REDIRECTS:
                redirect["state"] = "limit"
                break

            if budget_remaining() <= 0:
                redirect["state"] = "deadline"
                break

            visited.add(destination)

            dns_for(next_host)

            result, locations = probe(destination, protocol)

            remember(next_host, result)

            redirect["hops"].append({
                "target": next_host,
                "url": public_url(destination),
                "http": result,
            })

            current = destination

            if not usable(result):
                redirect["state"] = ("deadline" if result.get("error") == MEASUREMENT_BUDGET_ERROR
                                     else "error")
                break

            if result["http_status"] not in REDIRECT_CODES:
                redirect["state"] = "complete"
                break

    # Enrich actual curl-reported peers, including failed transfers. Give
    # usable responses priority under the existing lookup and time limits.
    address_context = {}
    hosts_with_peers = set()
    for name, transfers in observation_hosts.items():
        for result in transfers:
            if result["outcome"] == "skipped":
                continue
            raw_ip = result["metrics"].get("remote_ip")
            if not raw_ip:
                continue
            try:
                ip = str(ipaddress.ip_address(raw_ip))
            except ValueError:
                continue
            hosts_with_peers.add(name)
            context = address_context.setdefault(ip, {
                "usable_response": False, "failed_response": False,
            })
            context["usable_response" if usable(result) else "failed_response"] = True

    # Use linked forward answers only for attempted hosts with no peer.
    # DNS resolution is not proof that a connection reached an address.
    dns_address_context = {}
    for name, transfers in observation_hosts.items():
        if name in hosts_with_peers or not any(
            result["outcome"] != "skipped" and not usable(result) for result in transfers
        ):
            continue
        for kind, version in (("A", 4), ("AAAA", 6)):
            mapping = dns_cache.get(name, {}).get(kind, {})
            if (args.family not in (None, version) or mapping.get("status") != "NOERROR"
                    or mapping.get("issue") or not mapping.get("chain")
                    or mapping["chain"][0] != name):
                continue
            for raw_ip in mapping.get("addresses", []):
                try:
                    address = ipaddress.ip_address(raw_ip)
                except ValueError:
                    continue
                if address.version != version or "%" in str(address):
                    continue
                names = dns_address_context.setdefault(str(address), [])
                if name not in names:
                    names.append(name)

    ips = sorted(address_context, key=lambda ip: (
        not address_context[ip]["usable_response"], ip
    ))
    ips.extend(ip for ip in sorted(dns_address_context) if ip not in address_context)
    network = collect_network(
        ips, args.resolver, lookup_asn=not args.no_asn
    )
    # Both provenance maps share one bounded enrichment pass. Only actual
    # usable response paths are eligible for attribution.
    network["address_context"] = address_context
    network["dns_address_context"] = dns_address_context

    attribution = attribute(
        host, results, dns, network, registry
    )

    for path in attribution["paths"].values():
        path["evidence_matrix"] = evidence_matrix(path)

    # never mix evidence from redirect destinations
    for protocol, redirect in redirects.items():
        for hop in redirect["hops"]:
            hop["dns"] = dns_for(hop["target"])
            hop["attribution"] = attribute_path(
                hop["target"], hop["http"], hop["dns"], network, registry
            )
            hop["attribution"]["evidence_matrix"] = evidence_matrix(hop["attribution"])

    for result in observations:
        result["metrics"] = numeric_metrics(result["metrics"])

    return {
        "schema_version": 1,
        "registry": {
            "schema_version": registry["schema_version"],
            "sha256": hashlib.sha256(
                json.dumps(
                    registry, sort_keys=True,
                    separators=(",", ":")
                ).encode("utf-8")
            ).hexdigest(),
        },
        "units": {"time_*": "seconds", "size_download": "bytes"},
        "version": __version__,
        "timestamp_utc": started.isoformat().replace("+00:00", "Z"),
        "target": host,
        "url": public_url(url),
        "query_present": bool(urlsplit(url).query),
        "engine": engine,
        "policy": {
            "resolver": args.resolver or "system",
            "address_family": args.family or "auto",
            "max_body_bytes": DEFAULT_MAX_BODY,
            "connect_timeout_seconds": args.connect_timeout,
            "request_timeout_seconds": args.max_time,
            "deadline_seconds": args.deadline,
            "measurement_order": "initial_http_then_dns_then_redirects_then_network",
            "initial_dns_reserve_seconds": round(dns_reserve, 3),
            "asn_lookup": not args.no_asn,
            "dns_timeout_seconds": DNS_TIMEOUT,
            "dns_retry_timeout_seconds": DNS_RETRY_TIMEOUT,
            "dns_max_attempts": 2,
            "additional_header_values": include_values,
            "sensitive_header_values": include_sensitive,
            "redirect_policy": (
                "follow" if args.follow_redirects else "report_only"
            ),
            "allow_cross_origin": args.allow_cross_origin,
            "max_redirects": MAX_REDIRECTS,
            "requested_protocols": args.protocols,
            "required_protocols": sorted(
                set(args.require_protocol)
                | ({"h3"} if args.require_h3 else set())
            ),
            "required_status_codes": args.require_status,
            "expected_provider": args.expected_provider,
        },
        "runtime": {
            "elapsed_seconds": round(
                time.monotonic() - monotonic_start, 6
            ),
            "deadline_reached": budget_remaining() <= 0,
        },
        "dns": dns,
        "http": results,
        "network": network,
        "attribution": attribution,
        "redirects": redirects,
        "total_body_bytes": sum(
            result["metrics"].get("size_download") or 0
            for result in observations
        ),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="whoserves",
        description="Discover who's serving an Internet endpoint.",
    )

    parser.add_argument("target", nargs="?")
    parser.add_argument("--version", action="version",
                        version=__version__)
    parser.add_argument("--doctor", action="store_true")
    parser.add_argument("--list-providers", action="store_true")
    parser.add_argument("--curl", default="curl")
    parser.add_argument("--resolver")
    parser.add_argument("--no-asn", action="store_true")
    parser.add_argument("--follow-redirects", action="store_true")
    parser.add_argument("--allow-cross-origin", action="store_true")
    parser.add_argument("--deadline", type=int, default=60)
    parser.add_argument("--protocols", default="h1,h2,h3")
    parser.add_argument("--require-h3", action="store_true")
    parser.add_argument("--require-protocol", action="append",
                        choices=PROTOCOLS, default=[])
    parser.add_argument("--require-status", action="append",
                        type=int, default=[])
    parser.add_argument("--expected-provider", "--expected-cdn")
    parser.add_argument("--connect-timeout", type=int, default=5)
    parser.add_argument("--max-time", type=int, default=15)

    formats = parser.add_mutually_exclusive_group()
    formats.add_argument("-v", "--verbose", action="store_true")
    formats.add_argument("--json", action="store_true")
    parser.add_argument("--include-header-values", action="store_true",
                        help="include additional response header values in JSON; review for sensitive data")

    parser.add_argument("--include-sensitive-header-values", action="store_true",
                        help="WARNING: export all captured usable response header values in JSON, including secrets; implies --include-header-values")

    families = parser.add_mutually_exclusive_group()
    families.add_argument("--ipv4", dest="family",
                          action="store_const", const=4)
    families.add_argument("--ipv6", dest="family",
                          action="store_const", const=6)

    args = parser.parse_args(argv)
    if (args.include_header_values or args.include_sensitive_header_values) and (
            not args.json or args.doctor or args.list_providers):
        parser.error("header value export requires investigation --json")

    try:
        registry = load_registry()

        if args.list_providers:
            for kind in ("networks", "services"):
                print(kind.upper())
                for key, profile in registry[kind].items():
                    print(f"  {key:18} {profile['display']}")
            return 0

        if not args.target and not args.doctor:
            parser.error("a hostname or URL is required")

        if args.doctor:
            engine = curl_capabilities(args.curl)
            if args.json:
                print(json.dumps(engine, indent=2))
            else:
                for key, value in engine.items():
                    print(f"{key}: {value}")
            return 0 if engine["dig_available"] else 30

        args.protocols = list(dict.fromkeys(
            args.protocols.split(",")
        ))

        if not all(p in PROTOCOLS for p in args.protocols):
            parser.error("protocols must be h1, h2 or h3")

        required = set(args.require_protocol)

        if args.require_h3:
            required.add("h3")

        if not required.issubset(args.protocols):
            parser.error("required protocol must also be selected")

        if not 1 <= args.connect_timeout <= args.max_time <= 60:
            parser.error("timeouts must satisfy 1 <= connect <= max <= 60")

        if any(not 200 <= code <= 599 for code in args.require_status):
            parser.error("required HTTP status must be between 200 and 599")

        if not 1 <= args.deadline <= 300:
            parser.error("deadline must be between 1 and 300 seconds")

        if args.allow_cross_origin and not args.follow_redirects:
            parser.error("--allow-cross-origin requires --follow-redirects")

        try:
            host, url = normalize_target(args.target)
            expected = (
                expected_provider(args.expected_provider, registry)
                if args.expected_provider else None
            )
            if args.resolver:
                args.resolver = str(ipaddress.ip_address(args.resolver))
        except ValueError as exc:
            parser.error(str(exc))

        engine = curl_capabilities(args.curl)
        if not engine["dig_available"]:
            raise ValueError("dig is required")
        if args.resolver and not engine["custom_dns"]:
            raise ValueError("selected curl does not support custom DNS servers")

        if args.include_sensitive_header_values:
            print("WARNING: sensitive response header export enabled; JSON may contain "
                  "cookies, credentials, tokens and raw redirect URLs. Protect the output "
                  "and review before sharing or ingestion.", file=sys.stderr)

        with investigation_budget(args.deadline):
            report = investigate(args, host, url, engine, registry)
        report["qualification"] = evaluate(report, args, expected)

        if args.json:
            print(json.dumps(report, separators=(",", ":"), allow_nan=False))
        else:
            print(render(report, verbose=args.verbose))

        return report["qualification"]["exit_code"]

    except (OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as exc:
        # escape control characters in diagnostic messages
        print("whoserves: " + ascii(str(exc)), file=sys.stderr)
        return 30

"""Collect DNS and network attribution evidence."""

import ipaddress
import re
import shlex
import subprocess
import time

from whoserves.asn import parse_origin, parse_description
from whoserves.process import budget_remaining, run_bounded


MAX_IP_LOOKUPS = 8
MAX_AS_LOOKUPS = 8

RECORD_TYPES = {"A", "AAAA", "CNAME", "PTR", "TXT"}


def dns_name(name):
    # validate names before passing them to dig
    name = name.removesuffix(".").lower()

    if not name or len(name) > 253:
        raise ValueError("invalid DNS name")

    for label in name.split("."):
        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            label,
        ):
            raise ValueError("invalid DNS label")

    return name


def parse_answer(output):
    # retain DNS status, record owner, TTL and value
    statuses = re.findall(r"^;;[^\n]*\bstatus:\s*([A-Z]+),", output, re.MULTILINE)

    if len(statuses) != 1:
        raise ValueError("missing or ambiguous DNS response status")

    if any("tc" in flags.split() for flags in re.findall(
        r"^;; flags: ([^;\n]*)", output, re.MULTILINE
    )):
        raise ValueError("truncated DNS response")

    answers = []

    for line in output.splitlines():
        if not line or line.startswith(";"):
            continue

        fields = line.split(None, 4)

        if len(fields) != 5:
            continue

        owner, ttl, record_class, kind, value = fields

        if record_class != "IN" or kind not in RECORD_TYPES:
            continue

        if not re.fullmatch(r"[0-9]{1,10}", ttl) or int(ttl) > 4294967295:
            continue

        answers.append({
            "name": owner.removesuffix(".").lower(),
            "ttl": int(ttl),
            "type": kind,
            "value": value,
        })

    return {
        "status": statuses[0],
        "answers": answers,
        "error": None,
    }


DNS_TIMEOUT = 2
DNS_RETRY_TIMEOUT = 3


def _query_once(command, name, kind, timeout):
    # Keep errors bounded and sanitized; never export dig stdout/stderr on failure.
    rc = None
    error_kind = None
    try:
        rc, stdout, _ = run_bounded(
            command + [f"+time={timeout}"], timeout=timeout + 3
        )
        if rc != 0:
            error_kind = "no_reply" if rc == 9 else "dig_exit"
            raise ValueError(f"dig exit code {rc}")

        response = parse_answer(stdout)
        if kind in ("PTR", "TXT"):
            # do not use unrelated record owners as evidence
            response["answers"] = [
                record for record in response["answers"]
                if record["name"] == name and record["type"] == kind
            ]
        return response, rc, None

    except (TimeoutError, subprocess.TimeoutExpired):
        error = "DNS query timed out"
        error_kind = "timeout"
    except OSError:
        error = "unable to execute dig"
        error_kind = "execution"
    except ValueError as exc:
        error = str(exc)
        if error_kind is None:
            error_kind = "invalid_output"

    return {"status": "ERROR", "answers": [], "error": error}, rc, error_kind


def query(name, kind, resolver=None):
    name = dns_name(name)

    if kind not in RECORD_TYPES:
        raise ValueError("unsupported DNS record type")

    # Ignore local dig configuration. Each invocation has one dig attempt;
    # run_bounded also enforces the remaining investigation budget.
    command = ["dig", "-r"]
    if resolver:
        command.append("@" + str(ipaddress.ip_address(resolver)))
    command.extend([
        "-q", name + ".", "-t", kind, "+nosearch", "+tries=1",
        "+noall", "+comments", "+answer",
    ])

    attempts = []
    skipped = None
    response = {"status": "ERROR", "answers": [],
                "error": "investigation deadline reached"}
    for timeout in (DNS_TIMEOUT, DNS_RETRY_TIMEOUT):
        if budget_remaining() <= 0:
            skipped = "investigation deadline reached"
            break
        started = time.monotonic()
        response, rc, error_kind = _query_once(command, name, kind, timeout)
        attempts.append({
            "status": response["status"], "error": response["error"],
            "error_kind": error_kind, "dig_exit_code": rc,
            "timeout_seconds": timeout,
            "elapsed_seconds": round(time.monotonic() - started, 6),
        })
        if not (response["status"] == "SERVFAIL"
                or error_kind in ("no_reply", "timeout")):
            break

    return {
        **response,
        "attempt_count": len(attempts),
        "attempts": attempts,
        # A valid negative response is a recovered query, not recovered records.
        "retry_recovered": len(attempts) == 2 and response["status"] in (
            "NOERROR", "NXDOMAIN"
        ),
        "attempt_skipped_reason": skipped,
    }


def delivery_mapping(host, response, kind):
    # follow only CNAME records belonging to this DNS path
    chain = [host]
    addresses = []
    issue = None

    if response["status"] != "NOERROR":
        return {
            "chain": chain,
            "addresses": addresses,
            "issue": response["status"],
        }

    records = response["answers"]

    for _ in range(12):
        current = chain[-1]

        aliases = {
            record["value"].lower()
            for record in records
            if record["type"] == "CNAME"
            and record["name"] == current
        }

        if not aliases:
            break

        if len(aliases) != 1:
            issue = "conflicting CNAME records"
            break

        if any(record["name"] == current and record["type"] in ("A", "AAAA")
               for record in records):
            issue = "CNAME conflicts with address records"
            break

        try:
            alias = dns_name(next(iter(aliases)))
        except ValueError:
            issue = "invalid CNAME target"
            break

        if alias in chain:
            issue = "CNAME loop"
            break

        chain.append(alias)
    else:
        issue = "CNAME hop limit reached"

    if not issue:
        for record in records:
            if record["type"] != kind:
                continue

            if record["name"] != chain[-1]:
                continue

            try:
                address = ipaddress.ip_address(record["value"])

                expected = 4 if kind == "A" else 6

                if address.version == expected and "%" not in str(address):
                    addresses.append(str(address))

            except ValueError:
                continue

    return {
        "chain": chain,
        "addresses": list(dict.fromkeys(addresses)),
        "issue": issue,
    }


def collect_dns(host, resolver=None):
    host = dns_name(host)
    results = {}

    # recursive A and AAAA answers normally include CNAME records
    for kind in ("A", "AAAA"):
        response = query(host, kind, resolver)

        results[kind] = {
            **response,
            **delivery_mapping(host, response, kind),
        }

    return results


def origin_query_name(ip):
    # reverse IPv4 octets or IPv6 nibbles for Team Cymru
    address = ipaddress.ip_address(ip)

    if address.version == 4:
        reversed_ip = address.reverse_pointer.removesuffix(
            ".in-addr.arpa"
        )
        return reversed_ip + ".origin.asn.cymru.com"

    reversed_ip = address.reverse_pointer.removesuffix(
        ".ip6.arpa"
    )
    return reversed_ip + ".origin6.asn.cymru.com"


def txt_records(response, owner):
    # join strings belonging to the same TXT record
    if response["status"] != "NOERROR":
        return

    for record in response["answers"]:
        if record["type"] == "TXT" and record["name"] == owner:
            try:
                yield "".join(shlex.split(record["value"]))
            except ValueError:
                continue


def collect_network(ips, resolver=None, lookup_asn=True):
    results = {
        "addresses": {},
        "descriptions": {},
        "skipped": [],
    }

    # normalize and deduplicate addresses across protocols
    addresses = list(dict.fromkeys(
        str(ipaddress.ip_address(ip)) for ip in ips
    ))

    for ip in addresses:
        address = ipaddress.ip_address(ip)

        # avoid sending private addresses to external lookup services
        if not address.is_global or address.is_multicast:
            results["skipped"].append({
                "ip": ip,
                "reason": "not a public unicast address",
            })
            continue

        if len(results["addresses"]) >= MAX_IP_LOOKUPS:
            results["skipped"].append({
                "ip": ip,
                "reason": "IP lookup limit reached",
            })
            continue

        evidence = {
            "ptr": query(address.reverse_pointer, "PTR", resolver),
            "origin_lookup": None,
            "origins": [],
            "parse_errors": 0,
        }

        results["addresses"][ip] = evidence

        if not lookup_asn:
            continue

        origin = query(
            origin_query_name(ip), "TXT", resolver
        )

        evidence["origin_lookup"] = origin

        for record in txt_records(origin, origin_query_name(ip)):
            try:
                parsed = parse_origin(ip, record)
            except ValueError:
                evidence["parse_errors"] += 1
                continue

            evidence["origins"].append(parsed)

            for asn in parsed["asns"]:
                descriptions = results["descriptions"]

                # look up each AS description only once per run
                if asn in descriptions:
                    continue

                if len(descriptions) >= MAX_AS_LOOKUPS:
                    continue

                response = query(
                    f"as{asn}.asn.cymru.com",
                    "TXT",
                    resolver,
                )

                description = None

                for value in txt_records(response, f"as{asn}.asn.cymru.com"):
                    try:
                        description = parse_description(asn, value)
                        break
                    except ValueError:
                        continue

                descriptions[asn] = {
                    "lookup": response,
                    "description": description,
                }

    return results

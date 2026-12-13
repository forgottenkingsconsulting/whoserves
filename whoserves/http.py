"""Interpret HTTP measurement results."""

DEFAULT_MAX_BODY = 65536

HTTP_VERSIONS = {
    "1": "h1.0",
    "1.0": "h1.0",
    "1.1": "h1",
    "2": "h2",
    "3": "h3",
}


def classify_result(requested, rc, metrics, headers_complete,
                    limit_confirmed=False):
    # normalize the protocol reported by curl
    version = str(metrics.get("http_version", ""))
    negotiated = HTTP_VERSIONS.get(version)
    status = int(metrics.get("http_code") or 0)

    # a final HTTP response must have complete headers
    received = headers_complete and 200 <= status <= 599

    # distinguish an intentional body limit from a transfer error
    if rc == 63 and received and limit_confirmed:
        outcome = "body_limited"
    elif rc == 0 and received:
        outcome = "response"
    else:
        outcome = "error"

    # receiving an HTTP error status still confirms protocol support
    return {
        "requested_protocol": requested,
        "negotiated_protocol": negotiated,
        "protocol_matched": (
            negotiated == requested if negotiated else None
        ),
        "http_status": status if status else None,
        "curl_exit_code": rc,
        "response_received": received,
        "outcome": outcome,
        "body_limited": outcome == "body_limited",
    }


import ipaddress
import json
import math
import re
import subprocess
from urllib.parse import urlsplit

from whoserves.process import run_bounded, budget_remaining


PROTOCOL_FLAGS = {
    "h1": "--http1.1",
    "h2": "--http2",
    "h3": "--http3-only",
}

METRICS = (
    "http_code",
    "http_version",
    "remote_ip",
    "remote_port",
    "time_namelookup",
    "time_connect",
    "time_appconnect",
    "time_pretransfer",
    "time_starttransfer",
    "time_total",
    "size_download",
    "ssl_verify_result",
)

METRICS_MARKER = "\nWHOSERVES_METRICS\n"


def recover_capture(output):
    """Retain validated fields; any capture defect prevents a usable response."""
    raw, marker, values = output.rpartition(METRICS_MARKER)
    issues = []
    if not marker:
        issues.append("missing_metrics_marker")
        # Only recover a complete header JSON object, not arbitrary fragments.
        raw, values = output, ""

    # Duplicate JSON names are ambiguous, even if the values happen to agree.
    def unique_headers(pairs):
        result = {}
        for key, value in pairs:
            key = key.lower() if key.isascii() else key
            result[key] = None if key in result else value
        return result

    headers = {}
    try:
        parsed = json.loads(raw, object_pairs_hook=unique_headers)
        if not isinstance(parsed, dict):
            raise ValueError("invalid header object")
        for name, items in parsed.items():
            if (re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+", name)
                    and isinstance(items, list)
                    and all(isinstance(item, str) for item in items)):
                headers[name] = items
            elif "invalid_header_entry" not in issues:
                issues.append("invalid_header_entry")
    except (ValueError, RecursionError):
        issues.append("invalid_header_object")

    metrics = {}
    seen = set()
    for line in values.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in METRICS:
            continue
        if key in seen:
            metrics.pop(key, None)
            issue = f"duplicate_metric:{key}"
            if issue not in issues:
                issues.append(issue)
            continue
        seen.add(key)
        try:
            if key.startswith("time_"):
                if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", value):
                    raise ValueError
                number = float(value)
                if not math.isfinite(number) or not math.isfinite(number * 1000):
                    raise ValueError
            elif key == "remote_ip":
                if value:
                    ipaddress.ip_address(value)
                    if "%" in value:
                        raise ValueError
            elif key == "http_version":
                if value not in HTTP_VERSIONS and value not in ("", "0"):
                    raise ValueError
            elif key == "remote_port" and value in ("-1", "0", ""):
                value = ""
            else:
                if not value.isascii() or not value.isdigit() or len(value) > 20:
                    raise ValueError
                number = int(value)
                if key == "remote_port" and not 1 <= number <= 65535:
                    raise ValueError
                if key == "http_code" and number != 0 and not 100 <= number <= 599:
                    raise ValueError
            metrics[key] = value
        except ValueError:
            issues.append(f"invalid_metric:{key}")

    for key in METRICS:
        if key not in seen:
            issues.append(f"missing_metric:{key}")

    final_status = 200 <= int(metrics.get("http_code") or 0) <= 599
    if final_status and (not metrics.get("remote_ip")
                         or not metrics.get("remote_port")
                         or metrics.get("http_version") not in HTTP_VERSIONS):
        issues.append("invalid_connected_endpoint")
    return metrics, headers, final_status and not issues, issues


def parse_capture(output):
    """Strict capture validation for callers requiring a complete structure."""
    metrics, headers, complete, issues = recover_capture(output)
    if issues:
        raise ValueError("invalid or incomplete curl capture")
    return metrics, headers, complete


def body_limit_reached(metrics, headers):
    # check the downloaded bytes or the declared body length
    if int(metrics.get("size_download") or 0) >= DEFAULT_MAX_BODY:
        return True

    lengths = headers.get("content-length", [])

    try:
        sizes = {int(value) for value in lengths}
    except ValueError:
        return False

    return len(sizes) == 1 and next(iter(sizes)) > DEFAULT_MAX_BODY


def curl_error(rc):
    # avoid reporting arbitrary text reflected in curl stderr
    messages = {
        3: "invalid URL", 5: "proxy resolution failed",
        6: "host resolution failed", 7: "connection failed",
        18: "partial transfer", 28: "transfer timed out",
        35: "TLS handshake failed", 52: "empty server response",
        55: "send failed", 56: "receive failed",
        60: "certificate verification failed", 63: "unconfirmed body limit",
        77: "CA certificate configuration error", 92: "HTTP/2 error",
        95: "HTTP/3 error", 96: "QUIC connection error",
    }
    return messages.get(rc, f"curl exit {rc}" if rc else "invalid HTTP response")


def measure_http(curl, url, protocol, resolver=None,
                 family=None, connect_timeout=5, max_time=15):
    # accept only HTTP and HTTPS URLs without credentials
    if any(c.isspace() or ord(c) < 32 for c in url):
        raise ValueError("invalid URL")

    target = urlsplit(url)

    if (
        target.scheme not in ("http", "https")
        or not target.hostname
        or target.username is not None
        or target.password is not None
        or "\\" in url
    ):
        raise ValueError("invalid HTTP URL")

    # the caller must select a curl build supporting the body limit
    writeout = "%{header_json}" + METRICS_MARKER + "".join(
        f"{key}=%{{{key}}}\n" for key in METRICS
    )

    # Leave time for curl's write-out and process cleanup instead of relying
    # on the outer timeout to terminate a transfer before evidence is written.
    remaining = budget_remaining()
    effective_max = max_time
    if remaining < max_time + 0.1:
        effective_max = max(0, math.floor((remaining - 0.1) * 1000) / 1000)
    effective_connect = min(connect_timeout, effective_max)
    if effective_max <= 0:
        result = classify_result(protocol, None, {}, False)
        result.update(outcome="skipped", metrics={}, headers={}, error="insufficient measurement budget remaining",
                      effective_max_time_seconds=0, effective_connect_timeout_seconds=0,
                      budget_limited=True)
        return result

    command = [
        curl,
        "--disable",
        PROTOCOL_FLAGS[protocol],
        "--globoff",
        "--proto", "=http,https",
        "--noproxy", "*",
        "--silent",
        "--show-error",
        "--connect-timeout", str(effective_connect),
        "--max-time", str(effective_max),
        "--max-filesize", str(DEFAULT_MAX_BODY),
        "--output", "/dev/null",
        "--write-out", writeout,
        "--url", url,
    ]

    if resolver:
        command.extend(["--dns-servers", resolver])

    if family == 4:
        command.append("--ipv4")
    elif family == 6:
        command.append("--ipv6")

    try:
        rc, stdout, _ = run_bounded(
            command, timeout=effective_max + 5
        )
        metrics, headers, complete, issues = recover_capture(stdout)

        result = classify_result(
            protocol, rc, metrics, complete,
            limit_confirmed=(
                rc == 63 and complete and body_limit_reached(metrics, headers)
            ),
        )

        tls_failed = (
            target.scheme == "https" and complete
            and metrics.get("ssl_verify_result") != "0"
        )
        if tls_failed:
            result["outcome"] = "error"
            result["response_received"] = False
            result["body_limited"] = False

        if target.scheme == "http":
            metrics["time_appconnect"] = ""
            metrics["ssl_verify_result"] = ""

        result["metrics"] = metrics
        result["headers"] = headers
        result["error"] = None
        result["capture_issues"] = issues
        if result["outcome"] == "error":
            result["error"] = (
                "certificate verification failed" if tls_failed
                else "invalid or incomplete curl capture" if rc == 0 and issues
                else curl_error(rc)
            )

    except (
        OSError, TimeoutError, ValueError, subprocess.TimeoutExpired
    ) as exc:
        result = classify_result(protocol, None, {}, False)
        result["metrics"] = {}
        result["headers"] = {}
        # exceptions may contain the URL or reflected response data
        if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
            result["error"] = "measurement timed out"
        elif isinstance(exc, OSError):
            result["error"] = "curl execution failed"
        else:
            result["error"] = "invalid or oversized curl capture"

    result["effective_max_time_seconds"] = effective_max
    result["effective_connect_timeout_seconds"] = effective_connect
    result["budget_limited"] = effective_max < max_time
    return result

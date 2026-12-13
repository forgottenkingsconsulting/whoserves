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
import subprocess
from urllib.parse import urlsplit

from whoserves.process import run_bounded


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


def parse_capture(output):
    # separate curl's JSON headers from its timing metrics
    raw, marker, values = output.rpartition(METRICS_MARKER)

    if not marker:
        raise ValueError("missing curl metrics")

    headers = json.loads(raw)

    # validate the structure returned by curl
    if not isinstance(headers, dict) or any(
        not isinstance(items, list)
        or not all(isinstance(item, str) for item in items)
        for items in headers.values()
    ):
        raise ValueError("invalid HTTP header data")

    metrics = {}

    for line in values.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in METRICS:
            if key in metrics:
                raise ValueError("duplicate curl metric")
            metrics[key] = value

    if set(metrics) != set(METRICS):
        raise ValueError("incomplete curl metrics")

    # reject malformed numeric values before reporting them
    for key in METRICS:
        if key.startswith("time_"):
            number = float(metrics[key])
            if not math.isfinite(number) or number < 0:
                raise ValueError("invalid curl timing")
        elif key in ("http_code", "remote_port", "size_download",
                     "ssl_verify_result"):
            if key == "remote_port" and metrics[key] in ("-1", "0", ""):
                continue
            if not metrics[key].isascii() or not metrics[key].isdigit():
                raise ValueError("invalid numeric curl metric")

    status = int(metrics["http_code"])
    if not 200 <= status <= 599:
        if metrics["remote_ip"]:
            ipaddress.ip_address(metrics["remote_ip"])
        if metrics["remote_port"] in ("-1", "0"):
            metrics["remote_port"] = ""
        return metrics, headers, False

    # status alone is not proof of a connected HTTP endpoint
    ipaddress.ip_address(metrics["remote_ip"])
    if (metrics["http_version"] not in HTTP_VERSIONS
            or not 1 <= int(metrics["remote_port"] or 0) <= 65535):
        raise ValueError("invalid connected endpoint")

    return metrics, headers, True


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

    command = [
        curl,
        "--disable",
        PROTOCOL_FLAGS[protocol],
        "--globoff",
        "--proto", "=http,https",
        "--noproxy", "*",
        "--silent",
        "--show-error",
        "--connect-timeout", str(connect_timeout),
        "--max-time", str(max_time),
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
            command, timeout=max_time + 5
        )
        metrics, headers, complete = parse_capture(stdout)

        result = classify_result(
            protocol, rc, metrics, complete,
            limit_confirmed=(
                rc == 63 and body_limit_reached(metrics, headers)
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
        if result["outcome"] == "error":
            result["error"] = (
                "certificate verification failed" if tls_failed else curl_error(rc)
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

    return result

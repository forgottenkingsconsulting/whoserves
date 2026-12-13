"""Resolve and validate HTTP redirect destinations."""

from urllib.parse import urljoin, urlsplit, urlunsplit


REDIRECT_CODES = {301, 302, 303, 307, 308}
MAX_REDIRECTS = 5


def public_url(url):
    # omit query strings and fragments from reports
    parts = urlsplit(url)
    return urlunsplit((
        parts.scheme, parts.netloc, parts.path, "", ""
    ))


def origin(url):
    parts = urlsplit(url)
    port = parts.port or (
        443 if parts.scheme == "https" else 80
    )
    return parts.scheme, parts.hostname, port


def redirect_target(current, locations, normalize,
                    allow_cross_origin=False):
    # reject missing or ambiguous destinations
    if len(locations) != 1:
        raise ValueError("missing or ambiguous Location header")

    location = locations[0]

    if not location or any(
        c.isspace() or not c.isprintable()
        for c in location
    ):
        raise ValueError("invalid redirect destination")

    resolved = urljoin(current, location)

    if urlsplit(resolved).scheme not in ("http", "https"):
        raise ValueError("unsupported redirect scheme")

    host, target = normalize(resolved)

    old = origin(current)
    new = origin(target)

    # never downgrade an encrypted connection
    if old[0] == "https" and new[0] == "http":
        raise ValueError("HTTPS downgrade blocked")

    upgrade = (
        old[0] == "http"
        and new[0] == "https"
        and old[1] == new[1]
        and old[2] == 80
        and new[2] == 443
    )

    if old != new and not upgrade and not allow_cross_origin:
        raise ValueError("cross-origin redirect blocked")

    return host, target

"""Passive subdomain enumeration via HackerTarget's free hostsearch API. Pure HTTP, no key."""
from __future__ import annotations

import urllib.parse

from .http_fetch import fetch

_HOSTSEARCH_URL = "https://api.hackertarget.com/hostsearch/"


def hostnames_for_domain(domain: str, timeout: int = 15) -> set[str]:
    """Every hostname HackerTarget has on file for domain. Rate-limited for anonymous use —
    its own-rate-limit response is plain text (e.g. "API count exceeded"), not an HTTP error."""
    url = f"{_HOSTSEARCH_URL}?{urllib.parse.urlencode({'q': domain})}"
    raw = fetch(url, timeout)
    if raw is None:
        return set()
    hosts: set[str] = set()
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip().lower()
        if not line or "error" in line or "api count exceeded" in line:
            continue
        host = line.split(",", 1)[0].strip()
        if host:
            hosts.add(host)
    return hosts

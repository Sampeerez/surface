"""Mine hostnames out of Certificate Transparency logs via certspotter.com's free API.

A second, independent CT aggregator alongside crt.sh — crt.sh is known to be intermittently slow
or to return a 502 under load (documented in crtsh.py); this gives the same kind of data from a
different source so one being down doesn't cost all CT coverage.
"""
from __future__ import annotations

import json
import urllib.parse

from .http_fetch import fetch

_CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"


def hostnames_for_domain(domain: str, timeout: int = 20) -> set[str]:
    """Every distinct hostname certspotter has seen on a cert covering *.domain."""
    params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
    url = f"{_CERTSPOTTER_URL}?{urllib.parse.urlencode(params)}"
    raw = fetch(url, timeout)
    if raw is None:
        return set()
    try:
        rows = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return set()
    if not isinstance(rows, list):
        return set()
    hosts: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        for name in row.get("dns_names") or []:
            name = str(name).strip().lstrip("*.").lower()
            if name:
                hosts.add(name)
    return hosts

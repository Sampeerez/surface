"""Passive subdomain enumeration via urlscan.io's free public search. Pure HTTP, no key."""
from __future__ import annotations

import json
import urllib.parse

from .http_fetch import fetch

_SEARCH_URL = "https://urlscan.io/api/v1/search/"


def hostnames_for_domain(domain: str, timeout: int = 20) -> set[str]:
    """Every hostname urlscan.io has ever scanned under domain, from its public search index."""
    params = {"q": f"domain:{domain}", "size": "100"}
    url = f"{_SEARCH_URL}?{urllib.parse.urlencode(params)}"
    raw = fetch(url, timeout)
    if raw is None:
        return set()
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return set()
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        return set()
    hosts: set[str] = set()
    for row in results:
        if not isinstance(row, dict):
            continue
        host = (row.get("page") or {}).get("domain")
        if host:
            hosts.add(str(host).strip().lower())
    return hosts

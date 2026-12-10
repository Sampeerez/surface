"""Passive subdomain lookup via rapiddns.io's free aggregated-DNS search.

No JSON API is offered — this scrapes the HTML result table's first column (the hostname is
repeated once per DNS record type, so results are deduped on the way out).
"""
from __future__ import annotations

import re
import urllib.parse

from .http_fetch import fetch

_RAPIDDNS_URL = "https://rapiddns.io/subdomain/"


def hostnames_for_domain(domain: str, timeout: int = 20) -> set[str]:
    """Every distinct hostname rapiddns.io has on file for domain."""
    url = f"{_RAPIDDNS_URL}{urllib.parse.quote(domain)}?full=1"
    raw = fetch(url, timeout)
    if raw is None:
        return set()
    html = raw.decode("utf-8", "replace")
    pattern = re.compile(
        r"<td>\s*([a-zA-Z0-9.-]+\." + re.escape(domain) + r")\s*</td>", re.IGNORECASE
    )
    return {m.group(1).strip().lower() for m in pattern.finditer(html)}

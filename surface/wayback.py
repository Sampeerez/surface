"""Mine hostnames out of the Wayback Machine's CDX index. Pure HTTP — no binary needed."""
from __future__ import annotations

import json
import urllib.parse

from .http_fetch import fetch

_CDX_URL = "https://web.archive.org/cdx/search/cdx"


def hostnames_for_domain(domain: str, timeout: int = 30) -> set[str]:
    """Every distinct hostname the Wayback Machine has ever archived under *.domain."""
    params = {
        "url": f"*.{domain}",
        "output": "json",
        "fl": "original",
        "collapse": "urlkey",
    }
    url = f"{_CDX_URL}?{urllib.parse.urlencode(params)}"
    raw = fetch(url, timeout)
    if raw is None:
        return set()
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return set()
    if not data or len(data) < 2:
        return set()
    # First row is the header (["original"]); every row after is one match.
    hosts: set[str] = set()
    for row in data[1:]:
        if not row:
            continue
        try:
            host = urllib.parse.urlparse(row[0]).hostname
        except ValueError:
            continue
        if host:
            hosts.add(host.lower())
    return hosts


def urls_for_host(host: str, timeout: int = 30, limit: int = 5000) -> list[dict]:
    """Every archived URL under a single host, with its latest snapshot metadata — the input
    to the file-harvesting stage (Milestone 3), not used by the discovery pipeline itself."""
    params = {
        "url": f"{host}/*",
        "output": "json",
        "fl": "original,timestamp,mimetype,statuscode",
        "collapse": "urlkey",
        "limit": str(limit),
    }
    url = f"{_CDX_URL}?{urllib.parse.urlencode(params)}"
    raw = fetch(url, timeout)
    if raw is None:
        return []
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return []
    if not data or len(data) < 2:
        return []
    cols = data[0]
    return [dict(zip(cols, row)) for row in data[1:]]

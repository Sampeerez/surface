"""Mine hostnames out of Certificate Transparency logs via crt.sh. Pure HTTP — no binary needed.

crt.sh is a free public service with no auth, but it is well known to be intermittently slow or
to return a 502 under load (reproduced live while building this) — callers must treat "nothing
came back" as routine, not exceptional, exactly like every other passive source here.
"""
from __future__ import annotations

import json
import urllib.parse

from .http_fetch import fetch

_CRTSH_URL = "https://crt.sh/"


def hostnames_for_domain(domain: str, timeout: int = 30) -> set[str]:
    """Every distinct hostname that has ever appeared on a cert covering *.domain."""
    params = {"q": f"%.{domain}", "output": "json"}
    url = f"{_CRTSH_URL}?{urllib.parse.urlencode(params)}"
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
        name_value = row.get("name_value") or ""
        # A single cert's SANs come newline-separated in one field.
        for name in name_value.splitlines():
            name = name.strip().lstrip("*.").lower()
            if name:
                hosts.add(name)
    return hosts

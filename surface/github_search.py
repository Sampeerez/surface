"""Mine hostnames out of GitHub code search results — config files, CI scripts, hardcoded
API base URLs, etc. that mention the target domain.

Opt-in only: GitHub's code-search endpoint requires authentication for every request (verified
live — an anonymous call returns a plain 401 "Requires authentication", not a rate limit), so
this is only used when the caller supplies a personal access token (free to create, never
required). Without a token, this source contributes nothing and is simply skipped.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request

UA = "surface-recon/0.1 (+https://github.com/Sampeerez/surface)"
_SEARCH_URL = "https://api.github.com/search/code"


def hostnames_for_domain(domain: str, token: str, timeout: int = 20, max_pages: int = 3) -> set[str]:
    """Every *.domain hostname found in the text of matching GitHub code search results."""
    if not token:
        return set()
    hosts: set[str] = set()
    pattern = re.compile(
        r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\." + re.escape(domain), re.IGNORECASE
    )
    headers = {
        "User-Agent": UA,
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github.v3.text-match+json",
    }
    for page in range(1, max_pages + 1):
        params = {"q": domain, "per_page": "100", "page": str(page)}
        url = f"{_SEARCH_URL}?{urllib.parse.urlencode(params)}"
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read().decode("utf-8", "replace"))
        except (urllib.error.URLError, urllib.error.HTTPError, ValueError, TimeoutError, OSError):
            break
        items = data.get("items") or []
        if not items:
            break
        for item in items:
            for match in item.get("text_matches") or []:
                fragment = match.get("fragment") or ""
                hosts |= {m.group(0).lower() for m in pattern.finditer(fragment)}
        if len(items) < 100:
            break
    return hosts

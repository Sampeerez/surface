"""Mine hostnames out of each live host's own page and same-origin JS/CSS.

The one source of coverage no passive API or bruteforce wordlist can ever reach: a hostname that
only exists inside a page's own JS (an API endpoint, a feature-flag host, an internal tool link)
is real and reasonably common, but it was never registered anywhere a CT log or passive-DNS
service would see it, and no wordlist guesses it by luck.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse

from .http_fetch import fetch

_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src=["\']([^"\']+)["\']', re.IGNORECASE)
_LINK_HREF_RE = re.compile(r'<link[^>]+href=["\']([^"\']+)["\']', re.IGNORECASE)


def _same_origin_asset_urls(html: str, base_url: str, limit: int = 10) -> list[str]:
    base_host = urlparse(base_url).netloc
    seen: set[str] = set()
    urls: list[str] = []
    for rx in (_SCRIPT_SRC_RE, _LINK_HREF_RE):
        for m in rx.finditer(html):
            raw = m.group(1).strip()
            if not raw or raw.startswith("data:"):
                continue
            full = urljoin(base_url, raw)
            if urlparse(full).netloc != base_host or full in seen:
                continue
            seen.add(full)
            urls.append(full)
            if len(urls) >= limit:
                return urls
    return urls


def _hostnames_in_text(text: str, domain: str) -> set[str]:
    pattern = re.compile(
        r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\." + re.escape(domain), re.IGNORECASE
    )
    return {m.group(0).lower() for m in pattern.finditer(text)}


def _mine_one_host(url: str, domain: str, timeout: int) -> set[str]:
    raw = fetch(url, timeout)
    if raw is None:
        return set()
    html = raw.decode("utf-8", "replace")
    found = _hostnames_in_text(html, domain)

    asset_urls = _same_origin_asset_urls(html, url)
    if not asset_urls:
        return found

    def _fetch_one(u: str):
        return fetch(u, timeout)

    with ThreadPoolExecutor(max_workers=min(10, len(asset_urls))) as pool:
        for body in pool.map(_fetch_one, asset_urls):
            if body is None:
                continue
            found |= _hostnames_in_text(body.decode("utf-8", "replace"), domain)
    return found


def mine_live_hosts(live: dict[str, dict], domain: str, timeout: int = 10) -> set[str]:
    """Fetch every live host's page + same-origin JS/CSS, return every *.domain hostname found
    in any of that text (including the base domain itself). Best-effort: a host that fails to
    fetch simply contributes nothing, same as every other source here."""
    urls = [info["url"] for info in live.values() if info and info.get("url")]
    if not urls:
        return set()
    found: set[str] = set()
    with ThreadPoolExecutor(max_workers=min(10, len(urls))) as pool:
        for hosts in pool.map(lambda u: _mine_one_host(u, domain, timeout), urls):
            found |= hosts
    return found

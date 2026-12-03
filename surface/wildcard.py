"""Detect a wildcard (catch-all) DNS record before trusting bruteforce results.

If `*.domain` resolves to something, every nonexistent label under that domain will also
"resolve" — without this check, a bruteforce pass would report tens of thousands of false
subdomains, all pointing at whatever the wildcard targets. A wildcard match is *labeled*, not
dropped: a wildcard can itself front real multi-tenant content, and anything also confirmed by a
passive source must never be suppressed just because it happens to also match the wildcard.
"""
from __future__ import annotations

import secrets

from . import runners


def detect(domain: str, timeout: int = 30, probes: int = 3, net: dict | None = None) -> set[str]:
    """The wildcard's IP set, or an empty set if the zone has no wildcard record.

    net, when given, is {"proxy": ..., "resolvers": ..., "rate_limit": ...} passed straight
    through to dnsx.
    """
    candidates = {f"{secrets.token_hex(10)}.{domain}" for _ in range(probes)}
    resolved = runners.run_dnsx(candidates, timeout=timeout, **(net or {}))
    if not resolved:
        return set()
    ip_sets = [frozenset(ips) for ips in resolved.values() if ips]
    if len(ip_sets) < probes:
        # Not every random probe resolved the same way — not a genuine wildcard.
        return set()
    if len(set(ip_sets)) != 1:
        return set()
    return set(ip_sets[0])

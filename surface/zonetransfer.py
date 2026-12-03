"""Attempt a DNS zone transfer (AXFR) against each of a domain's authoritative nameservers.

The overwhelming majority of zones correctly refuse this. When one doesn't, it hands over the
entire zone in a single reply — the textbook case being zonetransfer.me, deliberately
misconfigured to allow exactly this (and this project's own live test domain). Needs `dnspython`
(optional; pure Python, far more reliable to parse than `dig axfr` text output).
"""
from __future__ import annotations

from .runners import ToolUnavailable


def available() -> bool:
    try:
        import dns.query  # noqa: F401
        import dns.resolver  # noqa: F401
        import dns.zone  # noqa: F401
    except ImportError:
        return False
    return True


def hostnames_for_domain(domain: str, timeout: int = 15) -> set[str]:
    """Hostnames pulled straight out of the zone, if any nameserver allows AXFR."""
    if not available():
        raise ToolUnavailable("dnspython")
    import dns.exception
    import dns.query
    import dns.resolver
    import dns.zone

    try:
        ns_answer = dns.resolver.resolve(domain, "NS", lifetime=timeout)
    except Exception:
        return set()

    hosts: set[str] = set()
    for ns in ns_answer:
        ns_name = str(ns.target).rstrip(".")
        try:
            ns_ip = str(dns.resolver.resolve(ns_name, "A", lifetime=timeout)[0])
            zone = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=timeout, lifetime=timeout))
        except (dns.exception.DNSException, OSError, EOFError, ConnectionError):
            continue
        for name in zone.nodes:
            label = str(name)
            if label in (".", "@"):
                hosts.add(domain)
            else:
                hosts.add(f"{label}.{domain}".lower())
        if hosts:
            break  # one nameserver handing over the zone is enough.
    return hosts

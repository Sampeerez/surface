"""Mail/DNS posture for the apex domain: MX hosts, SPF, and DMARC presence.

Not a per-host field — a short, one-time informational blurb about the domain's own mail
infrastructure and anti-spoofing posture, which is part of its attack surface too.
"""
from __future__ import annotations

from .runners import ToolUnavailable
from .zonetransfer import available as _dnspython_available


def lookup(domain: str, timeout: int = 10) -> dict:
    """{"mx": [...], "spf": str|None, "dmarc": str|None}. Any missing record is just absent,
    never an error — NXDOMAIN on _dmarc.<domain> is the normal, expected case."""
    if not _dnspython_available():
        raise ToolUnavailable("dnspython")
    import dns.exception
    import dns.resolver

    mx: list[str] = []
    try:
        for r in dns.resolver.resolve(domain, "MX", lifetime=timeout):
            mx.append(str(r.exchange).rstrip("."))
    except dns.exception.DNSException:
        pass

    spf = None
    try:
        for r in dns.resolver.resolve(domain, "TXT", lifetime=timeout):
            text = str(r).strip('"')
            if text.lower().startswith("v=spf1"):
                spf = text
                break
    except dns.exception.DNSException:
        pass

    dmarc = None
    try:
        for r in dns.resolver.resolve(f"_dmarc.{domain}", "TXT", lifetime=timeout):
            text = str(r).strip('"')
            if text.lower().startswith("v=dmarc1"):
                dmarc = text
                break
    except dns.exception.DNSException:
        pass

    return {"mx": sorted(mx), "spf": spf, "dmarc": dmarc}

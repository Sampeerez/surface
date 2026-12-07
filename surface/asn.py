"""Organization infrastructure: which ASN/netblock an IP sits in, and what else sits there.

Reverse-IP and netblock sweeps are only signal when the IP belongs to the target's OWN
infrastructure — running them against a shared cloud/CDN ASN (reproduced live: HackerTarget's
reverse-IP for 8.8.8.8 returns thousands of unrelated domains) is pure noise. `is_shared_infra`
is the gate every caller must check before doing either.
"""
from __future__ import annotations

import ipaddress

from .http_fetch import fetch
from .runners import ToolUnavailable
from .zonetransfer import available as _dnspython_available

_SHARED_INFRA_KEYWORDS = (
    "cloudflare", "amazon", "aws", "google", "microsoft", "azure", "akamai", "fastly",
    "digitalocean", "ovh", "hetzner", "oracle", "alibaba", "linode", "vultr", "github",
    "incapsula", "imperva", "stackpath", "cachefly", "edgecast", "limelight", "cloudfront",
)

_RIPESTAT_URL = "https://stat.ripe.net/data/announced-prefixes/data.json"
_HACKERTARGET_REVERSE_IP = "https://api.hackertarget.com/reverseiplookup/"


def is_shared_infra(as_name: str | None) -> bool:
    if not as_name:
        return False
    low = as_name.lower()
    return any(k in low for k in _SHARED_INFRA_KEYWORDS)


def asn_for_ip(ip: str, timeout: int = 10) -> dict | None:
    """{"asn", "prefix", "country", "as_name"} via Team Cymru's DNS-based IP-to-ASN service."""
    if not _dnspython_available():
        raise ToolUnavailable("dnspython")
    import dns.exception
    import dns.resolver

    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return None
    reversed_octets = ".".join(reversed(ip.split(".")))
    try:
        origin = dns.resolver.resolve(f"{reversed_octets}.origin.asn.cymru.com", "TXT", lifetime=timeout)
        fields = str(origin[0]).strip('"').split(" | ")
        asn, prefix, country = fields[0], fields[1], fields[2]
        name_txt = dns.resolver.resolve(f"AS{asn}.asn.cymru.com", "TXT", lifetime=timeout)
        as_name = str(name_txt[0]).strip('"').split(" | ")[-1]
    except (dns.exception.DNSException, IndexError, OSError):
        return None
    return {"asn": asn, "prefix": prefix, "country": country, "as_name": as_name}


def prefixes_for_asn(asn: str, timeout: int = 15) -> list[str]:
    """Every netblock currently announced by this ASN, globally (RIPEstat aggregates all RIRs)."""
    import json
    import urllib.parse

    url = f"{_RIPESTAT_URL}?{urllib.parse.urlencode({'resource': f'AS{asn}'})}"
    raw = fetch(url, timeout)
    if raw is None:
        return []
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return []
    prefixes = (data.get("data") or {}).get("prefixes") or []
    return [p["prefix"] for p in prefixes if isinstance(p, dict) and p.get("prefix")]


def reverse_ip_hosts(ip: str, timeout: int = 15) -> set[str]:
    """Other hostnames resolving to this IP, via HackerTarget's free reverse-IP lookup.

    Best-effort: keyless anonymous use is rate-limited, and the API reports that as a plain-text
    line (e.g. "API count exceeded") rather than an HTTP error — must degrade to empty, not crash.
    """
    import urllib.parse

    url = f"{_HACKERTARGET_REVERSE_IP}?{urllib.parse.urlencode({'q': ip})}"
    raw = fetch(url, timeout)
    if raw is None:
        return set()
    hosts: set[str] = set()
    for line in raw.decode("utf-8", "replace").splitlines():
        line = line.strip().lower()
        # "No DNS A records found" (verified live) is this endpoint's own no-results message —
        # distinct wording from hostsearch's "error ..." — plus a sanity check that the line
        # actually looks like a hostname, since any future API wording change must never be
        # silently treated as a real, resolvable host.
        if (not line or " " in line or "." not in line
                or "error" in line or "api count exceeded" in line):
            continue
        hosts.add(line)
    return hosts


def ptr_for_ip(ip: str, timeout: int = 10) -> str | None:
    """Reverse DNS (PTR) for an IP — cheap, unlimited, useful regardless of shared-infra status."""
    if not _dnspython_available():
        raise ToolUnavailable("dnspython")
    import dns.exception
    import dns.resolver
    import dns.reversename

    try:
        rev = dns.reversename.from_address(ip)
        ans = dns.resolver.resolve(rev, "PTR", lifetime=timeout)
        return str(ans[0]).rstrip(".")
    except (dns.exception.DNSException, OSError, ValueError):
        return None

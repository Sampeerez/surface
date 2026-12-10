"""Real origin-IP discovery for a domain fronted by a WAF/CDN (Cloudflare, Akamai,
Imperva/Incapsula, Sucuri, Amazon CloudFront, Fastly, ...).

This is OSINT, not an attack on the WAF itself: it looks for a path to the *same backend* that
was simply never routed through the CDN — an old A record from before the migration, a subdomain
nobody remembered to add, a mail server whose SPF record names the real host — then verifies each
candidate by connecting to it directly (Host header + SNI set to the real domain) and comparing
what comes back against the CDN-fronted page. A candidate that never answers is never reported.
"""
from __future__ import annotations

import html as html_mod
import ipaddress
import json
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

from . import runners
from .asn import is_shared_infra
from .http_fetch import UA, fetch
from .runners import ToolUnavailable

# httpx's -tech-detect labels that mean "this is a CDN/WAF edge, not the real server".
_FRONT_TECH = {
    "cloudflare": "Cloudflare", "akamai": "Akamai", "sucuri": "Sucuri Firewall",
    "incapsula": "Imperva/Incapsula", "imperva": "Imperva/Incapsula", "fastly": "Fastly",
    "cloudfront": "Amazon CloudFront", "varnish": "Varnish", "stackpath": "StackPath",
    "aws waf": "AWS WAF", "f5 big-ip": "F5 BIG-IP", "netscaler": "Citrix NetScaler",
    "barracuda": "Barracuda WAF", "azion": "Azion", "kong": "Kong",
}

# Subdomains an organization commonly forgets to route through its CDN/WAF — mail, admin and
# legacy infrastructure gets migrated far less often than the main www/apex host.
DIRECT_SUBDOMAIN_GUESSES = [
    "direct", "direct-connect", "origin", "origin-www", "www-origin", "originwww", "origin1",
    "server", "host", "real", "backend", "ftp", "sftp", "ssh", "cpanel", "whm", "webmail", "mail",
    "smtp", "mx", "autodiscover", "admin", "panel", "portal", "vpn", "remote", "old", "old-www",
    "dev", "staging", "stage", "preprod", "test", "beta", "legacy", "secure", "direct-ip",
    "ns1", "ns2", "static-origin",
]


def detect_front(tech: list[str] | None, cdn_name: str | None = None) -> str | None:
    """The CDN/WAF provider fronting this host, if any. Prefers httpx's own cdncheck-backed
    detection (IP-range based — catches providers tech-detect's string matching on page content
    can miss) and falls back to matching known CDN/WAF names against the detected tech stack."""
    if cdn_name:
        return _FRONT_TECH.get(cdn_name.lower(), cdn_name.title())
    for t in tech or []:
        low = t.lower()
        for key, label in _FRONT_TECH.items():
            if key in low:
                return label
    return None


def spf_ips(spf: str | None) -> set[str]:
    """IPs literally named in the apex domain's SPF record — a smaller org's mail server is
    often the very box that served the website before it moved behind a CDN."""
    if not spf:
        return set()
    ips = set(re.findall(r"ip4:(\d{1,3}(?:\.\d{1,3}){3})(?:/\d+)?", spf))
    ips |= set(re.findall(r"ip6:([0-9a-fA-F:]+)(?:/\d+)?", spf))
    return ips


def _is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def historical_ips(domain: str, timeout: int = 10, limit: int = 100) -> set[str]:
    """Historical A/AAAA records for domain from mnemonic's free, keyless passive-DNS API
    (api.mnemonic.no) — often the single most direct source: an IP seen before the CDN/WAF was
    adopted frequently still runs the live origin, since swapping DNS is far more common than
    decommissioning the server behind it. (ViewDNS's equivalent page was tried first but sits
    behind a Cloudflare JS challenge now, confirmed live, so it can't be scraped keylessly.)"""
    body = fetch(f"https://api.mnemonic.no/pdns/v3/{domain}?limit={limit}", timeout)
    if not body:
        return set()
    try:
        data = json.loads(body)
    except ValueError:
        return set()
    domain_lower = domain.strip(".").lower()
    ips: set[str] = set()
    for row in data.get("data") or []:
        if row.get("rrtype") not in ("a", "aaaa"):
            continue
        if (row.get("query") or "").strip(".").lower() != domain_lower:
            continue
        answer = row.get("answer")
        if answer and _is_public_ip(answer):
            ips.add(answer)
    return ips


def direct_subdomain_candidates(domain: str, timeout: int, net: dict | None = None) -> dict[str, list[str]]:
    """Resolve a bundled list of hostnames orgs commonly forget to route through their CDN/WAF."""
    cands = {f"{w}.{domain}" for w in DIRECT_SUBDOMAIN_GUESSES}
    return runners.run_dnsx(cands, timeout=timeout, **(net or {}))


def probe_direct(domain: str, ip: str, *, scheme: str = "https", timeout: int = 10) -> dict | None:
    """Connect straight to ip but ask for `domain` (Host header + SNI via curl --resolve).

    Returns {status_code, title} or None if nothing answered at all (refused/timeout/no curl) —
    exactly like http_fetch's own curl fallback, this never raises for an ordinary network miss.
    """
    if not shutil.which("curl"):
        return None
    port = 443 if scheme == "https" else 80
    url = f"{scheme}://{domain}/"
    cmd = ["curl", "-s", "-k", "-m", str(timeout), "-A", UA,
           "--resolve", f"{domain}:{port}:{ip}",
           "-o", "-", "-w", "\n__SURFACE_STATUS__%{http_code}", url]
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout + 5)
    except Exception:
        return None
    if out.returncode != 0:
        return None
    body, _, status_tail = out.stdout.rpartition(b"__SURFACE_STATUS__")
    try:
        status = int(status_tail.strip())
    except ValueError:
        return None
    if status == 0:
        return None
    text = body.decode("utf-8", "ignore")
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    title = html_mod.unescape(m.group(1).strip()) if m else None
    return {"status_code": status, "title": title}


def _score(result: dict, front_result: dict | None) -> tuple[str, str]:
    front_title = ((front_result or {}).get("title") or "").strip().lower()
    status = result.get("status_code")
    title = (result.get("title") or "").strip()
    if front_title and title and title.lower() == front_title:
        return "confirmed", f"same page title as the CDN-fronted site ({title!r})"
    if status and 200 <= status < 400:
        extra = f" — title {title!r}" if title else ""
        return "likely", f"responds directly to the real hostname with HTTP {status}{extra}"
    return "candidate", f"responds directly with HTTP {status}"


def find_origin(domain: str, *, front_tech: list[str] | None, front_result: dict | None,
                resolved: dict[str, list[str]] | None, email_security: dict | None,
                asn_by_ip: dict[str, str] | None = None,
                history_timeout: int = 10, dns_timeout: int = 30, probe_timeout: int = 10,
                net: dict | None = None, max_candidates: int = 40) -> list[dict]:
    """Try every free method available to find the real origin IP behind a CDN/WAF fronting
    `domain`, then verify each candidate by asking it directly for the site.

    asn_by_ip ({ip: as_name}), when given, lets an already-resolved host's IP count as a
    candidate only when it's NOT shared cloud/CDN infrastructure — otherwise the flood of
    ordinary CDN edge IPs among hundreds of bruteforce hits would drown out the few IPs that
    are actually worth probing directly.

    Returns [{ip, sources, confidence, evidence, status_code, title}, ...] — only IPs that
    actually answered something when asked directly, ranked confirmed > likely > candidate.
    """
    front_ips = set((front_result or {}).get("ips") or [])
    asn_by_ip = asn_by_ip or {}
    candidates: dict[str, set[str]] = {}

    for ip in spf_ips((email_security or {}).get("spf")):
        candidates.setdefault(ip, set()).add("spf-record")

    for ip in historical_ips(domain, history_timeout):
        candidates.setdefault(ip, set()).add("historical-dns")

    try:
        guess_resolved = direct_subdomain_candidates(domain, dns_timeout, net)
    except ToolUnavailable:
        guess_resolved = {}
    for host, ips in guess_resolved.items():
        for ip in ips:
            candidates.setdefault(ip, set()).add(f"subdomain:{host}")

    # Any already-resolved in-scope host that ISN'T one of the CDN's own edge IPs, and isn't
    # itself shared cloud/CDN infrastructure, is a strong candidate — a forgotten subdomain
    # often shares the real backend with the fronted one.
    for host, ips in (resolved or {}).items():
        for ip in ips:
            if ip not in front_ips and not is_shared_infra(asn_by_ip.get(ip)):
                candidates.setdefault(ip, set()).add(f"already-resolved:{host}")

    candidates = {ip: srcs for ip, srcs in candidates.items()
                 if ip not in front_ips and _is_public_ip(ip)}

    def _probe(ip: str) -> dict | None:
        return (probe_direct(domain, ip, timeout=probe_timeout)
               or probe_direct(domain, ip, scheme="http", timeout=probe_timeout))

    to_probe = list(candidates)[:max_candidates]
    findings = []
    if to_probe:
        # Sequential probing of even a couple dozen candidates easily runs minutes (two curl
        # attempts each, up to probe_timeout apiece) — a thread pool is what keeps this practical.
        with ThreadPoolExecutor(max_workers=min(20, len(to_probe))) as pool:
            results = dict(zip(to_probe, pool.map(_probe, to_probe)))
        for ip, result in results.items():
            if not result:
                continue
            confidence, evidence = _score(result, front_result)
            findings.append({
                "ip": ip, "sources": sorted(candidates[ip]), "confidence": confidence,
                "evidence": evidence, "status_code": result.get("status_code"),
                "title": result.get("title"),
            })
    order = {"confirmed": 0, "likely": 1, "candidate": 2}
    findings.sort(key=lambda f: (order[f["confidence"]], f["ip"]))
    return findings

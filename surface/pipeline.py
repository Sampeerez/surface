"""Orchestrates the full discovery pipeline: passive + active sources -> resolve -> probe live.

    assetfinder ─┐
    subfinder   ─┤
    wayback     ─┼─> merge/dedupe ─┬─> dnsx (resolve) ─> httpx (live, multi-port, TLS-SAN) ─┐
    crt.sh      ─┤                 │                                                        │
    zone xfer   ─┘   bruteforce ───┘                              new in-scope SAN hosts <──┘
                      (wildcard-aware)

    dnstwist (TLD/typo siblings) -> own resolve+probe -> reported separately, never merged in.

    Scope filter (exclude/include) is applied once, at the end, to both lists.
"""
from __future__ import annotations

import ipaddress
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import bruteforce, crtsh, deps, permutations, runners, wayback, wildcard, zonetransfer
from .runners import ToolUnavailable
from .scope import ScopeFilter


@dataclass
class HostRecord:
    host: str
    sources: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    live: dict | None = None
    wildcard_match: bool = False

    @property
    def resolved(self) -> bool:
        return bool(self.ips)

    @property
    def is_live(self) -> bool:
        return self.live is not None

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "sources": sorted(self.sources),
            "ips": self.ips,
            "resolved": self.resolved,
            "live": self.live,
            "wildcard_match": self.wildcard_match,
        }


@dataclass
class DiscoveryResult:
    target: str
    domain: str | None
    elapsed: float
    hosts: list[HostRecord]
    sibling_domains: list[permutations.SiblingDomain] = field(default_factory=list)
    wildcard_ips: list[str] = field(default_factory=list)
    skipped_tools: dict[str, str] = field(default_factory=dict)  # tool -> manual install hint

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "domain": self.domain,
            "elapsed_seconds": round(self.elapsed, 2),
            "total_hosts": len(self.hosts),
            "resolved": sum(1 for h in self.hosts if h.resolved),
            "live": sum(1 for h in self.hosts if h.is_live),
            "wildcard_ips": self.wildcard_ips,
            "skipped_tools": self.skipped_tools,
            "hosts": [h.to_dict() for h in self.hosts],
            "sibling_domains": [s.to_dict() for s in self.sibling_domains],
        }


def normalize_target(target: str) -> tuple[str, str | None]:
    """Returns (bare_host_or_ip, domain_or_None). domain is None for a raw IP target."""
    t = target.strip()
    if "://" in t:
        t = urllib.parse.urlparse(t).hostname or t
    t = t.rstrip("/").lower()
    try:
        ipaddress.ip_address(t)
        return t, None
    except ValueError:
        return t, t


_PY_PACKAGE_HINTS = {
    "dnstwist": "pip install dnstwist",
    "dnspython": "pip install dnspython",
}


def _hint_for(name: str) -> str:
    if name in deps.TOOLS:
        return deps.TOOLS[name][3]
    return _PY_PACKAGE_HINTS.get(name, f"pip install {name}")


def _try(fn, skipped: dict[str, str], default):
    try:
        return fn()
    except ToolUnavailable as e:
        skipped[str(e)] = _hint_for(str(e))
        return default


def discover(
    target: str, *,
    dns_timeout: int = 180, http_timeout: int = 240,
    assetfinder_timeout: int = 120, subfinder_timeout: int = 180, wayback_timeout: int = 30,
    crtsh_timeout: int = 30, zonetransfer_timeout: int = 20,
    bruteforce_timeout: int = 900, dnstwist_timeout: int = 180,
    use_wayback: bool = True, use_crtsh: bool = True, use_zonetransfer: bool = True,
    use_bruteforce: bool = True, use_permutations: bool = True,
    wordlist_path: str | None = None, wordlist_size: str = "large",
    tld_file: str | None = permutations.DEFAULT_TLD_FILE,
    extra_ports: str | None = "8443,9443,8080",
    scope: ScopeFilter | None = None,
    on_progress=None,
) -> DiscoveryResult:
    """Run the full discovery pipeline for one domain/IP/URL target.

    on_progress(stage: str) is called before each stage, for a live console status line.
    """
    start = time.monotonic()
    scope = scope or ScopeFilter()
    host_or_ip, domain = normalize_target(target)
    skipped: dict[str, str] = {}

    def progress(msg: str) -> None:
        if on_progress:
            on_progress(msg)

    if domain is None:
        progress("probing the IP with httpx")
        live = _try(lambda: runners.run_httpx({host_or_ip}, http_timeout, extra_ports=extra_ports),
                   skipped, {})
        rec = HostRecord(host=host_or_ip, sources=["input"], ips=[host_or_ip], live=live.get(host_or_ip))
        hosts = [] if scope.is_excluded(rec.host, rec.ips) else [rec]
        return DiscoveryResult(target=target, domain=None, elapsed=time.monotonic() - start,
                               hosts=hosts, skipped_tools=skipped)

    by_host: dict[str, set[str]] = {domain: {"input"}}
    for extra in scope.include_hosts:
        by_host.setdefault(extra.strip(".").lower(), set()).add("manual")

    # --- passive collectors, in parallel ---
    sources_used = ["assetfinder", "subfinder"]
    if use_wayback:
        sources_used.append("wayback")
    if use_crtsh:
        sources_used.append("crt.sh")
    if use_zonetransfer:
        sources_used.append("zone transfer")
    progress(f"enumerating subdomains ({', '.join(sources_used)})")
    with ThreadPoolExecutor(max_workers=5) as pool:
        futs = {
            "assetfinder": pool.submit(_try, lambda: runners.run_assetfinder(domain, assetfinder_timeout),
                                       skipped, set()),
            "subfinder": pool.submit(_try, lambda: runners.run_subfinder(domain, subfinder_timeout),
                                     skipped, set()),
        }
        if use_wayback:
            futs["wayback"] = pool.submit(wayback.hostnames_for_domain, domain, wayback_timeout)
        if use_crtsh:
            futs["crt.sh"] = pool.submit(crtsh.hostnames_for_domain, domain, crtsh_timeout)
        if use_zonetransfer:
            futs["zone transfer"] = pool.submit(
                _try, lambda: zonetransfer.hostnames_for_domain(domain, zonetransfer_timeout), skipped, set())
        for source, fut in futs.items():
            for h in fut.result():
                h = h.strip(".").lower()
                if h == domain or h.endswith("." + domain):
                    by_host.setdefault(h, set()).add(source)

    # --- wildcard-DNS detection + bruteforce ---
    wildcard_ips: set[str] = set()
    bf_resolved: dict[str, list[str]] = {}
    if use_bruteforce:
        progress("checking for a wildcard DNS record")
        wildcard_ips = _try(lambda: wildcard.detect(domain, timeout=min(dns_timeout, 30)), skipped, set())
        words = bruteforce.load_wordlist(wordlist_path, wordlist_size)
        progress(f"fuzzing {len(words)} candidate subdomain(s) with dnsx")
        bf_resolved = _try(
            lambda: bruteforce.resolve_candidates(domain, words, bruteforce_timeout, skip=set(by_host)),
            skipped, {},
        )
        for h in bf_resolved:
            by_host.setdefault(h, set()).add("bruteforce")

    # --- resolve everything not already resolved by bruteforce ---
    to_resolve = set(by_host) - set(bf_resolved)
    progress(f"resolving {len(to_resolve)} more candidate host(s) with dnsx")
    passive_resolved = _try(lambda: runners.run_dnsx(to_resolve, dns_timeout), skipped, {})
    resolved = {**passive_resolved, **bf_resolved}

    # --- probe live, multi-port, TLS-SAN harvesting ---
    progress(f"probing {len(resolved)} resolved host(s) with httpx")
    live = _try(lambda: runners.run_httpx(set(resolved) or set(by_host), http_timeout,
                                          extra_ports=extra_ports), skipped, {})

    # --- one bounded extra round for new in-scope hostnames found via TLS SANs ---
    san_hosts: set[str] = set()
    for info in live.values():
        for san in info.get("tls_sans") or []:
            san = san.strip(".").lower()
            if (san == domain or san.endswith("." + domain)) and san not in by_host:
                san_hosts.add(san)
    if san_hosts:
        progress(f"resolving {len(san_hosts)} new host(s) found via TLS certificates")
        for h in san_hosts:
            by_host.setdefault(h, set()).add("tls-sans")
        san_resolved = _try(lambda: runners.run_dnsx(san_hosts, dns_timeout), skipped, {})
        resolved.update(san_resolved)
        if san_resolved:
            san_live = _try(lambda: runners.run_httpx(set(san_resolved), http_timeout,
                                                       extra_ports=extra_ports), skipped, {})
            live.update(san_live)

    # --- sibling/TLD/typo domains (dnstwist), kept separate ---
    sibling_domains: list[permutations.SiblingDomain] = []
    if use_permutations:
        progress("fuzzing sibling/TLD/typo domains with dnstwist")
        sibling_domains = _try(
            lambda: permutations.discover(domain, tld_file=tld_file, dnstwist_timeout=dnstwist_timeout,
                                          http_timeout=http_timeout),
            skipped, [],
        )

    # --- build host records, label (never drop) wildcard-only bruteforce hits ---
    hosts = []
    for h, srcs in by_host.items():
        ips = resolved.get(h, [])
        is_wildcard_only = bool(srcs == {"bruteforce"} and wildcard_ips and ips
                               and set(ips).issubset(wildcard_ips))
        hosts.append(HostRecord(host=h, sources=sorted(srcs), ips=ips, live=live.get(h),
                                wildcard_match=is_wildcard_only))
    hosts.sort(key=lambda r: (not r.is_live, not r.resolved, r.wildcard_match, r.host))

    # --- scope filter, applied last ---
    hosts = [r for r in hosts if not scope.is_excluded(r.host, r.ips)]
    sibling_domains = [s for s in sibling_domains if not scope.is_excluded(s.domain, s.ips)]

    return DiscoveryResult(target=target, domain=domain, elapsed=time.monotonic() - start,
                           hosts=hosts, sibling_domains=sibling_domains,
                           wildcard_ips=sorted(wildcard_ips), skipped_tools=skipped)

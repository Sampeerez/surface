"""Orchestrates the free-source discovery pipeline: passive enumeration -> resolve -> probe live.

    assetfinder ─┐
    subfinder  ──┼─> merge/dedupe candidate hostnames -> dnsx (resolve) -> httpx (confirm live)
    wayback    ──┘
"""
from __future__ import annotations

import ipaddress
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import runners, wayback
from .runners import ToolUnavailable


@dataclass
class HostRecord:
    host: str
    sources: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    live: dict | None = None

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
        }


@dataclass
class DiscoveryResult:
    target: str
    domain: str | None
    elapsed: float
    hosts: list[HostRecord]
    skipped_tools: dict[str, str] = field(default_factory=dict)  # tool -> manual install hint

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "domain": self.domain,
            "elapsed_seconds": round(self.elapsed, 2),
            "total_hosts": len(self.hosts),
            "resolved": sum(1 for h in self.hosts if h.resolved),
            "live": sum(1 for h in self.hosts if h.is_live),
            "skipped_tools": self.skipped_tools,
            "hosts": [h.to_dict() for h in self.hosts],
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


def _try(label: str, fn, skipped: dict[str, str]) -> set[str]:
    try:
        return fn()
    except ToolUnavailable as e:
        from . import deps
        skipped[str(e)] = deps.TOOLS[str(e)][3]
        return set()


def discover(target: str, *, dns_timeout: int = 180, http_timeout: int = 240,
             assetfinder_timeout: int = 120, subfinder_timeout: int = 180,
             wayback_timeout: int = 30, use_wayback: bool = True,
             on_progress=None) -> DiscoveryResult:
    """Run the full passive-discovery pipeline for one domain/IP/URL target.

    on_progress(stage: str) is called before each stage, for a live console status line.
    """
    start = time.monotonic()
    host_or_ip, domain = normalize_target(target)
    skipped: dict[str, str] = {}

    if domain is None:
        # A bare IP: no subdomain enumeration applies, just confirm it's live.
        if on_progress:
            on_progress("probing the IP with httpx")
        live = _probe_httpx({host_or_ip}, http_timeout, skipped)
        rec = HostRecord(host=host_or_ip, sources=["input"], ips=[host_or_ip], live=live.get(host_or_ip))
        return DiscoveryResult(target=target, domain=None, elapsed=time.monotonic() - start,
                               hosts=[rec], skipped_tools=skipped)

    by_host: dict[str, set[str]] = {domain: {"input"}}

    if on_progress:
        sources = "assetfinder, subfinder, wayback" if use_wayback else "assetfinder, subfinder"
        on_progress(f"enumerating subdomains ({sources})")
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = {
            "assetfinder": pool.submit(_try, "assetfinder",
                                       lambda: runners.run_assetfinder(domain, assetfinder_timeout), skipped),
            "subfinder": pool.submit(_try, "subfinder",
                                     lambda: runners.run_subfinder(domain, subfinder_timeout), skipped),
        }
        if use_wayback:
            futs["wayback"] = pool.submit(wayback.hostnames_for_domain, domain, wayback_timeout)
        for source, fut in futs.items():
            for h in fut.result():
                h = h.strip(".").lower()
                if h == domain or h.endswith("." + domain):
                    by_host.setdefault(h, set()).add(source)

    if on_progress:
        on_progress(f"resolving {len(by_host)} candidate host(s) with dnsx")
    resolved = _resolve_dnsx(set(by_host), dns_timeout, skipped)

    if on_progress:
        on_progress(f"probing {len(resolved)} resolved host(s) with httpx")
    live = _probe_httpx(set(resolved) or set(by_host), http_timeout, skipped)

    hosts = [
        HostRecord(host=h, sources=sorted(srcs), ips=resolved.get(h, []), live=live.get(h))
        for h, srcs in by_host.items()
    ]
    hosts.sort(key=lambda r: (not r.is_live, not r.resolved, r.host))
    return DiscoveryResult(target=target, domain=domain, elapsed=time.monotonic() - start,
                           hosts=hosts, skipped_tools=skipped)


def _resolve_dnsx(hosts: set[str], timeout: int, skipped: dict[str, str]) -> dict[str, list[str]]:
    try:
        return runners.run_dnsx(hosts, timeout=timeout)
    except ToolUnavailable as e:
        from . import deps
        skipped[str(e)] = deps.TOOLS[str(e)][3]
        return {}


def _probe_httpx(hosts: set[str], timeout: int, skipped: dict[str, str]) -> dict[str, dict]:
    try:
        return runners.run_httpx(hosts, timeout=timeout)
    except ToolUnavailable as e:
        from . import deps
        skipped[str(e)] = deps.TOOLS[str(e)][3]
        return {}

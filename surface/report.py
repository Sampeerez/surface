"""Console summary + JSON export for a DiscoveryResult, with post-discovery display filters."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .console import Colors as C
from .pipeline import DiscoveryResult, HostRecord


@dataclass
class DisplayFilter:
    live_only: bool = False
    statuses: list[str] = field(default_factory=list)   # e.g. ["200", "301", "2xx"]
    tech: str | None = None
    source: str | None = None
    search: str | None = None

    def matches(self, h: HostRecord) -> bool:
        if self.live_only and not h.is_live:
            return False
        if self.statuses and not self._status_ok(h):
            return False
        if self.tech and not any(self.tech.lower() in t.lower() for t in (h.live or {}).get("tech", [])):
            return False
        if self.source and self.source.lower() not in [s.lower() for s in h.sources]:
            return False
        if self.search and self.search.lower() not in h.host.lower():
            return False
        return True

    def _status_ok(self, h: HostRecord) -> bool:
        code = str((h.live or {}).get("status_code") or "")
        if not code:
            return False
        for want in self.statuses:
            if want.lower().endswith("xx") and len(want) == 3:
                if code[0] == want[0]:
                    return True
            elif code == want:
                return True
        return False


def apply_filter(result: DiscoveryResult, flt: DisplayFilter) -> DiscoveryResult:
    """A new DiscoveryResult with only the hosts that pass flt — siblings/wildcard_ips untouched."""
    if flt == DisplayFilter():
        return result
    hosts = [h for h in result.hosts if flt.matches(h)]
    return DiscoveryResult(target=result.target, domain=result.domain, elapsed=result.elapsed,
                           hosts=hosts, sibling_domains=result.sibling_domains,
                           wildcard_ips=result.wildcard_ips, skipped_tools=result.skipped_tools)


def write_json(result: DiscoveryResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)


def print_report(result: DiscoveryResult) -> None:
    print()
    print(f"{C.BOLD}{C.CY}surface — attack-surface discovery{C.END}")
    print(f"{C.GR}Target:{C.END} {result.target}  {C.GR}time:{C.END} {result.elapsed:.1f}s")
    resolved = sum(1 for h in result.hosts if h.resolved)
    live = sum(1 for h in result.hosts if h.is_live)
    print(f"{C.GR}Hosts:{C.END} {len(result.hosts)} found · {resolved} resolved · "
          f"{C.G}{live} live{C.END}")
    if result.wildcard_ips:
        print(f"{C.Y}Wildcard DNS detected:{C.END} *.{result.domain} resolves to "
              f"{', '.join(result.wildcard_ips)} — bruteforce hits matching only that are "
              f"marked 'wildcard' below, not dropped.")
    if result.skipped_tools:
        names = ", ".join(sorted(result.skipped_tools))
        print(f"{C.Y}Skipped (not installed): {names}{C.END}")
        for name, hint in sorted(result.skipped_tools.items()):
            print(f"  {C.GR}{name}:{C.END} {hint}")
    print()

    live_hosts = [h for h in result.hosts if h.is_live]
    if live_hosts:
        print(f"{C.BOLD}── Live hosts ({len(live_hosts)}) ──{C.END}")
        for h in live_hosts:
            info = h.live or {}
            status = info.get("status_code")
            scolor = C.G if status and 200 <= status < 400 else C.Y
            title = f" — {info.get('title')}" if info.get("title") else ""
            tech = f" [{', '.join(info.get('tech') or [])}]" if info.get("tech") else ""
            ips = f" ({', '.join(h.ips)})" if h.ips else ""
            wc = f" {C.Y}[wildcard]{C.END}" if h.wildcard_match else ""
            print(f"  {C.G}▸{C.END} {info.get('url') or h.host} {scolor}{status}{C.END}{ips}{title}{tech}{wc}")
        print()

    resolved_not_live = [h for h in result.hosts if h.resolved and not h.is_live]
    if resolved_not_live:
        print(f"{C.BOLD}── Resolved, no live HTTP(S) ({len(resolved_not_live)}) ──{C.END}")
        for h in resolved_not_live[:40]:
            wc = f" {C.Y}[wildcard]{C.END}" if h.wildcard_match else ""
            print(f"  {C.GR}▸{C.END} {h.host}  ({', '.join(h.ips)}){wc}")
        if len(resolved_not_live) > 40:
            print(f"  {C.GR}... and {len(resolved_not_live) - 40} more{C.END}")
        print()

    unresolved = [h for h in result.hosts if not h.resolved]
    if unresolved:
        print(f"{C.DIM}{len(unresolved)} candidate hostname(s) found but did not resolve "
              f"(stale DNS record, or the source listed a dead subdomain).{C.END}")

    if result.sibling_domains:
        live_siblings = [s for s in result.sibling_domains if s.live]
        print()
        print(f"{C.BOLD}── Sibling/TLD/typo domains ({len(result.sibling_domains)} registered, "
              f"{len(live_siblings)} live) ──{C.END}")
        print(f"{C.DIM}These are NOT subdomains of the target — other registered domains that "
              f"happen to match a typo/TLD-swap fuzz of it. May be an unrelated third party. "
              f"Use --include-host to formally bring a confirmed one into scope.{C.END}")
        for s in result.sibling_domains[:40]:
            info = s.live or {}
            if s.live:
                status = info.get("status_code")
                title = f" — {info.get('title')}" if info.get("title") else ""
                print(f"  {C.M}▸{C.END} {info.get('url') or s.domain} ({s.fuzzer}) {status}{title}")
            else:
                print(f"  {C.GR}▸{C.END} {s.domain} ({s.fuzzer}) {C.DIM}registered, not live{C.END}")
        if len(result.sibling_domains) > 40:
            print(f"  {C.GR}... and {len(result.sibling_domains) - 40} more{C.END}")
    print()

"""Console summary + JSON export for a DiscoveryResult."""
from __future__ import annotations

import json

from .console import Colors as C
from .pipeline import DiscoveryResult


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
            print(f"  {C.G}▸{C.END} {info.get('url') or h.host} {scolor}{status}{C.END}{ips}{title}{tech}")
        print()

    resolved_not_live = [h for h in result.hosts if h.resolved and not h.is_live]
    if resolved_not_live:
        print(f"{C.BOLD}── Resolved, no live HTTP(S) ({len(resolved_not_live)}) ──{C.END}")
        for h in resolved_not_live[:40]:
            print(f"  {C.GR}▸{C.END} {h.host}  ({', '.join(h.ips)})")
        if len(resolved_not_live) > 40:
            print(f"  {C.GR}... and {len(resolved_not_live) - 40} more{C.END}")
        print()

    unresolved = [h for h in result.hosts if not h.resolved]
    if unresolved:
        print(f"{C.DIM}{len(unresolved)} candidate hostname(s) found but did not resolve "
              f"(stale DNS record, or the source listed a dead subdomain).{C.END}")
    print()

"""Console summary + JSON export for a DiscoveryResult, with post-discovery display filters."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .asn import is_shared_infra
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
    """A new DiscoveryResult with only the hosts that pass flt — everything else untouched."""
    if flt == DisplayFilter():
        return result
    hosts = [h for h in result.hosts if flt.matches(h)]
    return DiscoveryResult(target=result.target, domain=result.domain, elapsed=result.elapsed,
                           hosts=hosts, sibling_domains=result.sibling_domains,
                           related_infrastructure=result.related_infrastructure,
                           asn_info=result.asn_info, takeover_findings=result.takeover_findings,
                           cloud_buckets=result.cloud_buckets, origin_candidates=result.origin_candidates,
                           email_security=result.email_security,
                           screenshots=result.screenshots, open_ports=result.open_ports,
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
    still_blocked = [h for h in result.hosts if (h.live or {}).get("waf_blocked")]
    if still_blocked:
        names = ", ".join(h.host for h in still_blocked)
        print(f"{C.Y}{len(still_blocked)} host(s) still look WAF/rate-limit-blocked after an "
              f"automatic slow retry: {names} — try an even lower --rate-limit, or test from an "
              f"allow-listed source.{C.END}")
    print()

    if result.origin_candidates:
        confirmed = [c for c in result.origin_candidates if c["confidence"] == "confirmed"]
        label = "Likely real origin IP" if confirmed else "Possible real origin IP"
        print(f"{C.R}{C.BOLD}⚠ {label} behind the WAF/CDN ({len(result.origin_candidates)}) ⚠{C.END}")
        for c in result.origin_candidates:
            srcs = ", ".join(c["sources"])
            print(f"  {C.R}▸{C.END} {c['ip']}  {C.BOLD}[{c['confidence']}]{C.END} — {c['evidence']} "
                  f"(via {srcs})")
        print()

    if result.takeover_findings:
        print(f"{C.R}{C.BOLD}⚠ Possible subdomain takeover ({len(result.takeover_findings)}) ⚠{C.END}")
        for f in result.takeover_findings:
            print(f"  {C.R}▸{C.END} {f['host']} -> {f['cname']}  {C.BOLD}[{f['service']}]{C.END} "
                  f"({f['confidence']}) — {f['evidence']}")
        print()

    public_buckets = [b for b in result.cloud_buckets if b["status"] == "public"]
    if public_buckets:
        print(f"{C.R}{C.BOLD}⚠ Publicly readable cloud storage ({len(public_buckets)}) ⚠{C.END}")
        for b in public_buckets:
            print(f"  {C.R}▸{C.END} {b['url']}  [{b['provider']}]")
        print()
    private_buckets = [b for b in result.cloud_buckets if b["status"] == "private"]
    if private_buckets:
        print(f"{C.DIM}{len(private_buckets)} cloud storage bucket(s) exist but are private "
              f"(access denied) — see --json-out for the list.{C.END}")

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
            waf = f" {C.M}[WAF: {info['cdn_name']}]{C.END}" if info.get("waf") and info.get("cdn_name") else ""
            blocked = f" {C.R}[still blocked]{C.END}" if info.get("waf_blocked") else ""
            print(f"  {C.G}▸{C.END} {info.get('url') or h.host} {scolor}{status}{C.END}{ips}"
                  f"{title}{tech}{waf}{blocked}{wc}")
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

    if result.asn_info:
        print()
        print(f"{C.BOLD}── Organization infrastructure ──{C.END}")
        for row in sorted(result.asn_info, key=lambda r: r["ip"]):
            shared = " (shared cloud/CDN)" if row.get("as_name") and is_shared_infra(row["as_name"]) else ""
            ptr = f"  ptr={row['ptr']}" if row.get("ptr") else ""
            print(f"  {C.GR}▸{C.END} {row['ip']}  AS{row['asn']} {row.get('as_name') or ''}{shared}{ptr}")
            prefixes = row.get("prefixes")
            if prefixes:
                shown = ", ".join(prefixes[:5])
                more = f" (+{len(prefixes) - 5} more)" if len(prefixes) > 5 else ""
                print(f"      {C.DIM}netblocks: {shown}{more}{C.END}")

    if result.related_infrastructure:
        print()
        print(f"{C.BOLD}── Related infrastructure (reverse-IP, {len(result.related_infrastructure)}) "
              f"──{C.END}")
        print(f"{C.DIM}Other hostnames sharing the target's own (non-shared) IP — usually a "
              f"different domain, not a subdomain. Use --include-host to bring one into scope.{C.END}")
        for r in result.related_infrastructure[:40]:
            info = r.live or {}
            if r.live:
                print(f"  {C.M}▸{C.END} {info.get('url') or r.host}  {info.get('status_code')}  "
                      f"(AS{r.asn} {r.as_name})")
            else:
                print(f"  {C.GR}▸{C.END} {r.host}  {C.DIM}not live{C.END}  (AS{r.asn} {r.as_name})")
        if len(result.related_infrastructure) > 40:
            print(f"  {C.GR}... and {len(result.related_infrastructure) - 40} more{C.END}")

    if result.email_security:
        es = result.email_security
        print()
        print(f"{C.BOLD}── Mail/DNS posture ──{C.END}")
        print(f"  MX: {', '.join(es['mx']) if es['mx'] else C.DIM + 'none' + C.END}")
        spf_color = C.G if es.get("spf") else C.Y
        print(f"  SPF: {spf_color}{es.get('spf') or 'not configured'}{C.END}")
        dmarc_color = C.G if es.get("dmarc") else C.Y
        print(f"  DMARC: {dmarc_color}{es.get('dmarc') or 'not configured'}{C.END}")

    if result.open_ports:
        print()
        total = sum(len(p) for p in result.open_ports.values())
        print(f"{C.BOLD}── Full port scan ({total} open port(s) on {len(result.open_ports)} "
              f"host(s)) ──{C.END}")
        for host, ports in sorted(result.open_ports.items()):
            print(f"  {C.GR}▸{C.END} {host}  {', '.join(str(p) for p in ports)}")

    if result.screenshots:
        attempted = sum(1 for h in result.hosts if h.is_live)
        print()
        print(f"{C.BOLD}── Screenshots ({len(result.screenshots)} of {attempted} live host(s)) ──{C.END}")
        if len(result.screenshots) < attempted:
            print(f"{C.DIM}The rest failed to load in a headless browser (blocked/malformed "
                  f"response, timeout, ...) — not a surface bug, just what the target served.{C.END}")
        for url, path in sorted(result.screenshots.items()):
            print(f"  {C.GR}▸{C.END} {url}  ->  {path}")
    print()


def print_diff(d: dict) -> None:
    """d is the dict surface.diff.compare() returns — what changed since a previous run."""
    print()
    print(f"{C.BOLD}{C.CY}surface — diff since last scan{C.END}")
    if d["new_takeovers"]:
        print(f"{C.R}{C.BOLD}⚠ New possible takeover(s) ({len(d['new_takeovers'])}) ⚠{C.END}")
        for f in d["new_takeovers"]:
            print(f"  {C.R}▸{C.END} {f['host']} -> {f['cname']}  [{f['service']}]")
    if d["new_origin_candidates"]:
        print(f"{C.R}{C.BOLD}⚠ New possible origin IP(s) ({len(d['new_origin_candidates'])}) ⚠{C.END}")
        for c in d["new_origin_candidates"]:
            print(f"  {C.R}▸{C.END} {c['ip']}  [{c['confidence']}]")
    if d["new_hosts"]:
        print(f"{C.G}+ {len(d['new_hosts'])} new host(s):{C.END} {', '.join(d['new_hosts'][:20])}"
              f"{' ...' if len(d['new_hosts']) > 20 else ''}")
    if d["gone_hosts"]:
        print(f"{C.GR}- {len(d['gone_hosts'])} host(s) gone:{C.END} {', '.join(d['gone_hosts'][:20])}"
              f"{' ...' if len(d['gone_hosts']) > 20 else ''}")
    if d["new_live"]:
        print(f"{C.G}+ {len(d['new_live'])} newly live:{C.END} {', '.join(d['new_live'][:20])}")
    if d["gone_live"]:
        print(f"{C.Y}- {len(d['gone_live'])} no longer live:{C.END} {', '.join(d['gone_live'][:20])}")
    if not any(d.values()):
        print(f"{C.GR}No changes since the last scan.{C.END}")
    print()

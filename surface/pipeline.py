"""Orchestrates the full discovery pipeline: passive + active sources -> resolve -> probe live.

    assetfinder, subfinder, wayback, crt.sh, zone xfer, hackertarget, urlscan  ─┐
                                                                                 ├─> merge/dedupe
    alterations (permute already-found names) ────────────────────────────────┘
                     │
                     ├─> wildcard-aware bruteforce ──┐
                     │                                ├─> dnsx (resolve) ─> httpx (live, multi-port, TLS-SAN)
                     └────────────────────────────────┘                        │
                                                          new in-scope SAN hosts <──┘
                                                                     │
                     ASN/PTR/reverse-IP per unique IP (gated by shared-infra) ──> related_infrastructure
                     MX/SPF/DMARC for the apex domain ──────────────────────────> email_security
                     real-origin-IP finder, only when fronted by a WAF/CDN ────> origin_candidates
                     takeover check (dangling CNAMEs) ──────────────────────────> takeover_findings
                     cloud bucket enumeration (S3/GCS/Azure) ───────────────────> cloud_buckets
                     dnstwist (TLD/typo siblings) -> own resolve+probe ────────> sibling_domains (never merged)

    Scope filter (exclude/include) is applied once, at the end, to every host-shaped list.
"""
from __future__ import annotations

import ipaddress
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import (
    alterations,
    asn,
    bruteforce,
    buckets,
    certspotter,
    crtsh,
    deps,
    dns_records,
    github_search,
    hackertarget,
    jsmine,
    origin,
    permutations,
    portscan,
    rapiddns,
    runners,
    screenshots,
    takeover,
    urlscan,
    waf_detect,
    wayback,
    wildcard,
    zonetransfer,
)
from .runners import ToolUnavailable
from .scope import ScopeFilter

_GUESSED_ONLY_SOURCES = {"bruteforce", "alterations"}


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
class RelatedHost:
    """A host found via reverse-IP lookup on one of the target's own (non-shared) IPs — usually
    a different, unrelated-by-name domain sharing dedicated infrastructure with the target."""
    host: str
    ip: str
    asn: str | None
    as_name: str | None
    reason: str = "reverse-ip"
    live: dict | None = None

    def to_dict(self) -> dict:
        return {"host": self.host, "ip": self.ip, "asn": self.asn, "as_name": self.as_name,
                "reason": self.reason, "live": self.live}


@dataclass
class DiscoveryResult:
    target: str
    domain: str | None
    elapsed: float
    hosts: list[HostRecord]
    sibling_domains: list[permutations.SiblingDomain] = field(default_factory=list)
    related_infrastructure: list[RelatedHost] = field(default_factory=list)
    asn_info: list[dict] = field(default_factory=list)
    takeover_findings: list[dict] = field(default_factory=list)
    cloud_buckets: list[dict] = field(default_factory=list)
    origin_candidates: list[dict] = field(default_factory=list)
    email_security: dict | None = None
    screenshots: dict[str, str] = field(default_factory=dict)  # url -> local image path
    open_ports: dict[str, list[int]] = field(default_factory=dict)  # host -> open TCP ports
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
            "related_infrastructure": [r.to_dict() for r in self.related_infrastructure],
            "asn_info": self.asn_info,
            "takeover_findings": self.takeover_findings,
            "cloud_buckets": self.cloud_buckets,
            "origin_candidates": self.origin_candidates,
            "email_security": self.email_security,
            "screenshots": self.screenshots,
            "open_ports": self.open_ports,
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
    if name in deps.OPTIONAL_TOOLS:
        return deps.OPTIONAL_TOOLS[name][3]
    return _PY_PACKAGE_HINTS.get(name, f"pip install {name}")


def _try(fn, skipped: dict[str, str], default):
    try:
        return fn()
    except ToolUnavailable as e:
        skipped[str(e)] = _hint_for(str(e))
        return default
    except FileNotFoundError as e:
        # A bundled resource file (e.g. the takeover fingerprint list) missing from this
        # install shouldn't lose everything already found by then — surface it as a normal
        # skipped stage instead of crashing the whole run.
        skipped[f"missing file: {e.filename or e}"] = (
            "a bundled resource is missing from this install — usually a broken/incomplete "
            "package; reinstall with `pipx install --force "
            "git+https://github.com/Sampeerez/surface` (or `git pull` for an editable install)"
        )
        return default


def _investigate_ip(ip: str, timeout: int, skipped: dict[str, str]) -> dict:
    info = _try(lambda: asn.asn_for_ip(ip, timeout), skipped, None) or {}
    ptr = _try(lambda: asn.ptr_for_ip(ip, timeout), skipped, None)
    return {"ip": ip, "asn": info.get("asn"), "as_name": info.get("as_name"),
           "country": info.get("country"), "ptr": ptr}


def _investigate_infrastructure(resolved: dict[str, list[str]], by_host: dict, domain: str,
                                 timeout: int, reverse_ip_timeout: int, http_timeout: int,
                                 extra_ports: str | None, skipped: dict[str, str],
                                 net: dict | None = None,
                                 ) -> tuple[list[dict], list[RelatedHost]]:
    unique_ips = {ip for ips in resolved.values() for ip in ips
                 if _is_ipv4_or_v6(ip)}
    if not unique_ips:
        return [], []

    with ThreadPoolExecutor(max_workers=10) as pool:
        asn_results = list(pool.map(lambda ip: _investigate_ip(ip, timeout, skipped), unique_ips))

    asn_info = [r for r in asn_results if r["asn"]]
    related: list[RelatedHost] = []
    prefix_cache: dict[str, list[str]] = {}
    for row in asn_info:
        if asn.is_shared_infra(row["as_name"]):
            continue
        asn_num = row["asn"]
        if asn_num not in prefix_cache:
            prefix_cache[asn_num] = _try(lambda a=asn_num: asn.prefixes_for_asn(a, timeout), skipped, [])
        row["prefixes"] = prefix_cache[asn_num]
        new_hosts = _try(lambda ip=row["ip"]: asn.reverse_ip_hosts(ip, reverse_ip_timeout), skipped, set())
        new_hosts = {h for h in new_hosts if h not in by_host and h != domain}
        if not new_hosts:
            continue
        related_live = _try(
            lambda hs=new_hosts: runners.run_httpx(hs, http_timeout, extra_ports=extra_ports, **(net or {})),
            skipped, {})
        for h in new_hosts:
            related.append(RelatedHost(host=h, ip=row["ip"], asn=asn_num, as_name=row["as_name"],
                                       live=related_live.get(h)))
    return asn_info, related


def _is_ipv4_or_v6(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def discover(
    target: str, *,
    dns_timeout: int = 180, http_timeout: int = 240,
    assetfinder_timeout: int = 120, subfinder_timeout: int = 180, wayback_timeout: int = 30,
    crtsh_timeout: int = 30, zonetransfer_timeout: int = 20, hackertarget_timeout: int = 15,
    urlscan_timeout: int = 20, certspotter_timeout: int = 20, rapiddns_timeout: int = 20,
    js_mining_timeout: int = 10,
    bruteforce_timeout: int = 900, dnstwist_timeout: int = 180,
    asn_timeout: int = 10, reverse_ip_timeout: int = 15,
    takeover_dns_timeout: int = 60, takeover_http_timeout: int = 60,
    buckets_timeout: int = 10, buckets_max_workers: int = 30, buckets_max_base_words: int = 30,
    dns_records_timeout: int = 10,
    origin_history_timeout: int = 10, origin_dns_timeout: int = 30, origin_probe_timeout: int = 10,
    screenshots_timeout: int = 600, screenshots_threads: int = 6, screenshots_page_timeout: int = 30,
    use_wayback: bool = True, use_crtsh: bool = True, use_zonetransfer: bool = True,
    use_hackertarget: bool = True, use_urlscan: bool = True, use_alterations: bool = True,
    use_certspotter: bool = True, use_rapiddns: bool = True, use_js_mining: bool = True,
    use_github: bool = False, github_token: str | None = None,
    use_bruteforce: bool = True, use_permutations: bool = True,
    use_asn: bool = True, use_takeover: bool = True, use_buckets: bool = True,
    use_dns_records: bool = True, use_origin_finder: bool = True,
    use_screenshots: bool = False, screenshots_out_dir: str | None = None,
    use_full_port_scan: bool = False, full_port_scan_spec: str = "1000",
    full_port_scan_timeout: int = 1800, full_port_scan_rate: int | None = None,
    full_port_scan_exclude_cdn: bool = False,
    wordlist_path: str | None = None, wordlist_size: str = "large",
    tld_file: str | None = permutations.DEFAULT_TLD_FILE,
    extra_ports: str | None = "8443,9443,8080",
    proxy: str | None = None, resolvers: str | None = None, rate_limit: int | None = None,
    scope: ScopeFilter | None = None,
    on_progress=None,
) -> DiscoveryResult:
    """Run the full discovery pipeline for one domain/IP/URL target.

    on_progress(stage: str) is called before each stage, for a live console status line.

    proxy/resolvers/rate_limit are passed straight through to every Go-binary stage (dnsx,
    httpx, subfinder) — e.g. to route through Burp, use trusted resolvers, or go slow for
    stealth. The pure-HTTP passive sources (Wayback, crt.sh, HackerTarget, urlscan.io, ASN
    lookups, bucket enumeration) don't go through a proxy yet — low-volume, one-shot queries
    where it matters far less than for the high-volume dnsx/httpx stages.
    """
    start = time.monotonic()
    scope = scope or ScopeFilter()
    host_or_ip, domain = normalize_target(target)
    skipped: dict[str, str] = {}
    # Only non-None values are included, so **net is a no-op when nothing is set — callers that
    # don't care about proxy/resolvers/rate-limit never need to accept arbitrary extra kwargs.
    net = {k: v for k, v in {"proxy": proxy, "resolvers": resolvers, "rate_limit": rate_limit}.items()
          if v is not None}

    def progress(msg: str) -> None:
        if on_progress:
            on_progress(msg)

    if domain is None:
        progress("probing the IP with httpx")
        live = _try(lambda: runners.run_httpx({host_or_ip}, http_timeout, extra_ports=extra_ports, **net),
                   skipped, {})
        rec = HostRecord(host=host_or_ip, sources=["input"], ips=[host_or_ip], live=live.get(host_or_ip))
        asn_info, related = ([], [])
        if use_asn:
            progress("looking up ASN / PTR / reverse-IP")
            asn_info, related = _investigate_infrastructure(
                {host_or_ip: [host_or_ip]}, {host_or_ip: {"input"}}, host_or_ip,
                asn_timeout, reverse_ip_timeout, http_timeout, extra_ports, skipped, net)
        hosts = [] if scope.is_excluded(rec.host, rec.ips) else [rec]
        related = [r for r in related if not scope.is_excluded(r.host)]
        return DiscoveryResult(target=target, domain=None, elapsed=time.monotonic() - start,
                               hosts=hosts, related_infrastructure=related, asn_info=asn_info,
                               skipped_tools=skipped)

    by_host: dict[str, set[str]] = {domain: {"input"}}
    for extra in scope.include_hosts:
        by_host.setdefault(extra.strip(".").lower(), set()).add("manual")

    # --- passive collectors, in parallel ---
    sources_used = ["assetfinder", "subfinder"]
    for name, flag in (("wayback", use_wayback), ("crt.sh", use_crtsh), ("zone transfer", use_zonetransfer),
                       ("hackertarget", use_hackertarget), ("urlscan", use_urlscan),
                       ("certspotter", use_certspotter), ("rapiddns", use_rapiddns),
                       ("github", use_github and bool(github_token))):
        if flag:
            sources_used.append(name)
    progress(f"enumerating subdomains ({', '.join(sources_used)})")
    with ThreadPoolExecutor(max_workers=10) as pool:
        futs = {
            "assetfinder": pool.submit(_try, lambda: runners.run_assetfinder(domain, assetfinder_timeout),
                                       skipped, set()),
            "subfinder": pool.submit(_try, lambda: runners.run_subfinder(domain, subfinder_timeout, **net),
                                     skipped, set()),
        }
        if use_wayback:
            futs["wayback"] = pool.submit(wayback.hostnames_for_domain, domain, wayback_timeout)
        if use_crtsh:
            futs["crt.sh"] = pool.submit(crtsh.hostnames_for_domain, domain, crtsh_timeout)
        if use_zonetransfer:
            futs["zone transfer"] = pool.submit(
                _try, lambda: zonetransfer.hostnames_for_domain(domain, zonetransfer_timeout), skipped, set())
        if use_hackertarget:
            futs["hackertarget"] = pool.submit(hackertarget.hostnames_for_domain, domain, hackertarget_timeout)
        if use_urlscan:
            futs["urlscan"] = pool.submit(urlscan.hostnames_for_domain, domain, urlscan_timeout)
        if use_certspotter:
            futs["certspotter"] = pool.submit(certspotter.hostnames_for_domain, domain, certspotter_timeout)
        if use_rapiddns:
            futs["rapiddns"] = pool.submit(rapiddns.hostnames_for_domain, domain, rapiddns_timeout)
        if use_github and github_token:
            futs["github"] = pool.submit(github_search.hostnames_for_domain, domain, github_token)
        for source, fut in futs.items():
            for h in fut.result():
                h = h.strip(".").lower()
                if h == domain or h.endswith("." + domain):
                    by_host.setdefault(h, set()).add(source)

    # --- smart permutation of already-found names (Amass-style alterations) ---
    if use_alterations:
        alt_candidates = alterations.generate(set(by_host), domain)
        if alt_candidates:
            progress(f"permuting {len(by_host)} found name(s) into {len(alt_candidates)} new candidate(s)")
        for h in alt_candidates:
            by_host.setdefault(h, set()).add("alterations")

    # --- wildcard-DNS detection + bruteforce ---
    wildcard_ips: set[str] = set()
    bf_resolved: dict[str, list[str]] = {}
    if use_bruteforce or use_alterations:
        progress("checking for a wildcard DNS record")
        wildcard_ips = _try(lambda: wildcard.detect(domain, timeout=min(dns_timeout, 30), net=net),
                           skipped, set())
    if use_bruteforce:
        words = bruteforce.load_wordlist(wordlist_path, wordlist_size)
        progress(f"fuzzing {len(words)} candidate subdomain(s) with dnsx")
        bf_resolved = _try(
            lambda: bruteforce.resolve_candidates(domain, words, bruteforce_timeout, skip=set(by_host),
                                                  net=net),
            skipped, {},
        )
        for h in bf_resolved:
            by_host.setdefault(h, set()).add("bruteforce")

    # --- resolve everything not already resolved by bruteforce ---
    to_resolve = set(by_host) - set(bf_resolved)
    progress(f"resolving {len(to_resolve)} more candidate host(s) with dnsx")
    passive_resolved = _try(lambda: runners.run_dnsx(to_resolve, dns_timeout, **net), skipped, {})
    resolved = {**passive_resolved, **bf_resolved}

    # --- probe live, multi-port, TLS-SAN harvesting ---
    progress(f"probing {len(resolved)} resolved host(s) with httpx")
    live = _try(lambda: runners.run_httpx(set(resolved) or set(by_host), http_timeout,
                                          extra_ports=extra_ports, **net), skipped, {})

    # --- full power first; back off only in reaction to a real WAF/rate-limit signal, never
    # pre-emptively. A clean target never pays a coverage cost for protection it doesn't have. ---
    blocked = {h for h, info in live.items() if waf_detect.looks_blocked(info)}
    if blocked:
        progress(f"{len(blocked)} host(s) look WAF/rate-limit-blocked — retrying slower")
        retry_net = {**net, "rate_limit": min(net.get("rate_limit", 2), 2)}
        retried = _try(lambda: runners.run_httpx(blocked, http_timeout, extra_ports=extra_ports,
                                                 body_preview=300, **retry_net), skipped, {})
        recovered = 0
        for h in blocked:
            info = retried.get(h)
            if info and not waf_detect.looks_blocked(info):
                live[h] = info
                recovered += 1
            elif h in live:
                live[h]["waf_blocked"] = True
        if recovered:
            progress(f"{recovered}/{len(blocked)} recovered after slowing down")
        if recovered < len(blocked):
            progress(f"{len(blocked) - recovered} host(s) still blocked after slowing down — "
                     f"see the report (try an even lower --rate-limit, or test from an "
                     f"allow-listed source)")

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
        san_resolved = _try(lambda: runners.run_dnsx(san_hosts, dns_timeout, **net), skipped, {})
        resolved.update(san_resolved)
        if san_resolved:
            san_live = _try(lambda: runners.run_httpx(set(san_resolved), http_timeout,
                                                       extra_ports=extra_ports, **net), skipped, {})
            live.update(san_live)

    # --- one bounded extra round for new in-scope hostnames mined from live pages' own JS/CSS —
    # a hostname that only exists inside a page's own JS was never going to show up in a CT log,
    # passive-DNS service, or a wordlist guess ---
    if use_js_mining and live:
        progress(f"mining {len(live)} live page(s) + their JS/CSS for hidden hostnames")
        mined = _try(lambda: jsmine.mine_live_hosts(live, domain, js_mining_timeout), skipped, set())
        js_hosts = {h for h in mined if (h == domain or h.endswith("." + domain)) and h not in by_host}
        if js_hosts:
            for h in js_hosts:
                by_host.setdefault(h, set()).add("js-mining")
            js_resolved = _try(lambda: runners.run_dnsx(js_hosts, dns_timeout, **net), skipped, {})
            resolved.update(js_resolved)
            if js_resolved:
                js_live = _try(lambda: runners.run_httpx(set(js_resolved), http_timeout,
                                                         extra_ports=extra_ports, **net), skipped, {})
                live.update(js_live)

    # --- organization infrastructure: ASN, netblocks, PTR, reverse-IP ---
    asn_info: list[dict] = []
    related_infrastructure: list[RelatedHost] = []
    if use_asn:
        progress(f"looking up ASN / PTR / reverse-IP for {len({ip for v in resolved.values() for ip in v})} IP(s)")
        asn_info, related_infrastructure = _investigate_infrastructure(
            resolved, by_host, domain, asn_timeout, reverse_ip_timeout, http_timeout, extra_ports,
            skipped, net)

    # --- mail/DNS posture (MX, SPF, DMARC) for the apex domain — computed early: its SPF
    # record is also one of the origin-finder's candidate sources, right below ---
    email_security: dict | None = None
    if use_dns_records:
        email_security = _try(lambda: dns_records.lookup(domain, dns_records_timeout), skipped, None)

    # --- real origin IP behind a WAF/CDN, only when the target actually looks fronted by one ---
    origin_candidates: list[dict] = []
    if use_origin_finder:
        front_result = live.get(domain) or live.get(f"www.{domain}") or {}
        front_tech = front_result.get("tech") or []
        front_ips = set(front_result.get("ips") or [])
        fronted_by = origin.detect_front(front_tech, cdn_name=front_result.get("cdn_name"))
        if not fronted_by and front_ips:
            for row in asn_info:
                if row["ip"] in front_ips and asn.is_shared_infra(row.get("as_name")):
                    fronted_by = row.get("as_name") or "shared cloud/CDN"
                    break
        if fronted_by:
            progress(f"target looks fronted by {fronted_by} — searching for the real origin IP")
            asn_by_ip = {row["ip"]: row.get("as_name") for row in asn_info}
            origin_candidates = _try(
                lambda: origin.find_origin(
                    domain, front_tech=front_tech, front_result=front_result, resolved=resolved,
                    email_security=email_security, asn_by_ip=asn_by_ip,
                    history_timeout=origin_history_timeout, dns_timeout=origin_dns_timeout,
                    probe_timeout=origin_probe_timeout, net=net),
                skipped, [],
            )

    # --- full TCP port scan (naabu), opt-in only — noisier than everything else by default ---
    open_ports: dict[str, list[int]] = {}
    if use_full_port_scan and resolved:
        progress(f"full port scan ({full_port_scan_spec}) on {len(resolved)} resolved host(s)")
        open_ports = _try(
            lambda: portscan.scan(set(resolved), top_ports=full_port_scan_spec,
                                  timeout=full_port_scan_timeout, rate=full_port_scan_rate,
                                  proxy=proxy, resolvers=resolvers,
                                  exclude_cdn=full_port_scan_exclude_cdn),
            skipped, {},
        )

    # --- subdomain takeover check (dangling CNAMEs) ---
    takeover_findings: list[dict] = []
    if use_takeover:
        progress("checking for dangling CNAMEs (subdomain takeover)")
        takeover_findings = _try(
            lambda: takeover.check(set(by_host), dns_timeout=takeover_dns_timeout,
                                   http_timeout=takeover_http_timeout, net=net),
            skipped, [],
        )

    # --- cloud bucket enumeration (S3 / GCS / Azure) ---
    cloud_buckets: list[dict] = []
    if use_buckets:
        # Prefer labels confirmed by a real source over blind bruteforce/alterations guesses —
        # "assets"/"backup"/"cdn" actually seen in a real subdomain is a far better bucket-name
        # signal than an arbitrary wordlist word that happened to resolve.
        base_words = {domain.split(".")[0]} | {
            h.split(".")[0] for h, srcs in by_host.items()
            if h != domain and not (srcs <= _GUESSED_ONLY_SOURCES)
        }
        checked_words = min(len(base_words), buckets_max_base_words)
        progress(f"checking {checked_words} base word(s) (of {len(base_words)} found) "
                f"for cloud storage buckets across S3/GCS/Azure")
        cloud_buckets = buckets.scan(base_words, timeout=buckets_timeout, max_workers=buckets_max_workers,
                                     max_base_words=buckets_max_base_words)

    # --- sibling/TLD/typo domains (dnstwist), kept separate ---
    sibling_domains: list[permutations.SiblingDomain] = []
    if use_permutations:
        progress("fuzzing sibling/TLD/typo domains with dnstwist")
        sibling_domains = _try(
            lambda: permutations.discover(domain, tld_file=tld_file, dnstwist_timeout=dnstwist_timeout,
                                          http_timeout=http_timeout, net=net),
            skipped, [],
        )

    # --- screenshots (gowitness), opt-in only ---
    shots: dict[str, str] = {}
    if use_screenshots:
        urls = {info["url"] for info in live.values() if info.get("url")}
        if urls:
            progress(f"screenshotting {len(urls)} live host(s) with gowitness")
            out_dir = screenshots_out_dir or f"./surface-screenshots-{domain}"
            shots = _try(
                lambda: screenshots.capture(urls, out_dir, timeout=screenshots_timeout,
                                            threads=screenshots_threads,
                                            per_page_timeout=screenshots_page_timeout),
                skipped, {},
            )

    # --- build host records, label (never drop) wildcard-only guessed hits ---
    hosts = []
    for h, srcs in by_host.items():
        ips = resolved.get(h, [])
        is_wildcard_only = bool(srcs <= _GUESSED_ONLY_SOURCES and wildcard_ips and ips
                               and set(ips).issubset(wildcard_ips))
        hosts.append(HostRecord(host=h, sources=sorted(srcs), ips=ips, live=live.get(h),
                                wildcard_match=is_wildcard_only))
    hosts.sort(key=lambda r: (not r.is_live, not r.resolved, r.wildcard_match, r.host))

    # --- scope filter, applied last, to every host-shaped list ---
    hosts = [r for r in hosts if not scope.is_excluded(r.host, r.ips)]
    sibling_domains = [s for s in sibling_domains if not scope.is_excluded(s.domain, s.ips)]
    related_infrastructure = [r for r in related_infrastructure if not scope.is_excluded(r.host, [r.ip])]
    takeover_findings = [f for f in takeover_findings if not scope.is_excluded(f["host"])]
    origin_candidates = [c for c in origin_candidates if not scope.is_excluded(domain, [c["ip"]])]

    return DiscoveryResult(target=target, domain=domain, elapsed=time.monotonic() - start,
                           hosts=hosts, sibling_domains=sibling_domains,
                           related_infrastructure=related_infrastructure, asn_info=asn_info,
                           takeover_findings=takeover_findings, cloud_buckets=cloud_buckets,
                           origin_candidates=origin_candidates,
                           email_security=email_security, screenshots=shots, open_ports=open_ports,
                           wildcard_ips=sorted(wildcard_ips), skipped_tools=skipped)

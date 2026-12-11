"""surface: attack-surface discovery CLI — subdomains, resolved IPs, live hosts."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime

from . import config, deps
from .console import Colors as C
from .console import eprint
from .diff import compare
from .html_report import write_html
from .pipeline import DiscoveryResult, discover
from .report import DisplayFilter, apply_filter, print_diff, print_report, write_json
from .scope import ScopeFilter, load_pattern_file

_EPILOG = """\
Authorized targets only. This tool actively queries third-party DNS resolvers, brute-forces
subdomains, fuzzes sibling/TLD/typo domains, looks up the organization's ASN/netblocks and
reverse-IP neighbors, probes for subdomain takeover and public cloud buckets, and sends real
HTTP(S) requests to every live host it finds. Only point it at domains/IPs you own or are
explicitly authorized to test.

Examples:
  surface example.com
  surface example.com --json-out example.json
  surface example.com --wordlist-size small --no-permutations   (fast pass)
  surface example.com --exclude '*.cdn.example.com' --exclude 203.0.113.0/24
  surface example.com --live-only --status 2xx,3xx
  surface 93.184.216.34
  surface https://example.com/some/path
"""

_PY_PACKAGES = {
    "dnspython": ("dns", "zone transfer (AXFR)"),
    "dnstwist": ("dnstwist", "sibling/TLD/typo domain fuzzing"),
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="surface",
        description="Find the entire attack surface for a domain/IP/URL — subdomains (passive "
                    "sources, certificate transparency, zone transfer, bruteforce), resolved "
                    "IPs, live hosts, and sibling/TLD/typo domains.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?", help="domain, IP, or URL to map (or use --targets-file)")
    p.add_argument("--targets-file", metavar="PATH",
                   help="one target per line — runs the whole pipeline for each")
    p.add_argument("--json-out", metavar="PATH", help="write the full result as JSON to this path "
                   "(a JSON array when --targets-file is used)")
    p.add_argument("--html-out", metavar="PATH",
                   help="write a self-contained dark-themed HTML report (single-target runs only)")
    p.add_argument("--diff", metavar="PATH",
                   help="compare against a previous --json-out result (single-target runs only)")
    p.add_argument("--scan-secrets", action="store_true",
                   help="after discovery, scan every live host for exposed secrets via a "
                        "locally-installed `exhume` (also works with --targets-file — runs "
                        "once per target; exhume installs separately — see "
                        "https://github.com/Sampeerez/exhume)")
    p.add_argument("--watch", type=int, default=0, metavar="SECONDS",
                   help="continuous monitoring: repeat discovery every SECONDS, printing a diff "
                        "against the previous cycle (Ctrl+C to stop); single-target only")

    cfg = p.add_argument_group("profile / config")
    cfg.add_argument("--profile", choices=sorted(config.PROFILES), help="quick=fast pass, "
                     "full=exhaustive (default), stealth=slow and quiet")
    cfg.add_argument("--config", metavar="PATH", dest="config_file",
                     help="YAML file of settings, same keys as this --help's flag names "
                          "(e.g. no_bruteforce: true, wordlist_size: small)")

    stages = p.add_argument_group("stages (everything is on by default — dial back for speed)")
    stages.add_argument("--no-wayback", action="store_true", help="skip Wayback Machine hostname mining")
    stages.add_argument("--no-crtsh", action="store_true", help="skip certificate-transparency (crt.sh)")
    stages.add_argument("--no-zonetransfer", action="store_true", help="skip the AXFR zone-transfer attempt")
    stages.add_argument("--no-hackertarget", action="store_true", help="skip HackerTarget's passive lookup")
    stages.add_argument("--no-urlscan", action="store_true", help="skip urlscan.io's passive search")
    stages.add_argument("--no-certspotter", action="store_true",
                        help="skip certspotter.com's certificate-transparency search")
    stages.add_argument("--no-rapiddns", action="store_true", help="skip rapiddns.io's passive lookup")
    stages.add_argument("--no-js-mining", action="store_true",
                        help="skip mining live pages' own JS/CSS for hidden hostnames")
    stages.add_argument("--github-token", default=None, metavar="TOKEN",
                        help="enables GitHub code search as a hostname source (free to create, "
                             "off unless provided; falls back to $GITHUB_TOKEN)")
    stages.add_argument("--no-alterations", action="store_true",
                        help="skip permuting already-found names (env words, numbers, suffixes)")
    stages.add_argument("--no-bruteforce", action="store_true", help="skip subdomain fuzzing/bruteforce")
    stages.add_argument("--no-permutations", action="store_true",
                        help="skip sibling/TLD/typo domain fuzzing (dnstwist)")
    stages.add_argument("--no-asn", action="store_true",
                        help="skip ASN/netblock/PTR/reverse-IP organization-infrastructure lookup")
    stages.add_argument("--no-takeover", action="store_true", help="skip subdomain takeover detection")
    stages.add_argument("--no-buckets", action="store_true", help="skip cloud storage bucket enumeration")
    stages.add_argument("--no-dns-records", action="store_true",
                        help="skip MX/SPF/DMARC mail-posture lookup")
    stages.add_argument("--no-origin-finder", action="store_true",
                        help="skip looking for the real origin IP behind a WAF/CDN")
    stages.add_argument("--no-autoinstall", action="store_true",
                        help="don't try to install missing tools via brew/go/pip")
    stages.add_argument("--ports", metavar="PORTS", default="8443,9443,8080",
                        help="extra ports to probe beyond 80/443 (nmap syntax), empty to disable")

    opt = p.add_argument_group("opt-in only (off by default — more invasive/resource-heavy)")
    opt.add_argument("--screenshots", action="store_true",
                     help="screenshot every live host with gowitness (downloads Chromium on first use)")
    opt.add_argument("--screenshots-out", metavar="DIR",
                     help="where to save screenshots (default: ./surface-screenshots-<domain>)")
    opt.add_argument("--full-port-scan", action="store_true",
                     help="full TCP port scan (naabu) on every resolved host — noisier and more "
                          "likely to trip an IDS/firewall than anything else this tool does by default")
    opt.add_argument("--full-port-scan-ports", metavar="SPEC", default="1000",
                     help="naabu preset (100/1000/full) or an explicit spec like 8000-9000 (default: 1000)")
    opt.add_argument("--full-port-scan-rate", type=int, metavar="N",
                     help="packets/second for the port scan (naabu's own rate, separate from --rate-limit)")
    opt.add_argument("--full-port-scan-exclude-cdn", action="store_true",
                     help="only check 80/443 on hosts naabu identifies as CDN/WAF "
                          "infrastructure instead of sweeping every port on them — the full "
                          "sweep runs everywhere by default (max coverage first)")

    wl = p.add_argument_group("bruteforce wordlist")
    wl.add_argument("--wordlist", metavar="PATH", help="custom wordlist, one word per line")
    wl.add_argument("--wordlist-size", choices=["small", "medium", "large"], default="large",
                    help="small=~5k, medium=~20k, large=~110k (default: large, exhaustive)")

    sc = p.add_argument_group("scope")
    sc.add_argument("--exclude", action="append", default=[], metavar="PATTERN",
                    help="exact host, glob (*.cdn.example.com), or CIDR — repeatable")
    sc.add_argument("--exclude-file", metavar="PATH", help="one exclude pattern per line")
    sc.add_argument("--include-host", action="append", default=[], metavar="HOST",
                    help="treat an extra host as first-class in-scope — repeatable")
    sc.add_argument("--scope-file", metavar="PATH", help="one extra in-scope host per line")

    fl = p.add_argument_group("display filters (applied to both the console report and --json-out)")
    fl.add_argument("--live-only", action="store_true", help="only show hosts with a live HTTP(S) service")
    fl.add_argument("--status", metavar="CODES", help="comma list, e.g. 200,301 or 2xx,3xx")
    fl.add_argument("--tech", metavar="NAME", help="only hosts whose detected tech matches NAME")
    fl.add_argument("--source", metavar="NAME", help="only hosts found via this source, e.g. bruteforce")
    fl.add_argument("--search", metavar="TEXT", help="only hosts whose name contains TEXT")

    net = p.add_argument_group("network (passed through to dnsx/httpx/subfinder)")
    net.add_argument("--proxy", metavar="URL", help="e.g. http://127.0.0.1:8080 to route through Burp")
    net.add_argument("--resolvers", metavar="LIST", help="comma-separated custom DNS resolvers")
    net.add_argument("--rate-limit", type=int, metavar="N", help="max requests/second (stealth: go low)")

    to = p.add_argument_group("timeouts (seconds)")
    to.add_argument("--assetfinder-timeout", type=int, default=120, metavar="SEC")
    to.add_argument("--subfinder-timeout", type=int, default=180, metavar="SEC")
    to.add_argument("--dns-timeout", type=int, default=180, metavar="SEC")
    to.add_argument("--http-timeout", type=int, default=240, metavar="SEC")
    to.add_argument("--wayback-timeout", type=int, default=30, metavar="SEC")
    to.add_argument("--crtsh-timeout", type=int, default=30, metavar="SEC")
    to.add_argument("--zonetransfer-timeout", type=int, default=20, metavar="SEC")
    to.add_argument("--bruteforce-timeout", type=int, default=900, metavar="SEC")
    to.add_argument("--dnstwist-timeout", type=int, default=180, metavar="SEC")
    to.add_argument("--hackertarget-timeout", type=int, default=15, metavar="SEC")
    to.add_argument("--urlscan-timeout", type=int, default=20, metavar="SEC")
    to.add_argument("--certspotter-timeout", type=int, default=20, metavar="SEC")
    to.add_argument("--rapiddns-timeout", type=int, default=20, metavar="SEC")
    to.add_argument("--js-mining-timeout", type=int, default=10, metavar="SEC")
    to.add_argument("--asn-timeout", type=int, default=10, metavar="SEC")
    to.add_argument("--reverse-ip-timeout", type=int, default=15, metavar="SEC")
    to.add_argument("--buckets-timeout", type=int, default=10, metavar="SEC")

    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("--no-prompt", action="store_true",
                    help="don't interactively ask how thorough to be — just use the flags given "
                         "(default behavior is used automatically anyway when not run from a "
                         "terminal, e.g. in scripts/CI)")
    p.add_argument("--update", action="store_true",
                    help="pull the latest commits into this editable install right now and exit "
                         "(works from anywhere surface is on PATH; no target needed)")
    return p


def _prepare_dependencies(args: argparse.Namespace) -> None:
    eprint(f"{C.CY}Preparing dependencies...{C.END}")
    for name, (_spec, binary, strategy, hint) in deps.TOOLS.items():
        if deps.which(binary):
            continue
        eprint(f"{C.CY}  installing {name} ({strategy})...{C.END}")
        ok, _ = deps.ensure_tool(name)
        if ok:
            eprint(f"{C.G}  {name} installed.{C.END}")
        else:
            eprint(f"{C.Y}  {name} unavailable — that stage will be skipped. Manual install: "
                   f"{hint}{C.END}")
    # OPTIONAL_TOOLS are only installed when their flag is actually used — most runs never
    # touch gowitness/naabu, so there's no point installing them every time.
    for flag, name in (("screenshots", "gowitness"), ("full_port_scan", "naabu")):
        if not getattr(args, flag):
            continue
        _spec, binary, strategy, hint = deps.OPTIONAL_TOOLS[name]
        if deps.which(binary):
            continue
        eprint(f"{C.CY}  installing {name} ({strategy})...{C.END}")
        ok, _ = deps.ensure_tool(name)
        if ok:
            eprint(f"{C.G}  {name} installed.{C.END}")
        else:
            eprint(f"{C.Y}  {name} unavailable — that stage will be skipped. Manual install: "
                   f"{hint}{C.END}")
    for pip_name, (module, used_for) in _PY_PACKAGES.items():
        if deps.has_module(module):
            continue
        eprint(f"{C.CY}  installing {pip_name} (pip)...{C.END}")
        if deps.ensure_python_package(module, pip_name):
            eprint(f"{C.G}  {pip_name} installed.{C.END}")
        else:
            eprint(f"{C.Y}  {pip_name} unavailable — {used_for} will be skipped. Manual install: "
                   f"pip install {pip_name}{C.END}")


def _build_scope(args: argparse.Namespace) -> ScopeFilter:
    exclude = list(args.exclude)
    if args.exclude_file:
        exclude += load_pattern_file(args.exclude_file)
    include_hosts = list(args.include_host)
    if args.scope_file:
        include_hosts += load_pattern_file(args.scope_file)
    return ScopeFilter(exclude=exclude, include_hosts=include_hosts)


def _build_display_filter(args: argparse.Namespace) -> DisplayFilter:
    statuses = [s.strip() for s in args.status.split(",")] if args.status else []
    return DisplayFilter(live_only=args.live_only, statuses=statuses, tech=args.tech,
                         source=args.source, search=args.search)


def _fit_to_terminal(line: str) -> str:
    """Truncate to the terminal's actual width. \\r only rewinds to the start of the terminal
    ROW the cursor is currently on, and \\033[K only clears from there to the end of that row —
    so a line longer than the terminal is wide wraps onto a second row that neither ever
    touches, leaving it behind on every redraw and piling up a new copy underneath each time."""
    width = shutil.get_terminal_size(fallback=(100, 24)).columns
    if width <= 1 or len(line) <= width:
        return line
    return line[: width - 1] + "…"


class _Spinner:
    """A live, in-place "still working" indicator for one pipeline stage — stages like
    bruteforcing 110k candidates or a full port scan can otherwise sit silent for minutes with
    nothing printed at all. Rewrites a single line (via \\r) rather than scrolling the terminal;
    finalizes to a single plain line, identical to the old static print, once stopped."""
    _FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, label: str):
        self.label = label
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        start = time.monotonic()
        i = 0
        while not self._stop_event.wait(0.2):
            elapsed = int(time.monotonic() - start)
            frame = self._FRAMES[i % len(self._FRAMES)]
            line = _fit_to_terminal(f"-> {self.label} {frame} {elapsed}s")
            sys.stderr.write(f"\r{C.DIM}{line}{C.END}\033[K")
            sys.stderr.flush()
            i += 1

    def stop(self) -> None:
        self._stop_event.set()
        self._thread.join(timeout=1)
        line = _fit_to_terminal(f"-> {self.label}")
        sys.stderr.write(f"\r{C.DIM}{line}{C.END}\033[K\n")
        sys.stderr.flush()


def _run_one(target: str, args: argparse.Namespace) -> DiscoveryResult:
    current_spinner: list[_Spinner | None] = [None]

    def on_progress(stage: str) -> None:
        if current_spinner[0]:
            current_spinner[0].stop()
        if sys.stderr.isatty():
            spinner = _Spinner(stage)
            spinner.start()
            current_spinner[0] = spinner
        else:
            eprint(f"{C.DIM}-> {stage}{C.END}")
            current_spinner[0] = None

    try:
        result = discover(
            target,
            dns_timeout=args.dns_timeout,
            http_timeout=args.http_timeout,
            assetfinder_timeout=args.assetfinder_timeout,
            subfinder_timeout=args.subfinder_timeout,
            wayback_timeout=args.wayback_timeout,
            crtsh_timeout=args.crtsh_timeout,
            zonetransfer_timeout=args.zonetransfer_timeout,
            hackertarget_timeout=args.hackertarget_timeout,
            urlscan_timeout=args.urlscan_timeout,
            certspotter_timeout=args.certspotter_timeout,
            rapiddns_timeout=args.rapiddns_timeout,
            js_mining_timeout=args.js_mining_timeout,
            bruteforce_timeout=args.bruteforce_timeout,
            dnstwist_timeout=args.dnstwist_timeout,
            asn_timeout=args.asn_timeout,
            reverse_ip_timeout=args.reverse_ip_timeout,
            buckets_timeout=args.buckets_timeout,
            use_wayback=not args.no_wayback,
            use_crtsh=not args.no_crtsh,
            use_zonetransfer=not args.no_zonetransfer,
            use_hackertarget=not args.no_hackertarget,
            use_urlscan=not args.no_urlscan,
            use_certspotter=not args.no_certspotter,
            use_rapiddns=not args.no_rapiddns,
            use_js_mining=not args.no_js_mining,
            use_github=True, github_token=args.github_token or os.environ.get("GITHUB_TOKEN"),
            use_alterations=not args.no_alterations,
            use_bruteforce=not args.no_bruteforce,
            use_permutations=not args.no_permutations,
            use_asn=not args.no_asn,
            use_takeover=not args.no_takeover,
            use_buckets=not args.no_buckets,
            use_dns_records=not args.no_dns_records,
            use_origin_finder=not args.no_origin_finder,
            use_screenshots=args.screenshots,
            screenshots_out_dir=args.screenshots_out,
            use_full_port_scan=args.full_port_scan,
            full_port_scan_spec=args.full_port_scan_ports,
            full_port_scan_rate=args.full_port_scan_rate,
            full_port_scan_exclude_cdn=args.full_port_scan_exclude_cdn,
            wordlist_path=args.wordlist,
            wordlist_size=args.wordlist_size,
            extra_ports=args.ports or None,
            proxy=args.proxy,
            resolvers=args.resolvers,
            rate_limit=args.rate_limit,
            scope=_build_scope(args),
            on_progress=on_progress,
        )
    finally:
        if current_spinner[0]:
            current_spinner[0].stop()
    return apply_filter(result, _build_display_filter(args))


def _find_repo_root(start_file: str) -> str | None:
    d = os.path.dirname(os.path.abspath(start_file))
    for _ in range(6):
        if os.path.isdir(os.path.join(d, ".git")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent
    return None


def _run_update() -> int:
    """`surface --update`: pull the latest commits right now, regardless of the once-a-day
    check's cache or whether this is an interactive terminal — the explicit, on-demand escape
    hatch for "I'm on PATH via pipx, I don't remember/care where the repo lives, just update"."""
    repo_root = _find_repo_root(__file__)
    if repo_root is None:
        eprint(f"{C.R}Not an editable git install — nothing to pull. Reinstall with "
               f"`pipx install --force git+https://github.com/Sampeerez/surface` instead.{C.END}")
        return 1
    eprint(f"{C.CY}Pulling latest changes into {repo_root} ...{C.END}")
    result = subprocess.run(["git", "-C", repo_root, "pull", "--ff-only"])
    return result.returncode


def _check_for_updates(no_prompt: bool) -> None:
    """An editable install (``pipx install -e`` / ``pip install -e``) runs straight off this git
    clone, so pulling is the entire update story — no reinstall needed. Checks origin's default
    branch HEAD against the local one, at most once a day, and offers to pull if they differ.
    Silently skipped for frozen (non-git) installs, non-interactive runs, or when offline."""
    if no_prompt or not (sys.stdin.isatty() and sys.stdout.isatty()):
        return
    repo_root = _find_repo_root(__file__)
    if repo_root is None:
        return
    cache_file = os.path.join(repo_root, ".git", ".last_update_check")
    try:
        if os.path.exists(cache_file) and time.time() - os.path.getmtime(cache_file) < 86400:
            return
        with open(cache_file, "w", encoding="utf-8"):
            pass
    except OSError:
        pass
    try:
        local = subprocess.run(["git", "-C", repo_root, "rev-parse", "HEAD"],
                                capture_output=True, text=True, timeout=3, check=True).stdout.strip()
        remote_out = subprocess.run(["git", "-C", repo_root, "ls-remote", "origin", "HEAD"],
                                     capture_output=True, text=True, timeout=5, check=True).stdout
        remote = remote_out.split()[0] if remote_out.split() else ""
    except (subprocess.SubprocessError, OSError):
        return
    if not local or not remote or local == remote:
        return
    eprint(f"{C.Y}A newer version of surface is available upstream — this install tracks the "
           f"git repo directly, so a pull is the whole update.{C.END}")
    try:
        choice = input(f"{C.BOLD}Pull it now? [y/N] > {C.END}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        choice = ""
    if choice == "y":
        subprocess.run(["git", "-C", repo_root, "pull", "--ff-only"])
        eprint(f"{C.GR}Updated. Re-run the command to use the new version.{C.END}\n")


def _interactive_power_prompt(args: argparse.Namespace, raw_argv: list[str]) -> None:
    """When run from a real terminal with none of the opt-in/heavier flags given explicitly,
    ask once how thorough to be instead of silently picking a side. Skipped for --targets-file
    (batch runs shouldn't block on input) and for any non-interactive invocation (scripts/CI get
    today's plain defaults, same as always)."""
    opt_in_flags = ("--screenshots", "--full-port-scan", "--scan-secrets")
    if args.targets_file or args.no_prompt or any(f in raw_argv for f in opt_in_flags):
        return
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return

    eprint(f"\n{C.CY}{C.BOLD}How thorough should this run be?{C.END}")
    eprint(f"  {C.BOLD}[1]{C.END} Standard (default) — passive+active discovery, bruteforce, "
           f"permutations, takeover/bucket checks. No screenshots, no full port scan, no "
           f"secrets scan.")
    eprint(f"  {C.BOLD}[2]{C.END} Maximum — also takes a screenshot of every live host, runs a "
           f"full TCP port scan (noisier, more likely to trip an IDS/firewall than anything "
           f"else this tool does), and scans every live host for exposed secrets via a locally-"
           f"installed `exhume`.")
    try:
        choice = input(f"{C.BOLD}[1/2, Enter=1] > {C.END}").strip()
    except (EOFError, KeyboardInterrupt):
        choice = ""
    if choice == "2":
        args.screenshots = True
        args.full_port_scan = True
        args.scan_secrets = True
        eprint(f"{C.GR}Maximum mode.{C.END}\n")
    else:
        eprint(f"{C.GR}Standard mode.{C.END}\n")


def _load_targets(args: argparse.Namespace) -> list[str]:
    if args.targets_file:
        with open(args.targets_file, encoding="utf-8") as f:
            return [line.split("#", 1)[0].strip() for line in f if line.split("#", 1)[0].strip()]
    if args.target:
        return [args.target]
    return []


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    pre_args, _ = parser.parse_known_args(argv)
    settings = {}
    if pre_args.profile:
        settings.update(config.PROFILES[pre_args.profile])
    if pre_args.config_file:
        settings.update(config.load_config_file(pre_args.config_file))
    if settings:
        parser.set_defaults(**settings)
    args = parser.parse_args(argv)
    C.auto(args.no_color)
    if args.update:
        return _run_update()
    _check_for_updates(args.no_prompt)

    targets = _load_targets(args)
    if not targets:
        parser.error("give a target, or --targets-file")
    if args.diff and len(targets) > 1:
        parser.error("--diff only supports a single target, not --targets-file")
    if args.html_out and len(targets) > 1:
        parser.error("--html-out only supports a single target, not --targets-file")
    if args.watch and len(targets) > 1:
        parser.error("--watch only supports a single target, not --targets-file")

    _interactive_power_prompt(args, sys.argv[1:] if argv is None else argv)

    eprint(f"{C.CY}{C.BOLD}surface{C.END}{C.CY} — attack-surface discovery. "
           f"Authorized targets only.{C.END}")
    if not args.no_autoinstall:
        _prepare_dependencies(args)

    if args.watch:
        return _watch_loop(targets[0], args)

    results = []
    for i, target in enumerate(targets):
        if len(targets) > 1:
            eprint(f"\n{C.CY}{C.BOLD}=== [{i + 1}/{len(targets)}] {target} ==={C.END}")
        result = _run_one(target, args)
        print_report(result)
        results.append(result)

    if args.diff:
        with open(args.diff, encoding="utf-8") as f:
            previous = json.load(f)
        print_diff(compare(previous, results[0].to_dict()))

    if args.html_out:
        write_html(results[0], args.html_out)
        eprint(f"{C.GR}HTML report written to {args.html_out}{C.END}")

    if args.json_out:
        if len(results) == 1:
            write_json(results[0], args.json_out)
        else:
            with open(args.json_out, "w", encoding="utf-8") as f:
                json.dump([r.to_dict() for r in results], f, indent=2, ensure_ascii=False)
        eprint(f"{C.GR}JSON written to {args.json_out}{C.END}")

    if args.scan_secrets:
        # The combined --json-out (a JSON array across every target) isn't a single surface
        # report exhume can consume, so only the single-target case can reuse that file as-is —
        # a batch run always hands exhume its own per-target temp report instead.
        reusable_json_out = args.json_out if len(results) == 1 else None
        for i, result in enumerate(results):
            if len(results) > 1:
                eprint(f"\n{C.CY}{C.BOLD}=== --scan-secrets [{i + 1}/{len(results)}] "
                       f"{result.target} ==={C.END}")
            _chain_into_exhume(result, reusable_json_out)
    return 0


def _watch_loop(target: str, args: argparse.Namespace) -> int:
    """Continuous monitoring: repeat discovery every args.watch seconds, diffing each cycle
    against the previous one. No state file between separate process runs — stopping and
    restarting starts a fresh baseline unless --diff PREVIOUS.json seeds the first comparison,
    exactly the existing one-shot --diff contract."""
    previous: dict | None = None
    if args.diff:
        with open(args.diff, encoding="utf-8") as f:
            previous = json.load(f)

    cycle = 0
    try:
        while True:
            cycle += 1
            eprint(f"{C.CY}{C.BOLD}=== watch cycle {cycle} — "
                   f"{datetime.now().isoformat(timespec='seconds')} ==={C.END}")
            result = _run_one(target, args)
            if previous is not None:
                print_diff(compare(previous, result.to_dict()))
            else:
                print_report(result)

            if args.html_out:
                write_html(result, args.html_out)
            if args.json_out:
                write_json(result, args.json_out)
            if args.scan_secrets:
                _chain_into_exhume(result, args.json_out)

            previous = result.to_dict()
            sys.stdout.flush()
            time.sleep(args.watch)
    except KeyboardInterrupt:
        eprint(f"\n{C.GR}Stopped watching after {cycle} cycle(s).{C.END}")
    return 0


def _chain_into_exhume(result: DiscoveryResult, json_out_path: str | None) -> None:
    """Collapse `surface ... --json-out r.json && exhume r.json` into one command: run a
    locally-installed exhume against this result's live hosts. Missing exhume is a hint, not a
    hard failure — exhume is a separate project the user installs on their own."""
    exhume_bin = shutil.which("exhume")
    if not exhume_bin:
        eprint(f"{C.Y}--scan-secrets: exhume not found on PATH — install it from "
               f"https://github.com/Sampeerez/exhume and try again{C.END}")
        return

    report_path, tmp_path = json_out_path, None
    if not report_path:
        fd, tmp_path = tempfile.mkstemp(suffix=".json", prefix="surface_report_")
        os.close(fd)
        write_json(result, tmp_path)
        report_path = tmp_path
    try:
        eprint(f"{C.CY}{C.BOLD}--scan-secrets{C.END}{C.CY}: handing every live host to exhume...{C.END}")
        sys.stdout.flush()  # keep this report's own output ahead of exhume's when piped to a file
        subprocess.run([exhume_bin, report_path])
    finally:
        if tmp_path:
            os.unlink(tmp_path)


if __name__ == "__main__":
    sys.exit(main())

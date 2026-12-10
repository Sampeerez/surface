"""subprocess wrappers for the external recon binaries (assetfinder, subfinder, dnsx, httpx)."""
from __future__ import annotations

import json
import subprocess

from . import deps


class ToolUnavailable(RuntimeError):
    """Raised when a required external binary isn't installed and couldn't be auto-installed."""


def _binary_path(name: str) -> str:
    path = deps.which(name)
    if not path:
        raise ToolUnavailable(name)
    return path


def _net_flags(proxy: str | None, resolvers: str | None, rate_limit: int | None,
              proxy_flag: str = "-proxy") -> list[str]:
    """Shared proxy/resolvers/rate-limit flags every binary here accepts natively (verified
    live), so an operator can route through Burp, use trusted resolvers, or go slow for stealth."""
    flags: list[str] = []
    if proxy:
        flags += [proxy_flag, proxy]
    if resolvers:
        flags += ["-r", resolvers]
    if rate_limit:
        flags += ["-rl", str(rate_limit)]
    return flags


def run_assetfinder(domain: str, timeout: int = 120) -> set[str]:
    # assetfinder has no proxy/resolver/rate-limit flags of its own (verified against its -help).
    binary = _binary_path("assetfinder")
    try:
        out = subprocess.run([binary, "--subs-only", domain], capture_output=True, timeout=timeout, text=True)
    except subprocess.TimeoutExpired:
        return set()
    return {line.strip().lower() for line in out.stdout.splitlines() if line.strip()}


def run_subfinder(domain: str, timeout: int = 180, *, proxy: str | None = None,
                  resolvers: str | None = None, rate_limit: int | None = None) -> set[str]:
    binary = _binary_path("subfinder")
    cmd = [binary, "-d", domain, "-silent"] + _net_flags(proxy, resolvers, rate_limit)
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout, text=True)
    except subprocess.TimeoutExpired:
        return set()
    return {line.strip().lower() for line in out.stdout.splitlines() if line.strip()}


def run_dnsx(hosts: set[str] | list[str], timeout: int = 180, *, include_aaaa: bool = True,
            proxy: str | None = None, resolvers: str | None = None,
            rate_limit: int | None = None) -> dict[str, list[str]]:
    """host -> resolved IPs (A and, by default, AAAA together). A host that doesn't resolve at
    all is left out entirely."""
    if not hosts:
        return {}
    binary = _binary_path("dnsx")
    stdin = "\n".join(sorted(hosts))
    cmd = [binary, "-silent", "-json", "-a"]
    if include_aaaa:
        cmd.append("-aaaa")
    cmd += _net_flags(proxy, resolvers, rate_limit)
    try:
        out = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout, text=True)
    except subprocess.TimeoutExpired:
        return {}
    resolved: dict[str, list[str]] = {}
    for line in out.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        host = row.get("host")
        ips = (row.get("a") or []) + (row.get("aaaa") or [])
        if host and ips:
            resolved[host.lower()] = ips
    return resolved


def run_dnsx_cname(hosts: set[str] | list[str], timeout: int = 180, *, proxy: str | None = None,
                   resolvers: str | None = None, rate_limit: int | None = None) -> dict[str, str]:
    """host -> its CNAME target, for hosts that have one. Used by the takeover check: a host
    with a CNAME pointing at a known-dangling service pattern is worth a closer look."""
    if not hosts:
        return {}
    binary = _binary_path("dnsx")
    stdin = "\n".join(sorted(hosts))
    cmd = [binary, "-silent", "-json", "-cname"] + _net_flags(proxy, resolvers, rate_limit)
    try:
        out = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout, text=True)
    except subprocess.TimeoutExpired:
        return {}
    cnames: dict[str, str] = {}
    for line in out.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        host, cname = row.get("host"), row.get("cname")
        if host and cname:
            cnames[host.lower()] = (cname[0] if isinstance(cname, list) else cname).rstrip(".").lower()
    return cnames


def run_httpx(hosts: set[str] | list[str], timeout: int = 240, *,
             extra_ports: str | None = None, tls_grab: bool = True,
             body_preview: int | None = None, proxy: str | None = None,
             resolvers: str | None = None, rate_limit: int | None = None) -> dict[str, dict]:
    """host -> {url, status_code, title, webserver, tech, ips, tls_sans}. A host with no live
    HTTP(S) service is left out entirely.

    extra_ports (nmap-syntax, e.g. "8443,9443,8080") probes a few common alternates beyond the
    default 80/443 — a modest catch, not a full port scan. If more than one port answers for the
    same host, the last one processed wins; this isn't meant to report every open port.

    httpx's own `-ports` flag REPLACES the default 80/443 instead of adding to them (verified
    live) — the defaults are spelled out explicitly here so extra_ports only ever adds, never
    silently drops the default-port probe.

    body_preview, when set, adds the first N chars of the response body as "body_preview" —
    only requested by callers that need to text-match a fingerprint (e.g. takeover detection);
    left off by default to keep the normal probe payload small.
    """
    if not hosts:
        return {}
    binary = _binary_path("httpx")
    stdin = "\n".join(sorted(hosts))
    cmd = [binary, "-silent", "-json", "-title", "-status-code", "-tech-detect", "-follow-redirects",
          "-cdn"]
    if tls_grab:
        cmd.append("-tls-grab")
    if extra_ports:
        cmd += ["-ports", f"http:80,https:443,{extra_ports}"]
    if body_preview:
        cmd += ["-body-preview", str(body_preview)]
    cmd += _net_flags(proxy, resolvers, rate_limit, proxy_flag="-http-proxy")
    try:
        out = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout, text=True)
    except subprocess.TimeoutExpired:
        return {}
    live: dict[str, dict] = {}
    for line in out.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        host = (row.get("input") or row.get("host") or "").lower().split(":")[0]
        if not host:
            continue
        tls = row.get("tls") or {}
        live[host] = {
            "url": row.get("url"),
            "status_code": row.get("status_code"),
            "title": row.get("title"),
            "webserver": row.get("webserver"),
            "tech": row.get("tech") or [],
            "ips": row.get("a") or [],
            "tls_sans": tls.get("subject_an") or [],
            "body_preview": row.get("body_preview"),
            # httpx's own cdncheck-backed detection (IP-range based, so it catches CDN/WAF
            # edges tech-detect's string matching on page content can miss) — surfaced so the
            # report can warn "this host is WAF/CDN-fronted" before anything noisier runs.
            "cdn_name": row.get("cdn_name"),
            "waf": row.get("cdn_type") == "waf",
        }
    return live

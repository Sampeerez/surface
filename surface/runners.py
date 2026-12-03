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


def run_assetfinder(domain: str, timeout: int = 120) -> set[str]:
    binary = _binary_path("assetfinder")
    try:
        out = subprocess.run([binary, "--subs-only", domain], capture_output=True, timeout=timeout, text=True)
    except subprocess.TimeoutExpired:
        return set()
    return {line.strip().lower() for line in out.stdout.splitlines() if line.strip()}


def run_subfinder(domain: str, timeout: int = 180) -> set[str]:
    binary = _binary_path("subfinder")
    try:
        out = subprocess.run([binary, "-d", domain, "-silent"], capture_output=True, timeout=timeout, text=True)
    except subprocess.TimeoutExpired:
        return set()
    return {line.strip().lower() for line in out.stdout.splitlines() if line.strip()}


def run_dnsx(hosts: set[str] | list[str], timeout: int = 180) -> dict[str, list[str]]:
    """host -> resolved A-record IPs. A host that doesn't resolve is left out entirely."""
    if not hosts:
        return {}
    binary = _binary_path("dnsx")
    stdin = "\n".join(sorted(hosts))
    try:
        out = subprocess.run([binary, "-silent", "-json", "-a"], input=stdin,
                              capture_output=True, timeout=timeout, text=True)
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
        ips = row.get("a") or []
        if host and ips:
            resolved[host.lower()] = ips
    return resolved


def run_httpx(hosts: set[str] | list[str], timeout: int = 240, *,
             extra_ports: str | None = None, tls_grab: bool = True) -> dict[str, dict]:
    """host -> {url, status_code, title, webserver, tech, ips, tls_sans}. A host with no live
    HTTP(S) service is left out entirely.

    extra_ports (nmap-syntax, e.g. "8443,9443,8080") probes a few common alternates beyond the
    default 80/443 — a modest catch, not a full port scan. If more than one port answers for the
    same host, the last one processed wins; this isn't meant to report every open port.

    httpx's own `-ports` flag REPLACES the default 80/443 instead of adding to them (verified
    live) — the defaults are spelled out explicitly here so extra_ports only ever adds, never
    silently drops the default-port probe.
    """
    if not hosts:
        return {}
    binary = _binary_path("httpx")
    stdin = "\n".join(sorted(hosts))
    cmd = [binary, "-silent", "-json", "-title", "-status-code", "-tech-detect", "-follow-redirects"]
    if tls_grab:
        cmd.append("-tls-grab")
    if extra_ports:
        cmd += ["-ports", f"http:80,https:443,{extra_ports}"]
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
        }
    return live

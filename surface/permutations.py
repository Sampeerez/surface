"""Sibling/typo/TLD-permutation domains via dnstwist — reported separately from real subdomains.

dnstwist fuzzes the registrable domain (typos, homoglyphs, bitsquatting, and TLD swaps against
the bundled dictionary) and resolves each candidate itself. A name coming back here can be a
totally unrelated third party that just happens to share the base name under another TLD or typo
— by design these are never merged into the target's own subdomain list.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass, field

from . import deps, runners
from .runners import ToolUnavailable

DEFAULT_TLD_FILE = os.path.join(os.path.dirname(__file__), "wordlists", "tlds.txt")


@dataclass
class SiblingDomain:
    domain: str
    fuzzer: str
    ips: list[str] = field(default_factory=list)
    live: dict | None = None

    def to_dict(self) -> dict:
        return {"domain": self.domain, "fuzzer": self.fuzzer, "ips": self.ips, "live": self.live}


def _generate(domain: str, tld_file: str | None, timeout: int, threads: int) -> list[dict]:
    """Run dnstwist, returning the registered-domain rows (excluding the original domain itself)."""
    if not deps.has_module("dnstwist"):
        raise ToolUnavailable("dnstwist")
    cmd = [sys.executable, "-m", "dnstwist", "-f", "json", "-r", "-t", str(threads)]
    if tld_file:
        cmd += ["--tld", tld_file]
    cmd.append(domain)
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout, text=True)
    except subprocess.TimeoutExpired:
        return []
    try:
        rows = json.loads(out.stdout)
    except ValueError:
        return []
    if not isinstance(rows, list):
        return []
    return [r for r in rows if isinstance(r, dict) and r.get("fuzzer") != "*original"]


def discover(domain: str, *, tld_file: str | None = DEFAULT_TLD_FILE, dnstwist_timeout: int = 180,
            http_timeout: int = 120, threads: int = 30, net: dict | None = None) -> list[SiblingDomain]:
    """Registered sibling domains, each probed live with httpx.

    net, when given, is {"proxy": ..., "resolvers": ..., "rate_limit": ...} passed straight
    through to httpx.
    """
    rows = _generate(domain, tld_file, dnstwist_timeout, threads)
    by_domain = {r["domain"].lower(): r for r in rows if r.get("domain")}
    if not by_domain:
        return []
    live = runners.run_httpx(set(by_domain), timeout=http_timeout, **(net or {}))
    return [
        SiblingDomain(domain=name, fuzzer=row.get("fuzzer", "?"),
                     ips=row.get("dns_a") or [], live=live.get(name))
        for name, row in sorted(by_domain.items())
    ]

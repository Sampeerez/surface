"""Scope control: exclude false-positive/out-of-scope hosts, or promote extra hosts into scope.

A pattern is an exact hostname ("old.example.com"), a glob ("*.cdn.example.com"), or a CIDR
("203.0.113.0/24") matched against a host's resolved IPs.
"""
from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass, field


def _is_cidr(pattern: str) -> bool:
    return "/" in pattern and all(c.isdigit() or c in ".:/" for c in pattern)


@dataclass
class ScopeFilter:
    exclude: list[str] = field(default_factory=list)
    include_hosts: list[str] = field(default_factory=list)

    def is_excluded(self, host: str, ips: list[str] | None = None) -> bool:
        ips = ips or []
        for pattern in self.exclude:
            if _is_cidr(pattern):
                try:
                    net = ipaddress.ip_network(pattern, strict=False)
                except ValueError:
                    continue
                if any(_ip_in(ip, net) for ip in ips):
                    return True
                continue
            if fnmatch.fnmatch(host, pattern):
                return True
        return False


def _ip_in(ip: str, net) -> bool:
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def load_pattern_file(path: str) -> list[str]:
    """One pattern per line, '#' comments, blank lines ignored."""
    patterns = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                patterns.append(line)
    return patterns

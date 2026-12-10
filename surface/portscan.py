"""Full TCP port scan with naabu — opt-in only (--full-port-scan), never part of the
exhaustive-by-default behavior: noisier and far more likely to trip an IDS/firewall than
anything else this tool does by default, so the user must ask for it explicitly every time.
"""
from __future__ import annotations

import json
import subprocess

from . import deps
from .runners import ToolUnavailable


def scan(hosts: set[str] | list[str], *, top_ports: str = "1000", timeout: int = 600,
        rate: int | None = None, proxy: str | None = None,
        resolvers: str | None = None, exclude_cdn: bool = False) -> dict[str, list[int]]:
    """host -> sorted list of open TCP ports.

    top_ports: "100"/"1000"/"full" (naabu's own presets), or an explicit port spec like
    "80,443,8000-9000".

    exclude_cdn (off by default — full power first): naabu's own -exclude-cdn, which limits the
    scan to 80/443 for any host it identifies as CDN/WAF infrastructure. A stateful
    firewall/WAF in front of a host usually just silently drops probes on ports it doesn't like
    rather than returning a clean signal, so there's no reliable mid-scan "back off" to react to
    here the way there is for an HTTP response — pass True only if you already know a host is
    CDN-fronted and want to skip wasting time sweeping ports that will never answer anyway.
    """
    if not hosts:
        return {}
    binary = deps.which("naabu")
    if not binary:
        raise ToolUnavailable("naabu")
    stdin = "\n".join(sorted(hosts))
    cmd = [binary, "-silent", "-json"]
    if top_ports in ("100", "1000", "full"):
        cmd += ["-top-ports", top_ports]
    else:
        cmd += ["-p", top_ports]  # explicit spec, e.g. "80,443,8000-9000"
    if exclude_cdn:
        cmd.append("-exclude-cdn")
    if rate:
        cmd += ["-rate", str(rate)]
    if proxy:
        cmd += ["-proxy", proxy]
    if resolvers:
        cmd += ["-r", resolvers]
    try:
        out = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout, text=True)
    except subprocess.TimeoutExpired:
        return {}
    results: dict[str, set[int]] = {}
    for line in out.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        host, port = row.get("host"), row.get("port")
        if host and port:
            results.setdefault(host.lower(), set()).add(port)
    return {h: sorted(ports) for h, ports in results.items()}

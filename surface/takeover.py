"""Subdomain takeover detection: a dangling CNAME pointing at an unclaimed cloud resource.

A host with a CNAME to e.g. `*.s3.amazonaws.com` whose bucket was deleted (but the CNAME record
wasn't) can be claimed by anyone who registers that exact bucket/app/project name — a classic,
common, real vulnerability. The fingerprint list is a small, hand-curated subset of the
community-maintained can-i-take-over-xyz project (github.com/EdOverflow/can-i-take-over-xyz) —
best-effort, not exhaustive. Extend `surface/wordlists/takeover_fingerprints.json` as needed.
"""
from __future__ import annotations

import json
import os

from . import runners

DEFAULT_FINGERPRINTS = os.path.join(os.path.dirname(__file__), "wordlists", "takeover_fingerprints.json")


def load_fingerprints(path: str | None = None) -> list[dict]:
    with open(path or DEFAULT_FINGERPRINTS, encoding="utf-8") as f:
        return json.load(f)


def _match(cname: str, fingerprints: list[dict]) -> dict | None:
    for fp in fingerprints:
        if cname.endswith(fp["cname_suffix"]):
            return fp
    return None


def check(hosts: set[str], *, dns_timeout: int = 60, http_timeout: int = 60,
         fingerprints: list[dict] | None = None, net: dict | None = None) -> list[dict]:
    """hosts: every candidate host (resolved or not) to check CNAMEs for.

    Returns a list of {"host", "cname", "service", "confidence", "evidence"} — only for hosts
    whose CNAME matched a known-vulnerable-service pattern AND the target looks genuinely
    unclaimed (NXDOMAIN, or a fingerprint string found in the live response body).

    net, when given, is {"proxy": ..., "resolvers": ..., "rate_limit": ...} passed straight
    through to dnsx/httpx.
    """
    if not hosts:
        return []
    net = net or {}
    fingerprints = load_fingerprints() if fingerprints is None else fingerprints
    cnames = runners.run_dnsx_cname(hosts, timeout=dns_timeout, **net)
    suspects = {h: (c, fp) for h, c in cnames.items() if (fp := _match(c, fingerprints))}
    if not suspects:
        return []

    nxdomain_checks = {h for h, (_c, fp) in suspects.items() if fp["nxdomain"]}
    http_checks = {h for h, (_c, fp) in suspects.items() if not fp["nxdomain"]}
    still_resolves = runners.run_dnsx(nxdomain_checks, timeout=dns_timeout, **net) if nxdomain_checks else {}
    live = (runners.run_httpx(http_checks, timeout=http_timeout, body_preview=400, **net)
           if http_checks else {})

    findings = []
    for host, (cname, fp) in suspects.items():
        if fp["nxdomain"]:
            if host not in still_resolves:
                findings.append({"host": host, "cname": cname, "service": fp["service"],
                                 "confidence": "likely",
                                 "evidence": "CNAME target does not resolve (NXDOMAIN)"})
            continue
        info = live.get(host)
        if info is None:
            findings.append({"host": host, "cname": cname, "service": fp["service"],
                             "confidence": "possible",
                             "evidence": "no live HTTP(S) response from the CNAME target"})
        elif fp["fingerprint"] and fp["fingerprint"].lower() in (info.get("body_preview") or "").lower():
            findings.append({"host": host, "cname": cname, "service": fp["service"],
                             "confidence": "likely",
                             "evidence": f"response body matches the known-unclaimed fingerprint: "
                                         f"\"{fp['fingerprint']}\""})
    return findings

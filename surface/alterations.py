"""Amass-style "alterations": generate new candidates from subdomains ALREADY found, instead of
only a static wordlist — catches naming patterns specific to this organization (api-prod ->
api-dev, app2 -> app3, ...) that a generic wordlist would never happen to contain.
"""
from __future__ import annotations

import re

_ENV_WORDS = ["dev", "test", "staging", "stage", "qa", "uat", "prod", "preprod", "demo", "sandbox"]
_EXTRA_SUFFIXES = ["new", "old", "v2", "v1", "internal", "external", "backup", "bak"]
_NUM_RE = re.compile(r"\d+$")


def generate(found_hosts: set[str], domain: str, limit: int = 20_000) -> set[str]:
    """New candidate FQDNs derived from the leftmost label of each already-found host."""
    suffix = f".{domain}"
    candidates: set[str] = set()
    for host in found_hosts:
        if not host.endswith(suffix) or host == domain:
            continue
        label = host[: -len(suffix)]
        if "." in label:
            continue  # only alter the leaf subdomain's own label, not multi-level prefixes
        variants = _swap_env_words(label) | _bump_numbers(label) | _add_suffixes(label)
        candidates |= {v for v in variants if v and v != label}
        if len(candidates) >= limit:
            break
    return {f"{c}.{domain}" for c in list(candidates)[:limit]}


def _swap_env_words(label: str) -> set[str]:
    out = set()
    low = label.lower()
    for word in _ENV_WORDS:
        if word in low:
            for other in _ENV_WORDS:
                if other != word:
                    out.add(re.sub(re.escape(word), other, low, flags=re.IGNORECASE))
    return out


def _bump_numbers(label: str) -> set[str]:
    out = set()
    m = _NUM_RE.search(label)
    if m:
        base = label[: m.start()]
        n = int(m.group())
        for delta in (-1, 1, 2):
            if n + delta >= 0:
                out.add(f"{base}{n + delta}")
    else:
        for n in (1, 2, 3):
            out.add(f"{label}{n}")
            out.add(f"{label}-{n}")
            out.add(f"{label}0{n}")
    return out


def _add_suffixes(label: str) -> set[str]:
    out = set()
    for suf in _EXTRA_SUFFIXES:
        out.add(f"{label}-{suf}")
        out.add(f"{suf}-{label}")
    return out

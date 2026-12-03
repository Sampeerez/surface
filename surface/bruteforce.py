"""Subdomain fuzzing: wordlist + domain -> candidates -> resolved in one batched dnsx call.

No `puredns`/`massdns` build needed — `dnsx` alone, already installed for the passive-resolve
stage, comfortably resolves 100k+ candidates in one invocation; its own internal concurrency does
the work a dedicated bruteforce resolver would otherwise be needed for.
"""
from __future__ import annotations

import os

from . import runners

DEFAULT_WORDLIST = os.path.join(os.path.dirname(__file__), "wordlists", "subdomains-110k.txt")
SIZE_LINES = {"small": 5_000, "medium": 20_000, "large": None}


def load_wordlist(path: str | None = None, size: str = "large") -> list[str]:
    """The wordlist is already frequency-ranked, so an N-line prefix is a smaller, still
    sensible list — one file serves every --wordlist-size."""
    path = path or DEFAULT_WORDLIST
    limit = SIZE_LINES.get(size)
    words: list[str] = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            word = line.strip()
            if word and not word.startswith("#"):
                words.append(word)
            if limit is not None and len(words) >= limit:
                break
    return words


def candidates(domain: str, words: list[str], skip: set[str] | None = None) -> set[str]:
    skip = skip or set()
    return {f"{w}.{domain}" for w in words} - skip


def resolve_candidates(domain: str, words: list[str], timeout: int,
                        skip: set[str] | None = None, net: dict | None = None) -> dict[str, list[str]]:
    """host -> resolved IP(s) for every candidate that actually resolves.

    net, when given, is {"proxy": ..., "resolvers": ..., "rate_limit": ...} passed straight
    through to dnsx.
    """
    cands = candidates(domain, words, skip=skip)
    if not cands:
        return {}
    return runners.run_dnsx(cands, timeout=timeout, **(net or {}))

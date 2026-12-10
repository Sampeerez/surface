"""Detect a WAF/anti-bot challenge or rate-limit in an httpx live-probe result.

This tool is deliberately as aggressive as possible by default (full wordlists, full port
sweeps, every passive source) — backing off only happens *in reaction* to real evidence of
being blocked, never pre-emptively, so a clean target never pays a speed/coverage cost for
protection it doesn't have.
"""
from __future__ import annotations

# <title> text of common WAF/anti-bot challenge pages — httpx always captures <title> (-title
# is on by default in surface's own httpx invocation), so no extra request or body fetch is
# needed to check these.
_BLOCK_TITLE_MARKERS = (
    "attention required", "checking your browser", "just a moment", "access denied",
    "request unsuccessful", "incapsula incident", "you have been blocked", "request blocked",
    "the requested url was rejected", "rate limit exceeded", "too many requests",
    "sorry, you have been blocked", "ddos protection by", "please verify you are a human",
    "unusual traffic", "distil_r_blocked", "are you a robot",
)

# A bare 429 is an unambiguous rate-limit signal on its own. 403/406/503 are only treated as a
# block when paired with a known challenge-page title — on their own they're just as likely to
# be a real, ordinary app response (an actual access-denied page, a maintenance page, ...).
_AMBIGUOUS_BLOCK_STATUS = {403, 406, 503}


def looks_blocked(info: dict) -> bool:
    """True when a live-host probe result looks like it was stopped by a WAF/anti-bot/rate
    limiter rather than reaching the real application."""
    status = info.get("status_code")
    if status == 429:
        return True
    if status not in _AMBIGUOUS_BLOCK_STATUS:
        return False
    title = (info.get("title") or "").lower()
    body = (info.get("body_preview") or "").lower()
    return any(m in title or m in body for m in _BLOCK_TITLE_MARKERS)

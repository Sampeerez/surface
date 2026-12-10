"""Tests for surface.waf_detect: WAF/anti-bot block detection on an httpx probe result."""
from __future__ import annotations

from surface import waf_detect


def test_looks_blocked_bare_429_is_always_a_block():
    assert waf_detect.looks_blocked({"status_code": 429}) is True
    assert waf_detect.looks_blocked({"status_code": 429, "title": "Home"}) is True


def test_looks_blocked_403_with_challenge_title():
    assert waf_detect.looks_blocked({"status_code": 403, "title": "Attention Required! | Cloudflare"}) is True
    assert waf_detect.looks_blocked({"status_code": 403, "title": "Just a moment..."}) is True


def test_looks_blocked_503_with_challenge_body():
    assert waf_detect.looks_blocked(
        {"status_code": 503, "title": "", "body_preview": "Checking your browser before access"}) is True


def test_looks_blocked_false_for_ordinary_403_without_challenge_markers():
    assert waf_detect.looks_blocked({"status_code": 403, "title": "Forbidden"}) is False


def test_looks_blocked_false_for_ordinary_200():
    assert waf_detect.looks_blocked({"status_code": 200, "title": "Home"}) is False


def test_looks_blocked_false_for_empty_info():
    assert waf_detect.looks_blocked({}) is False

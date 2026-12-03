"""Tests for surface.alterations: Amass-style permutation of already-found subdomain labels."""
from __future__ import annotations

from surface import alterations


def test_generate_swaps_environment_words():
    out = alterations.generate({"api-dev.example.com"}, "example.com")
    assert "api-staging.example.com" in out
    assert "api-prod.example.com" in out
    assert "api-dev.example.com" not in out  # never includes the original itself


def test_generate_bumps_trailing_numbers():
    out = alterations.generate({"app2.example.com"}, "example.com")
    assert "app1.example.com" in out
    assert "app3.example.com" in out
    assert "app4.example.com" in out


def test_generate_adds_number_suffixes_when_no_trailing_number():
    out = alterations.generate({"app.example.com"}, "example.com")
    assert "app1.example.com" in out
    assert "app-1.example.com" in out
    assert "app01.example.com" in out


def test_generate_adds_common_suffixes():
    out = alterations.generate({"portal.example.com"}, "example.com")
    assert "portal-new.example.com" in out
    assert "portal-internal.example.com" in out
    assert "backup-portal.example.com" in out


def test_generate_skips_hosts_outside_domain():
    out = alterations.generate({"unrelated.com", "example.com"}, "example.com")
    assert out == set()


def test_generate_skips_multi_level_labels():
    """Only the subdomain's own (leftmost) label is altered, not deeper prefixes — altering
    'a.b' as a whole would produce nonsense like 'a.b-new', not a plausible new hostname."""
    out = alterations.generate({"foo.bar.example.com"}, "example.com")
    assert out == set()


def test_generate_respects_limit():
    hosts = {f"app{i}-dev.example.com" for i in range(50)}
    out = alterations.generate(hosts, "example.com", limit=10)
    assert len(out) <= 10

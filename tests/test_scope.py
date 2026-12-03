"""Tests for surface.scope: exclude (exact/glob/CIDR) and include-host handling."""
from __future__ import annotations

from surface.scope import ScopeFilter, load_pattern_file


def test_exact_hostname_exclude():
    scope = ScopeFilter(exclude=["old.example.com"])
    assert scope.is_excluded("old.example.com")
    assert not scope.is_excluded("new.example.com")


def test_glob_hostname_exclude():
    scope = ScopeFilter(exclude=["*.cdn.example.com"])
    assert scope.is_excluded("assets.cdn.example.com")
    assert not scope.is_excluded("cdn.example.com")


def test_cidr_exclude_matches_by_resolved_ip():
    scope = ScopeFilter(exclude=["203.0.113.0/24"])
    assert scope.is_excluded("anything.example.com", ["203.0.113.50"])
    assert not scope.is_excluded("anything.example.com", ["198.51.100.1"])


def test_cidr_exclude_with_no_ips_never_matches():
    scope = ScopeFilter(exclude=["203.0.113.0/24"])
    assert not scope.is_excluded("anything.example.com", [])


def test_no_patterns_excludes_nothing():
    scope = ScopeFilter()
    assert not scope.is_excluded("example.com", ["1.2.3.4"])


def test_malformed_cidr_pattern_is_ignored_not_fatal():
    scope = ScopeFilter(exclude=["not-a-cidr/999"])
    assert not scope.is_excluded("example.com", ["1.2.3.4"])


def test_invalid_cidr_syntax_is_ignored_not_fatal():
    scope = ScopeFilter(exclude=["999.999.999.0/24"])
    assert not scope.is_excluded("example.com", ["1.2.3.4"])


def test_load_pattern_file_strips_comments_and_blanks(tmp_path):
    p = tmp_path / "scope.txt"
    p.write_text("# comment\nold.example.com\n\n*.cdn.example.com  # trailing comment\n")
    assert load_pattern_file(str(p)) == ["old.example.com", "*.cdn.example.com"]

"""Tests for surface.diff: comparing two discovery JSON results between runs."""
from __future__ import annotations

from surface import diff


def _host(name, live=None):
    return {"host": name, "live": live}


def test_compare_detects_new_and_gone_hosts():
    old = {"hosts": [_host("a.example.com"), _host("b.example.com")]}
    new = {"hosts": [_host("a.example.com"), _host("c.example.com")]}
    result = diff.compare(old, new)
    assert result["new_hosts"] == ["c.example.com"]
    assert result["gone_hosts"] == ["b.example.com"]


def test_compare_detects_new_and_gone_live():
    old = {"hosts": [_host("a.example.com", live=None), _host("b.example.com", live={"status_code": 200})]}
    new = {"hosts": [_host("a.example.com", live={"status_code": 200}), _host("b.example.com", live=None)]}
    result = diff.compare(old, new)
    assert result["new_live"] == ["a.example.com"]
    assert result["gone_live"] == ["b.example.com"]


def test_compare_no_changes_returns_empty_lists():
    snapshot = {"hosts": [_host("a.example.com", live={"status_code": 200})]}
    result = diff.compare(snapshot, snapshot)
    assert result == {"new_hosts": [], "gone_hosts": [], "new_live": [], "gone_live": [], "new_takeovers": []}


def test_compare_detects_new_takeover_findings_only():
    old_finding = {"host": "old.example.com", "cname": "x", "service": "S3", "confidence": "likely", "evidence": "e"}
    new_finding = {"host": "new.example.com", "cname": "y", "service": "Heroku", "confidence": "likely",
                  "evidence": "e"}
    old = {"hosts": [], "takeover_findings": [old_finding]}
    new = {"hosts": [], "takeover_findings": [old_finding, new_finding]}
    result = diff.compare(old, new)
    assert result["new_takeovers"] == [new_finding]


def test_compare_handles_missing_keys_gracefully():
    assert diff.compare({}, {}) == {"new_hosts": [], "gone_hosts": [], "new_live": [], "gone_live": [],
                                     "new_takeovers": []}

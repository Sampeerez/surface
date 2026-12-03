"""Tests for surface.wildcard: catch-all DNS record detection."""
from __future__ import annotations

import pytest

from surface import wildcard
from surface.runners import ToolUnavailable


def test_detect_no_wildcard_when_random_labels_dont_resolve(monkeypatch):
    monkeypatch.setattr(wildcard.runners, "run_dnsx", lambda hosts, timeout: {})
    assert wildcard.detect("example.com") == set()


def test_detect_wildcard_when_all_random_labels_resolve_identically(monkeypatch):
    monkeypatch.setattr(wildcard.runners, "run_dnsx",
                        lambda hosts, timeout: {h: ["203.0.113.9"] for h in hosts})
    assert wildcard.detect("example.com", probes=3) == {"203.0.113.9"}


def test_detect_no_wildcard_when_only_some_labels_resolve(monkeypatch):
    def fake_dnsx(hosts, timeout):
        hosts = sorted(hosts)
        return {hosts[0]: ["203.0.113.9"]}  # only one of three probes resolves

    monkeypatch.setattr(wildcard.runners, "run_dnsx", fake_dnsx)
    assert wildcard.detect("example.com", probes=3) == set()


def test_detect_no_wildcard_when_labels_resolve_to_different_ips(monkeypatch):
    def fake_dnsx(hosts, timeout):
        return {h: [f"10.0.0.{i}"] for i, h in enumerate(sorted(hosts))}

    monkeypatch.setattr(wildcard.runners, "run_dnsx", fake_dnsx)
    assert wildcard.detect("example.com", probes=3) == set()


def test_detect_propagates_tool_unavailable(monkeypatch):
    def boom(hosts, timeout):
        raise ToolUnavailable("dnsx")

    monkeypatch.setattr(wildcard.runners, "run_dnsx", boom)
    with pytest.raises(ToolUnavailable):
        wildcard.detect("example.com")

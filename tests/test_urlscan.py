"""Tests for surface.urlscan: urlscan.io search result parsing."""
from __future__ import annotations

import json

from surface import urlscan


def test_hostnames_for_domain_parses_page_domain(monkeypatch):
    payload = {"results": [{"page": {"domain": "www.example.com"}},
                           {"page": {"domain": "api.example.com"}}]}
    monkeypatch.setattr(urlscan, "fetch", lambda url, timeout: json.dumps(payload).encode())
    assert urlscan.hostnames_for_domain("example.com") == {"www.example.com", "api.example.com"}


def test_hostnames_for_domain_empty_results(monkeypatch):
    monkeypatch.setattr(urlscan, "fetch", lambda url, timeout: json.dumps({"results": []}).encode())
    assert urlscan.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_fetch_failure_returns_empty(monkeypatch):
    monkeypatch.setattr(urlscan, "fetch", lambda url, timeout: None)
    assert urlscan.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_auth_required_error_returns_empty(monkeypatch):
    """Some urlscan endpoints (and other free APIs) gate anonymous access behind auth —
    must degrade to empty, never crash, same as every other optional passive source."""
    payload = {"detail": "Anonymous access to this endpoint is limited. Please authenticate."}
    monkeypatch.setattr(urlscan, "fetch", lambda url, timeout: json.dumps(payload).encode())
    assert urlscan.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_skips_malformed_rows(monkeypatch):
    payload = {"results": [{"page": {"domain": "ok.example.com"}}, {"page": {}}, "not-a-dict"]}
    monkeypatch.setattr(urlscan, "fetch", lambda url, timeout: json.dumps(payload).encode())
    assert urlscan.hostnames_for_domain("example.com") == {"ok.example.com"}

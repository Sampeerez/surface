"""Tests for surface.crtsh: certificate-transparency hostname parsing."""
from __future__ import annotations

import json

from surface import crtsh


def test_hostnames_for_domain_parses_name_value_multiline(monkeypatch):
    rows = [
        {"name_value": "www.example.com\nexample.com"},
        {"name_value": "*.api.example.com"},
    ]
    monkeypatch.setattr(crtsh, "fetch", lambda url, timeout: json.dumps(rows).encode())
    hosts = crtsh.hostnames_for_domain("example.com")
    assert hosts == {"www.example.com", "example.com", "api.example.com"}


def test_hostnames_for_domain_fetch_failure_returns_empty(monkeypatch):
    monkeypatch.setattr(crtsh, "fetch", lambda url, timeout: None)
    assert crtsh.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_handles_502_html_body(monkeypatch):
    """crt.sh is known to be intermittently slow/overloaded and returns an HTML 502 page
    instead of JSON under load — must degrade to empty, not crash."""
    monkeypatch.setattr(crtsh, "fetch", lambda url, timeout: b"<html>502 Bad Gateway</html>")
    assert crtsh.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_ignores_non_list_payload(monkeypatch):
    monkeypatch.setattr(crtsh, "fetch", lambda url, timeout: b'{"error": "rate limited"}')
    assert crtsh.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_skips_malformed_rows(monkeypatch):
    rows = [{"name_value": "ok.example.com"}, "not-a-dict", {}]
    monkeypatch.setattr(crtsh, "fetch", lambda url, timeout: json.dumps(rows).encode())
    assert crtsh.hostnames_for_domain("example.com") == {"ok.example.com"}

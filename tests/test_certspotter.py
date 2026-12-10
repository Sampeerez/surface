"""Tests for surface.certspotter: CT-log issuance parsing."""
from __future__ import annotations

import json

from surface import certspotter


def test_hostnames_for_domain_collects_dns_names(monkeypatch):
    body = json.dumps([
        {"id": "1", "dns_names": ["www.example.com", "*.api.example.com"]},
        {"id": "2", "dns_names": ["EXAMPLE.COM"]},
    ]).encode()
    monkeypatch.setattr(certspotter, "fetch", lambda url, timeout: body)
    assert certspotter.hostnames_for_domain("example.com") == {
        "www.example.com", "api.example.com", "example.com",
    }


def test_hostnames_for_domain_fetch_failure_returns_empty(monkeypatch):
    monkeypatch.setattr(certspotter, "fetch", lambda url, timeout: None)
    assert certspotter.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_malformed_json_returns_empty(monkeypatch):
    monkeypatch.setattr(certspotter, "fetch", lambda url, timeout: b"not json")
    assert certspotter.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_non_list_json_returns_empty(monkeypatch):
    monkeypatch.setattr(certspotter, "fetch", lambda url, timeout: b'{"error": "rate limited"}')
    assert certspotter.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_skips_malformed_rows(monkeypatch):
    body = json.dumps(["not a dict", {"id": "1", "dns_names": ["ok.example.com"]}]).encode()
    monkeypatch.setattr(certspotter, "fetch", lambda url, timeout: body)
    assert certspotter.hostnames_for_domain("example.com") == {"ok.example.com"}

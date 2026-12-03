"""Tests for surface.hackertarget: hostsearch parsing."""
from __future__ import annotations

from surface import hackertarget


def test_hostnames_for_domain_parses_hostname_ip_pairs(monkeypatch):
    monkeypatch.setattr(hackertarget, "fetch",
                        lambda url, timeout: b"www.example.com,1.2.3.4\napi.example.com,5.6.7.8\n")
    assert hackertarget.hostnames_for_domain("example.com") == {"www.example.com", "api.example.com"}


def test_hostnames_for_domain_fetch_failure_returns_empty(monkeypatch):
    monkeypatch.setattr(hackertarget, "fetch", lambda url, timeout: None)
    assert hackertarget.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_error_response_returns_empty(monkeypatch):
    monkeypatch.setattr(hackertarget, "fetch", lambda url, timeout: b"error invalid host")
    assert hackertarget.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_rate_limit_response_returns_empty(monkeypatch):
    monkeypatch.setattr(hackertarget, "fetch",
                        lambda url, timeout: b"API count exceeded - Increase Quota with Membership")
    assert hackertarget.hostnames_for_domain("example.com") == set()

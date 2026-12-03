"""Tests for surface.zonetransfer: AXFR attempt, with dnspython's network calls mocked."""
from __future__ import annotations

import pytest

from surface import zonetransfer
from surface.runners import ToolUnavailable

pytest.importorskip("dns")

import dns.exception  # noqa: E402
import dns.name  # noqa: E402
import dns.query  # noqa: E402
import dns.rdata  # noqa: E402
import dns.resolver  # noqa: E402
import dns.zone  # noqa: E402


class _Target:
    def __init__(self, name):
        self.target = name


def test_raises_tool_unavailable_when_dnspython_missing(monkeypatch):
    monkeypatch.setattr(zonetransfer, "available", lambda: False)
    with pytest.raises(ToolUnavailable):
        zonetransfer.hostnames_for_domain("example.com")


def test_hostnames_for_domain_successful_axfr(monkeypatch):
    monkeypatch.setattr(dns.resolver, "resolve",
                        lambda name, rtype, lifetime=None: (
                            [_Target("ns1.example.com.")] if rtype == "NS" else ["10.0.0.1"]
                        ))

    zone = dns.zone.Zone(dns.name.from_text("example.com"))
    zone.find_node(dns.name.from_text("@", dns.name.from_text("example.com")), create=True)
    zone.find_node(dns.name.from_text("www", dns.name.from_text("example.com")), create=True)
    monkeypatch.setattr(dns.query, "xfr", lambda *a, **k: iter([]))
    monkeypatch.setattr(dns.zone, "from_xfr", lambda *a, **k: zone)

    hosts = zonetransfer.hostnames_for_domain("example.com")
    assert hosts == {"example.com", "www.example.com"}


def test_hostnames_for_domain_refused_axfr_returns_empty(monkeypatch):
    monkeypatch.setattr(dns.resolver, "resolve",
                        lambda name, rtype, lifetime=None: (
                            [_Target("ns1.example.com.")] if rtype == "NS" else ["10.0.0.1"]
                        ))

    def boom(*a, **k):
        raise dns.exception.FormError("refused")

    monkeypatch.setattr(dns.query, "xfr", boom)
    assert zonetransfer.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_no_nameservers_returns_empty(monkeypatch):
    def boom(name, rtype, lifetime=None):
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver, "resolve", boom)
    assert zonetransfer.hostnames_for_domain("example.com") == set()

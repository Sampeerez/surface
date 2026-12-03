"""Tests for surface.dns_records: MX/SPF/DMARC lookup, dnspython network calls mocked."""
from __future__ import annotations

import pytest

from surface import dns_records
from surface.runners import ToolUnavailable

pytest.importorskip("dns")

import dns.resolver  # noqa: E402


class _Exchange:
    def __init__(self, name):
        self._name = name

    def __str__(self):
        return self._name


class _MX:
    def __init__(self, exchange):
        self.exchange = _Exchange(exchange)


class _Txt:
    def __init__(self, text):
        self._text = text

    def __str__(self):
        return f'"{self._text}"'


def test_lookup_raises_when_dnspython_missing(monkeypatch):
    monkeypatch.setattr(dns_records, "_dnspython_available", lambda: False)
    with pytest.raises(ToolUnavailable):
        dns_records.lookup("example.com")


def test_lookup_parses_mx_spf_dmarc(monkeypatch):
    monkeypatch.setattr(dns_records, "_dnspython_available", lambda: True)

    def fake_resolve(name, rtype, lifetime=None):
        if rtype == "MX":
            return [_MX("mail.example.com.")]
        if rtype == "TXT" and name == "example.com":
            return [_Txt("v=spf1 include:_spf.example.com ~all")]
        if rtype == "TXT" and name == "_dmarc.example.com":
            return [_Txt("v=DMARC1; p=reject")]
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)
    info = dns_records.lookup("example.com")
    assert info["mx"] == ["mail.example.com"]
    assert info["spf"] == "v=spf1 include:_spf.example.com ~all"
    assert info["dmarc"] == "v=DMARC1; p=reject"


def test_lookup_missing_records_are_none_not_errors(monkeypatch):
    monkeypatch.setattr(dns_records, "_dnspython_available", lambda: True)

    def boom(name, rtype, lifetime=None):
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver, "resolve", boom)
    assert dns_records.lookup("example.com") == {"mx": [], "spf": None, "dmarc": None}

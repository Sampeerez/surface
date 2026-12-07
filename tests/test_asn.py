"""Tests for surface.asn: ASN/netblock/reverse-IP/PTR lookups, all network calls mocked."""
from __future__ import annotations

import json

import pytest

from surface import asn
from surface.runners import ToolUnavailable

pytest.importorskip("dns")

import dns.resolver  # noqa: E402


class _TxtRecord:
    def __init__(self, text):
        self._text = text

    def __str__(self):
        return f'"{self._text}"'


def test_is_shared_infra_matches_known_providers():
    assert asn.is_shared_infra("CLOUDFLARENET")
    assert asn.is_shared_infra("AMAZON-02")
    assert asn.is_shared_infra("GOOGLE - Google LLC, US")


def test_is_shared_infra_false_for_unknown_org():
    assert not asn.is_shared_infra("ACME-CORP-NETWORK")


def test_is_shared_infra_false_for_none():
    assert not asn.is_shared_infra(None)


def test_asn_for_ip_raises_when_dnspython_missing(monkeypatch):
    monkeypatch.setattr(asn, "_dnspython_available", lambda: False)
    with pytest.raises(ToolUnavailable):
        asn.asn_for_ip("8.8.8.8")


def test_asn_for_ip_parses_cymru_txt_records(monkeypatch):
    monkeypatch.setattr(asn, "_dnspython_available", lambda: True)

    def fake_resolve(name, rtype, lifetime=None):
        if name.startswith("8.8.8.8"):
            return [_TxtRecord("15169 | 8.8.8.0/24 | US | arin | 2023-12-28")]
        return [_TxtRecord("15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US")]

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)
    info = asn.asn_for_ip("8.8.8.8")
    assert info == {"asn": "15169", "prefix": "8.8.8.0/24", "country": "US",
                    "as_name": "GOOGLE - Google LLC, US"}


def test_asn_for_ip_invalid_ip_returns_none():
    assert asn.asn_for_ip("not-an-ip") is None


def test_asn_for_ip_resolution_failure_returns_none(monkeypatch):
    monkeypatch.setattr(asn, "_dnspython_available", lambda: True)

    def boom(name, rtype, lifetime=None):
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver, "resolve", boom)
    assert asn.asn_for_ip("203.0.113.9") is None


def test_prefixes_for_asn_parses_ripestat_json(monkeypatch):
    payload = {"data": {"prefixes": [{"prefix": "142.250.138.0/24"}, {"prefix": "8.8.8.0/24"}]}}
    monkeypatch.setattr(asn, "fetch", lambda url, timeout: json.dumps(payload).encode())
    assert asn.prefixes_for_asn("15169") == ["142.250.138.0/24", "8.8.8.0/24"]


def test_prefixes_for_asn_fetch_failure_returns_empty(monkeypatch):
    monkeypatch.setattr(asn, "fetch", lambda url, timeout: None)
    assert asn.prefixes_for_asn("15169") == []


def test_reverse_ip_hosts_parses_lines(monkeypatch):
    # HackerTarget's reverseiplookup returns one bare hostname per line (unlike hostsearch,
    # which returns "hostname,ip" — verified live against both endpoints).
    monkeypatch.setattr(asn, "fetch", lambda url, timeout: b"a.example.com\nb.example.com\n")
    assert asn.reverse_ip_hosts("1.2.3.4") == {"a.example.com", "b.example.com"}


def test_reverse_ip_hosts_rate_limit_message_treated_as_empty(monkeypatch):
    monkeypatch.setattr(asn, "fetch", lambda url, timeout: b"error check your search parameter")
    assert asn.reverse_ip_hosts("8.8.8.8") == set()

    monkeypatch.setattr(asn, "fetch", lambda url, timeout: b"API count exceeded - Increase Quota")
    assert asn.reverse_ip_hosts("8.8.8.8") == set()


def test_reverse_ip_hosts_no_results_message_not_treated_as_a_hostname(monkeypatch):
    """Reproduced live: HackerTarget's reverseiplookup, when nothing shares the IP, returns
    "No DNS A records found" — different wording from hostsearch's "error ..." no-results
    message, and without this guard it was silently treated as a real hostname."""
    monkeypatch.setattr(asn, "fetch", lambda url, timeout: b"No DNS A records found")
    assert asn.reverse_ip_hosts("4.23.39.254") == set()


def test_reverse_ip_hosts_skips_lines_without_a_dot(monkeypatch):
    monkeypatch.setattr(asn, "fetch", lambda url, timeout: b"not-a-hostname-at-all\na.example.com\n")
    assert asn.reverse_ip_hosts("1.2.3.4") == {"a.example.com"}


def test_ptr_for_ip_raises_when_dnspython_missing(monkeypatch):
    monkeypatch.setattr(asn, "_dnspython_available", lambda: False)
    with pytest.raises(ToolUnavailable):
        asn.ptr_for_ip("8.8.8.8")


def test_ptr_for_ip_returns_hostname(monkeypatch):
    monkeypatch.setattr(asn, "_dnspython_available", lambda: True)
    monkeypatch.setattr(dns.resolver, "resolve", lambda name, rtype, lifetime=None: ["dns.google."])
    assert asn.ptr_for_ip("8.8.8.8") == "dns.google"


def test_ptr_for_ip_no_record_returns_none(monkeypatch):
    monkeypatch.setattr(asn, "_dnspython_available", lambda: True)

    def boom(name, rtype, lifetime=None):
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(dns.resolver, "resolve", boom)
    assert asn.ptr_for_ip("203.0.113.9") is None

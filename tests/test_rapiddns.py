"""Tests for surface.rapiddns: HTML table scraping."""
from __future__ import annotations

from surface import rapiddns


def test_hostnames_for_domain_scrapes_table_rows(monkeypatch):
    html = b"""
    <table><tbody>
    <tr><td>www.example.com</td><td>A</td><td>1.2.3.4</td></tr>
    <tr><td>API.example.com</td><td>A</td><td>5.6.7.8</td></tr>
    <tr><td>www.example.com</td><td>AAAA</td><td>::1</td></tr>
    </tbody></table>
    """
    monkeypatch.setattr(rapiddns, "fetch", lambda url, timeout: html)
    assert rapiddns.hostnames_for_domain("example.com") == {"www.example.com", "api.example.com"}


def test_hostnames_for_domain_ignores_other_domains(monkeypatch):
    html = b"<td>www.example.com</td><td>evil.other.com</td>"
    monkeypatch.setattr(rapiddns, "fetch", lambda url, timeout: html)
    assert rapiddns.hostnames_for_domain("example.com") == {"www.example.com"}


def test_hostnames_for_domain_fetch_failure_returns_empty(monkeypatch):
    monkeypatch.setattr(rapiddns, "fetch", lambda url, timeout: None)
    assert rapiddns.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_no_rows_returns_empty(monkeypatch):
    monkeypatch.setattr(rapiddns, "fetch", lambda url, timeout: b"<html>no results</html>")
    assert rapiddns.hostnames_for_domain("example.com") == set()

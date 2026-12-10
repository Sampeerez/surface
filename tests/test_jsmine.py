"""Tests for surface.jsmine: hostname mining from live pages + their same-origin JS/CSS."""
from __future__ import annotations

from surface import jsmine


def test_mine_live_hosts_finds_hostname_in_page_body(monkeypatch):
    def fake_fetch(url, timeout):
        if url == "https://example.com":
            return b"<html>api endpoint: api.example.com</html>"
        return None

    monkeypatch.setattr(jsmine, "fetch", fake_fetch)
    found = jsmine.mine_live_hosts({"example.com": {"url": "https://example.com"}}, "example.com")
    assert "api.example.com" in found


def test_mine_live_hosts_follows_same_origin_script_and_fetches_it(monkeypatch):
    def fake_fetch(url, timeout):
        if url == "https://example.com":
            return b'<html><script src="/app.js"></script></html>'
        if url == "https://example.com/app.js":
            return b"const API = 'https://hidden.example.com/v1';"
        return None

    monkeypatch.setattr(jsmine, "fetch", fake_fetch)
    found = jsmine.mine_live_hosts({"example.com": {"url": "https://example.com"}}, "example.com")
    assert "hidden.example.com" in found


def test_mine_live_hosts_ignores_cross_origin_assets(monkeypatch):
    def fake_fetch(url, timeout):
        if url == "https://example.com":
            return b'<html><script src="https://cdn.other.com/lib.js"></script></html>'
        if url == "https://cdn.other.com/lib.js":
            raise AssertionError("should never fetch a cross-origin asset")
        return None

    monkeypatch.setattr(jsmine, "fetch", fake_fetch)
    jsmine.mine_live_hosts({"example.com": {"url": "https://example.com"}}, "example.com")


def test_mine_live_hosts_no_live_hosts_returns_empty():
    assert jsmine.mine_live_hosts({}, "example.com") == set()


def test_mine_live_hosts_fetch_failure_contributes_nothing(monkeypatch):
    monkeypatch.setattr(jsmine, "fetch", lambda url, timeout: None)
    found = jsmine.mine_live_hosts({"example.com": {"url": "https://example.com"}}, "example.com")
    assert found == set()

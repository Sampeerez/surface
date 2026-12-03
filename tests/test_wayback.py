"""Tests for surface.wayback: CDX API response parsing, with the shared fetch() mocked."""
from __future__ import annotations

import json

from surface import wayback


def test_hostnames_for_domain_parses_rows(monkeypatch):
    payload = [
        ["original"],
        ["https://sub1.example.com/path"],
        ["http://sub2.example.com/"],
        ["https://sub1.example.com/other"],  # duplicate host, different path
    ]
    monkeypatch.setattr(wayback, "fetch", lambda url, timeout: json.dumps(payload).encode())
    hosts = wayback.hostnames_for_domain("example.com")
    assert hosts == {"sub1.example.com", "sub2.example.com"}


def test_hostnames_for_domain_empty_payload(monkeypatch):
    monkeypatch.setattr(wayback, "fetch", lambda url, timeout: json.dumps([]).encode())
    assert wayback.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_fetch_failure_returns_empty(monkeypatch):
    monkeypatch.setattr(wayback, "fetch", lambda url, timeout: None)
    assert wayback.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_malformed_json_returns_empty(monkeypatch):
    monkeypatch.setattr(wayback, "fetch", lambda url, timeout: b"not json")
    assert wayback.hostnames_for_domain("example.com") == set()


def test_urls_for_host_returns_dict_rows(monkeypatch):
    payload = [
        ["original", "timestamp", "mimetype", "statuscode"],
        ["https://sub.example.com/a.js", "20200101000000", "application/javascript", "200"],
    ]
    monkeypatch.setattr(wayback, "fetch", lambda url, timeout: json.dumps(payload).encode())
    rows = wayback.urls_for_host("sub.example.com")
    assert rows == [{"original": "https://sub.example.com/a.js", "timestamp": "20200101000000",
                     "mimetype": "application/javascript", "statuscode": "200"}]

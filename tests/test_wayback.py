"""Tests for surface.wayback: CDX API parsing, with urlopen mocked (no real network calls)."""
from __future__ import annotations

import io
import json
import ssl
import subprocess as sp
import urllib.error

from surface import wayback


class _FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_hostnames_for_domain_parses_rows(monkeypatch):
    payload = [
        ["original"],
        ["https://sub1.example.com/path"],
        ["http://sub2.example.com/"],
        ["https://sub1.example.com/other"],  # duplicate host, different path
    ]
    monkeypatch.setattr(wayback.urllib.request, "urlopen",
                        lambda req, timeout=30: _FakeResponse(json.dumps(payload).encode()))
    hosts = wayback.hostnames_for_domain("example.com")
    assert hosts == {"sub1.example.com", "sub2.example.com"}


def test_hostnames_for_domain_empty_payload(monkeypatch):
    monkeypatch.setattr(wayback.urllib.request, "urlopen",
                        lambda req, timeout=30: _FakeResponse(json.dumps([]).encode()))
    assert wayback.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_network_error_returns_empty(monkeypatch):
    def boom(req, timeout=30):
        raise urllib.error.URLError("no network")

    monkeypatch.setattr(wayback.urllib.request, "urlopen", boom)
    assert wayback.hostnames_for_domain("example.com") == set()


def test_hostnames_for_domain_malformed_json_returns_empty(monkeypatch):
    monkeypatch.setattr(wayback.urllib.request, "urlopen",
                        lambda req, timeout=30: _FakeResponse(b"not json"))
    assert wayback.hostnames_for_domain("example.com") == set()


def test_fetch_falls_back_to_curl_on_tls_cert_verification_failure(monkeypatch):
    """On a network with a TLS-intercepting proxy/VPN, Python's bundled CA bundle can reject a
    cert the OS (and curl, which uses the OS trust store) accepts fine — reproduced live against
    web.archive.org on this machine. Must fall back to curl instead of silently returning nothing."""
    def boom(req, timeout=30):
        raise urllib.error.URLError(ssl.SSLCertVerificationError(
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate "
            "in certificate chain"))

    monkeypatch.setattr(wayback.urllib.request, "urlopen", boom)
    monkeypatch.setattr(wayback.shutil, "which", lambda b: "/usr/bin/curl" if b == "curl" else None)

    payload = json.dumps([["original"], ["https://sub.example.com/"]]).encode()
    monkeypatch.setattr(wayback.subprocess, "run",
                        lambda cmd, **k: sp.CompletedProcess(cmd, 0, stdout=payload, stderr=b""))

    assert wayback.hostnames_for_domain("example.com") == {"sub.example.com"}


def test_fetch_gives_up_without_curl_on_cert_failure(monkeypatch):
    def boom(req, timeout=30):
        raise urllib.error.URLError(ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED"))

    monkeypatch.setattr(wayback.urllib.request, "urlopen", boom)
    monkeypatch.setattr(wayback.shutil, "which", lambda b: None)
    assert wayback.hostnames_for_domain("example.com") == set()


def test_urls_for_host_returns_dict_rows(monkeypatch):
    payload = [
        ["original", "timestamp", "mimetype", "statuscode"],
        ["https://sub.example.com/a.js", "20200101000000", "application/javascript", "200"],
    ]
    monkeypatch.setattr(wayback.urllib.request, "urlopen",
                        lambda req, timeout=30: _FakeResponse(json.dumps(payload).encode()))
    rows = wayback.urls_for_host("sub.example.com")
    assert rows == [{"original": "https://sub.example.com/a.js", "timestamp": "20200101000000",
                     "mimetype": "application/javascript", "statuscode": "200"}]

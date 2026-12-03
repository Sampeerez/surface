"""Tests for surface.http_fetch: the shared GET-with-curl-fallback helper."""
from __future__ import annotations

import io
import ssl
import subprocess as sp
import urllib.error

from surface import http_fetch


class _FakeResponse(io.BytesIO):
    def __init__(self, data: bytes, status: int = 200):
        super().__init__(data)
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_fetch_returns_body_on_success(monkeypatch):
    monkeypatch.setattr(http_fetch.urllib.request, "urlopen",
                        lambda req, timeout=30: _FakeResponse(b"hello"))
    assert http_fetch.fetch("https://example.com", 10) == b"hello"


def test_fetch_falls_back_to_curl_on_tls_cert_verification_failure(monkeypatch):
    """On a network with a TLS-intercepting proxy/VPN, Python's bundled CA bundle can reject a
    cert the OS (and curl, which uses the OS trust store) accepts fine — reproduced live against
    web.archive.org on this machine. Must fall back to curl instead of silently returning nothing."""
    def boom(req, timeout=30):
        raise urllib.error.URLError(ssl.SSLCertVerificationError(
            "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate "
            "in certificate chain"))

    monkeypatch.setattr(http_fetch.urllib.request, "urlopen", boom)
    monkeypatch.setattr(http_fetch.shutil, "which", lambda b: "/usr/bin/curl" if b == "curl" else None)
    monkeypatch.setattr(http_fetch.subprocess, "run",
                        lambda cmd, **k: sp.CompletedProcess(cmd, 0, stdout=b"curl-body", stderr=b""))

    assert http_fetch.fetch("https://example.com", 10) == b"curl-body"


def test_fetch_gives_up_without_curl_on_cert_failure(monkeypatch):
    def boom(req, timeout=30):
        raise urllib.error.URLError(ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED"))

    monkeypatch.setattr(http_fetch.urllib.request, "urlopen", boom)
    monkeypatch.setattr(http_fetch.shutil, "which", lambda b: None)
    assert http_fetch.fetch("https://example.com", 10) is None


def test_fetch_non_tls_url_error_does_not_fall_back_to_curl(monkeypatch):
    calls = []

    def boom(req, timeout=30):
        raise urllib.error.URLError("no network")

    monkeypatch.setattr(http_fetch.urllib.request, "urlopen", boom)
    monkeypatch.setattr(http_fetch.subprocess, "run", lambda *a, **k: calls.append(1))
    assert http_fetch.fetch("https://example.com", 10) is None
    assert calls == []


def test_fetch_status_returns_code_and_body_on_success(monkeypatch):
    monkeypatch.setattr(http_fetch.urllib.request, "urlopen",
                        lambda req, timeout=30: _FakeResponse(b"hello", status=200))
    status, body = http_fetch.fetch_status("https://example.com", 10)
    assert status == 200 and body == b"hello"


def test_fetch_status_returns_code_and_body_on_http_error(monkeypatch):
    def boom(req, timeout=30):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, io.BytesIO(b"NoSuchBucket"))

    monkeypatch.setattr(http_fetch.urllib.request, "urlopen", boom)
    status, body = http_fetch.fetch_status("https://example.com", 10)
    assert status == 404 and body == b"NoSuchBucket"


def test_fetch_status_connection_failure_returns_none_status(monkeypatch):
    def boom(req, timeout=30):
        raise urllib.error.URLError("no route to host")

    monkeypatch.setattr(http_fetch.urllib.request, "urlopen", boom)
    status, body = http_fetch.fetch_status("https://example.com", 10)
    assert status is None and body == b""


def test_fetch_status_falls_back_to_curl_on_cert_failure(monkeypatch):
    def boom(req, timeout=30):
        raise urllib.error.URLError(ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED"))

    monkeypatch.setattr(http_fetch.urllib.request, "urlopen", boom)
    monkeypatch.setattr(http_fetch.shutil, "which", lambda b: "/usr/bin/curl")
    monkeypatch.setattr(http_fetch.subprocess, "run",
                        lambda cmd, **k: sp.CompletedProcess(cmd, 0, stdout=b"body-text\n__STATUS__403",
                                                             stderr=b""))
    status, body = http_fetch.fetch_status("https://example.com", 10)
    assert status == 403 and body == b"body-text"


def test_fetch_curl_nonzero_exit_returns_none(monkeypatch):
    def boom(req, timeout=30):
        raise urllib.error.URLError(ssl.SSLCertVerificationError("CERTIFICATE_VERIFY_FAILED"))

    monkeypatch.setattr(http_fetch.urllib.request, "urlopen", boom)
    monkeypatch.setattr(http_fetch.shutil, "which", lambda b: "/usr/bin/curl")
    monkeypatch.setattr(http_fetch.subprocess, "run",
                        lambda cmd, **k: sp.CompletedProcess(cmd, 1, stdout=b"", stderr=b"fail"))
    assert http_fetch.fetch("https://example.com", 10) is None

"""Tests for surface.buckets: cloud bucket enumeration, all HTTP calls mocked."""
from __future__ import annotations

from surface import buckets


def test_candidate_names_applies_suffixes_and_caps_base_words():
    names = buckets.candidate_names({"acme"}, max_base_words=30)
    assert "acme" in names
    assert "acme-prod" in names
    assert "acme-backup" in names
    assert len(names) == len(buckets.SUFFIXES)


def test_candidate_names_skips_short_words():
    assert buckets.candidate_names({"a", "ab"}) == set()


def test_candidate_names_respects_max_base_words():
    words = {f"word{i}" for i in range(50)}
    names = buckets.candidate_names(words, max_base_words=5)
    assert len(names) == 5 * len(buckets.SUFFIXES)


def test_check_one_dns_failure_means_not_found(monkeypatch):
    monkeypatch.setattr(buckets, "fetch_status", lambda url, timeout: (None, b""))
    assert buckets._check_one("azure", "nope", 5) is None


def test_check_one_404_with_not_found_marker_is_skipped(monkeypatch):
    monkeypatch.setattr(buckets, "fetch_status",
                        lambda url, timeout: (404, b"<Error><Code>NoSuchBucket</Code></Error>"))
    assert buckets._check_one("s3", "nope", 5) is None


def test_check_one_403_is_private(monkeypatch):
    monkeypatch.setattr(buckets, "fetch_status", lambda url, timeout: (403, b"AccessDenied"))
    result = buckets._check_one("s3", "acme-backup", 5)
    assert result == {"provider": "s3", "name": "acme-backup",
                      "url": "https://acme-backup.s3.amazonaws.com", "status": "private"}


def test_check_one_200_is_public(monkeypatch):
    monkeypatch.setattr(buckets, "fetch_status", lambda url, timeout: (200, b"<ListBucketResult/>"))
    result = buckets._check_one("gcs", "acme-assets", 5)
    assert result["status"] == "public"
    assert result["url"] == "https://storage.googleapis.com/acme-assets"


def test_check_one_other_status_returns_none(monkeypatch):
    monkeypatch.setattr(buckets, "fetch_status", lambda url, timeout: (500, b"oops"))
    assert buckets._check_one("s3", "acme", 5) is None


def test_scan_only_reports_private_and_public(monkeypatch):
    def fake_fetch_status(url, timeout):
        if "acme-public" in url:
            return 200, b"ok"
        if "acme-private" in url:
            return 403, b"AccessDenied"
        return None, b""

    monkeypatch.setattr(buckets, "fetch_status", fake_fetch_status)
    results = buckets.scan({"acme-public", "acme-private", "acme-gone"}, timeout=5)
    statuses = {(r["name"], r["status"]) for r in results}
    assert ("acme-public", "public") in statuses
    assert ("acme-private", "private") in statuses
    assert not any(r["name"] == "acme-gone" for r in results)


def test_scan_sorts_public_results_before_private(monkeypatch):
    def fake_fetch_status(url, timeout):
        if "acme-public" in url:
            return 200, b"ok"
        if "acme-private" in url:
            return 403, b"AccessDenied"
        return None, b""

    monkeypatch.setattr(buckets, "fetch_status", fake_fetch_status)
    results = buckets.scan({"acme-public", "acme-private"}, timeout=5)
    assert results[0]["status"] == "public"

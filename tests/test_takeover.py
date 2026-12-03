"""Tests for surface.takeover: dangling-CNAME detection, all dnsx/httpx calls mocked."""
from __future__ import annotations

from surface import takeover


def test_load_fingerprints_returns_list_of_dicts():
    fps = takeover.load_fingerprints()
    assert len(fps) > 10
    assert all({"cname_suffix", "service", "fingerprint", "nxdomain"} <= set(fp) for fp in fps)


def test_check_no_hosts_short_circuits(monkeypatch):
    calls = []
    monkeypatch.setattr(takeover.runners, "run_dnsx_cname", lambda *a, **k: calls.append(1))
    assert takeover.check(set()) == []
    assert calls == []


def test_check_no_matching_cnames_returns_empty(monkeypatch):
    monkeypatch.setattr(takeover.runners, "run_dnsx_cname",
                        lambda hosts, timeout: {"a.example.com": "internal-lb.example.net"})
    assert takeover.check({"a.example.com"}) == []


def test_check_nxdomain_service_flags_when_target_doesnt_resolve(monkeypatch):
    monkeypatch.setattr(takeover.runners, "run_dnsx_cname",
                        lambda hosts, timeout: {"old.example.com": "myapp.fly.dev"})
    monkeypatch.setattr(takeover.runners, "run_dnsx", lambda hosts, timeout: {})
    findings = takeover.check({"old.example.com"})
    assert len(findings) == 1
    assert findings[0]["service"] == "Fly.io"
    assert findings[0]["confidence"] == "likely"


def test_check_nxdomain_service_skipped_when_target_still_resolves(monkeypatch):
    monkeypatch.setattr(takeover.runners, "run_dnsx_cname",
                        lambda hosts, timeout: {"app.example.com": "myapp.fly.dev"})
    monkeypatch.setattr(takeover.runners, "run_dnsx",
                        lambda hosts, timeout: {"app.example.com": ["1.2.3.4"]})
    assert takeover.check({"app.example.com"}) == []


def test_check_http_fingerprint_service_flags_on_body_match(monkeypatch):
    monkeypatch.setattr(takeover.runners, "run_dnsx_cname",
                        lambda hosts, timeout: {"assets.example.com": "dead-bucket.s3.amazonaws.com"})

    def fake_httpx(hosts, timeout, body_preview=None):
        return {"assets.example.com": {"body_preview": "NoSuchBucketThe specified bucket does not exist"}}

    monkeypatch.setattr(takeover.runners, "run_httpx", fake_httpx)
    findings = takeover.check({"assets.example.com"})
    assert len(findings) == 1
    assert findings[0]["service"] == "AWS S3"
    assert "NoSuchBucket" in findings[0]["evidence"]


def test_check_http_fingerprint_service_no_finding_when_body_does_not_match(monkeypatch):
    monkeypatch.setattr(takeover.runners, "run_dnsx_cname",
                        lambda hosts, timeout: {"assets.example.com": "real-bucket.s3.amazonaws.com"})
    monkeypatch.setattr(takeover.runners, "run_httpx",
                        lambda hosts, timeout, body_preview=None: {
                            "assets.example.com": {"body_preview": "<html>real content here</html>"}})
    assert takeover.check({"assets.example.com"}) == []


def test_check_http_fingerprint_service_flags_possible_when_unreachable(monkeypatch):
    monkeypatch.setattr(takeover.runners, "run_dnsx_cname",
                        lambda hosts, timeout: {"assets.example.com": "dead-bucket.s3.amazonaws.com"})
    monkeypatch.setattr(takeover.runners, "run_httpx", lambda hosts, timeout, body_preview=None: {})
    findings = takeover.check({"assets.example.com"})
    assert len(findings) == 1
    assert findings[0]["confidence"] == "possible"


def test_check_combines_nxdomain_and_http_checks_in_one_pass(monkeypatch):
    monkeypatch.setattr(takeover.runners, "run_dnsx_cname",
                        lambda hosts, timeout: {"a.example.com": "myapp.fly.dev",
                                                "b.example.com": "dead.s3.amazonaws.com"})
    monkeypatch.setattr(takeover.runners, "run_dnsx", lambda hosts, timeout: {})
    monkeypatch.setattr(takeover.runners, "run_httpx",
                        lambda hosts, timeout, body_preview=None: {
                            "b.example.com": {"body_preview": "NoSuchBucket"}})
    findings = {f["host"] for f in takeover.check({"a.example.com", "b.example.com"})}
    assert findings == {"a.example.com", "b.example.com"}

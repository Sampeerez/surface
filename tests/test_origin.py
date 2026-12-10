"""Tests for surface.origin: real origin-IP discovery, every network/subprocess call mocked."""
from __future__ import annotations

import json
import subprocess

from surface import origin
from surface.runners import ToolUnavailable


def test_detect_front_matches_known_cdn_waf_tech():
    assert origin.detect_front(["Cloudflare", "HSTS"]) == "Cloudflare"
    assert origin.detect_front(["nginx", "Amazon CloudFront"]) == "Amazon CloudFront"


def test_detect_front_none_for_ordinary_tech():
    assert origin.detect_front(["nginx", "PHP"]) is None


def test_detect_front_none_for_empty():
    assert origin.detect_front(None) is None
    assert origin.detect_front([]) is None


def test_detect_front_prefers_httpx_native_cdn_name_over_tech():
    assert origin.detect_front(["nginx", "PHP"], cdn_name="cloudflare") == "Cloudflare"


def test_detect_front_titles_unknown_cdn_name():
    assert origin.detect_front([], cdn_name="some-new-cdn") == "Some-New-Cdn"


def test_spf_ips_extracts_ip4_and_ip6():
    spf = "v=spf1 ip4:45.33.32.5 include:_spf.google.com ip6:2001:db8::1 ~all"
    assert origin.spf_ips(spf) == {"45.33.32.5", "2001:db8::1"}


def test_spf_ips_ignores_includes_and_mechanisms_without_a_literal_ip():
    assert origin.spf_ips("v=spf1 include:_spf.google.com a mx ~all") == set()


def test_spf_ips_none_returns_empty():
    assert origin.spf_ips(None) == set()


def test_is_public_ip_rejects_private_and_reserved():
    assert not origin._is_public_ip("10.0.0.5")
    assert not origin._is_public_ip("192.168.1.1")
    assert not origin._is_public_ip("127.0.0.1")
    assert not origin._is_public_ip("not-an-ip")


def test_is_public_ip_accepts_ordinary_public_address():
    assert origin._is_public_ip("45.33.32.5")
    assert origin._is_public_ip("8.8.8.8")


def test_historical_ips_filters_to_matching_domain_and_a_aaaa(monkeypatch):
    payload = {"data": [
        {"query": "example.com", "rrtype": "a", "answer": "45.33.32.9"},
        {"query": "example.com.", "rrtype": "a", "answer": "45.33.32.10"},
        {"query": "other.com", "rrtype": "a", "answer": "45.33.32.11"},
        {"query": "example.com", "rrtype": "ns", "answer": "ns1.example.com"},
        {"query": "1.1.1.1.in-addr.arpa", "rrtype": "a", "answer": "example.com"},
        {"query": "example.com", "rrtype": "a", "answer": "10.0.0.5"},  # private, excluded
    ]}
    monkeypatch.setattr(origin, "fetch", lambda url, timeout: json.dumps(payload).encode())
    assert origin.historical_ips("example.com") == {"45.33.32.9", "45.33.32.10"}


def test_historical_ips_fetch_failure_returns_empty(monkeypatch):
    monkeypatch.setattr(origin, "fetch", lambda url, timeout: None)
    assert origin.historical_ips("example.com") == set()


def test_historical_ips_bad_json_returns_empty(monkeypatch):
    monkeypatch.setattr(origin, "fetch", lambda url, timeout: b"not json")
    assert origin.historical_ips("example.com") == set()


def test_direct_subdomain_candidates_resolves_bundled_guesses(monkeypatch):
    seen = {}

    def fake_run_dnsx(hosts, timeout, **net):
        seen["hosts"] = hosts
        seen["net"] = net
        return {"direct.example.com": ["45.33.32.5"]}

    monkeypatch.setattr(origin.runners, "run_dnsx", fake_run_dnsx)
    result = origin.direct_subdomain_candidates("example.com", 30, {"proxy": "http://x"})
    assert result == {"direct.example.com": ["45.33.32.5"]}
    assert "direct.example.com" in seen["hosts"]
    assert seen["net"] == {"proxy": "http://x"}


def test_probe_direct_returns_none_when_curl_missing(monkeypatch):
    monkeypatch.setattr(origin.shutil, "which", lambda name: None)
    assert origin.probe_direct("example.com", "45.33.32.5") is None


def test_probe_direct_parses_status_and_title(monkeypatch):
    monkeypatch.setattr(origin.shutil, "which", lambda name: "/usr/bin/curl")

    def fake_run(cmd, capture_output, timeout):
        body = b"<html><head><title>Real Origin</title></head></html>"
        return subprocess.CompletedProcess(cmd, 0, stdout=body + b"\n__SURFACE_STATUS__200", stderr=b"")

    monkeypatch.setattr(origin.subprocess, "run", fake_run)
    result = origin.probe_direct("example.com", "45.33.32.5")
    assert result == {"status_code": 200, "title": "Real Origin"}


def test_probe_direct_returns_none_on_nonzero_exit(monkeypatch):
    monkeypatch.setattr(origin.shutil, "which", lambda name: "/usr/bin/curl")

    def fake_run(cmd, capture_output, timeout):
        return subprocess.CompletedProcess(cmd, 7, stdout=b"", stderr=b"")

    monkeypatch.setattr(origin.subprocess, "run", fake_run)
    assert origin.probe_direct("example.com", "45.33.32.5") is None


def test_probe_direct_returns_none_on_timeout(monkeypatch):
    monkeypatch.setattr(origin.shutil, "which", lambda name: "/usr/bin/curl")

    def boom(cmd, capture_output, timeout):
        raise subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(origin.subprocess, "run", boom)
    assert origin.probe_direct("example.com", "45.33.32.5") is None


def test_score_confirmed_when_title_matches_front():
    result = {"status_code": 200, "title": "Example Domain"}
    front = {"title": "Example Domain"}
    confidence, evidence = origin._score(result, front)
    assert confidence == "confirmed"


def test_score_likely_when_status_ok_but_title_differs():
    result = {"status_code": 200, "title": "Default Apache Page"}
    front = {"title": "Example Domain"}
    confidence, evidence = origin._score(result, front)
    assert confidence == "likely"


def test_score_candidate_when_status_is_an_error():
    result = {"status_code": 403, "title": None}
    front = {"title": "Example Domain"}
    confidence, evidence = origin._score(result, front)
    assert confidence == "candidate"


def test_find_origin_returns_empty_when_nothing_answers(monkeypatch):
    monkeypatch.setattr(origin, "fetch", lambda url, timeout: None)
    monkeypatch.setattr(origin.runners, "run_dnsx", lambda hosts, timeout, **net: {})
    monkeypatch.setattr(origin, "probe_direct", lambda domain, ip, scheme="https", timeout=10: None)
    findings = origin.find_origin(
        "example.com", front_tech=["Cloudflare"], front_result={"ips": ["1.1.1.1"]},
        resolved={"example.com": ["1.1.1.1"]}, email_security=None,
    )
    assert findings == []


def test_find_origin_excludes_front_ips_from_candidates(monkeypatch):
    monkeypatch.setattr(origin, "fetch", lambda url, timeout: None)
    monkeypatch.setattr(origin.runners, "run_dnsx", lambda hosts, timeout, **net: {})
    probed = []

    def fake_probe(domain, ip, scheme="https", timeout=10):
        probed.append(ip)
        return None

    monkeypatch.setattr(origin, "probe_direct", fake_probe)
    origin.find_origin(
        "example.com", front_tech=[], front_result={"ips": ["1.1.1.1"]},
        resolved={"example.com": ["1.1.1.1"], "other.example.com": ["45.33.32.9"]},
        email_security=None,
    )
    assert "1.1.1.1" not in probed
    assert "45.33.32.9" in probed


def test_find_origin_excludes_already_resolved_ips_that_are_shared_infra(monkeypatch):
    monkeypatch.setattr(origin, "fetch", lambda url, timeout: None)
    monkeypatch.setattr(origin.runners, "run_dnsx", lambda hosts, timeout, **net: {})
    probed = []

    def fake_probe(domain, ip, scheme="https", timeout=10):
        probed.append(ip)
        return None

    monkeypatch.setattr(origin, "probe_direct", fake_probe)
    origin.find_origin(
        "example.com", front_tech=[], front_result={"ips": ["1.1.1.1"]},
        resolved={"cdn.example.com": ["45.33.32.9"]},
        email_security=None, asn_by_ip={"45.33.32.9": "CLOUDFLARENET"},
    )
    assert probed == []


def test_find_origin_reports_confirmed_match(monkeypatch):
    monkeypatch.setattr(origin, "fetch", lambda url, timeout: None)
    monkeypatch.setattr(origin.runners, "run_dnsx", lambda hosts, timeout, **net: {})

    def fake_probe(domain, ip, scheme="https", timeout=10):
        if ip == "45.33.32.9":
            return {"status_code": 200, "title": "Example Domain"}
        return None

    monkeypatch.setattr(origin, "probe_direct", fake_probe)
    findings = origin.find_origin(
        "example.com", front_tech=["Cloudflare"], front_result={"ips": ["1.1.1.1"], "title": "Example Domain"},
        resolved={"direct.example.com": ["45.33.32.9"]}, email_security=None,
    )
    assert len(findings) == 1
    assert findings[0]["ip"] == "45.33.32.9"
    assert findings[0]["confidence"] == "confirmed"
    assert "already-resolved:direct.example.com" in findings[0]["sources"]


def test_find_origin_dnsx_unavailable_does_not_abort_other_sources(monkeypatch):
    monkeypatch.setattr(origin, "fetch", lambda url, timeout: None)

    def boom(hosts, timeout, **net):
        raise ToolUnavailable("dnsx")

    monkeypatch.setattr(origin.runners, "run_dnsx", boom)

    def fake_probe(domain, ip, scheme="https", timeout=10):
        return {"status_code": 200, "title": "Example Domain"} if ip == "45.33.32.5" else None

    monkeypatch.setattr(origin, "probe_direct", fake_probe)
    findings = origin.find_origin(
        "example.com", front_tech=[], front_result={"ips": ["1.1.1.1"], "title": "Example Domain"},
        resolved={}, email_security={"mx": [], "spf": "v=spf1 ip4:45.33.32.5 ~all", "dmarc": None},
    )
    assert len(findings) == 1
    assert findings[0]["ip"] == "45.33.32.5"
    assert "spf-record" in findings[0]["sources"]


def test_find_origin_sorts_confirmed_before_candidate(monkeypatch):
    monkeypatch.setattr(origin, "fetch", lambda url, timeout: None)
    monkeypatch.setattr(origin.runners, "run_dnsx", lambda hosts, timeout, **net: {})

    def fake_probe(domain, ip, scheme="https", timeout=10):
        if ip == "45.33.32.5":
            return {"status_code": 403, "title": None}
        if ip == "45.33.32.6":
            return {"status_code": 200, "title": "Example Domain"}
        return None

    monkeypatch.setattr(origin, "probe_direct", fake_probe)
    findings = origin.find_origin(
        "example.com", front_tech=[], front_result={"ips": ["1.1.1.1"], "title": "Example Domain"},
        resolved={"a.example.com": ["45.33.32.5"], "b.example.com": ["45.33.32.6"]},
        email_security=None,
    )
    assert [f["ip"] for f in findings] == ["45.33.32.6", "45.33.32.5"]
    assert findings[0]["confidence"] == "confirmed"
    assert findings[1]["confidence"] == "candidate"

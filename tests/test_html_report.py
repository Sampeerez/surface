"""Tests for surface.html_report: self-contained HTML rendering, with injection safety checks."""
from __future__ import annotations

from surface.html_report import render, write_html
from surface.permutations import SiblingDomain
from surface.pipeline import DiscoveryResult, HostRecord, RelatedHost


def _result(hosts=None, **kw):
    return DiscoveryResult(target="example.com", domain="example.com", elapsed=1.0,
                           hosts=hosts or [], **kw)


def test_render_includes_target_and_stats():
    out = render(_result([HostRecord(host="a.example.com", live={"status_code": 200}, ips=["1.1.1.1"])]))
    assert "example.com" in out
    assert "<html" in out and "</html>" in out


def test_render_escapes_malicious_title():
    host = HostRecord(host="a.example.com", ips=["1.1.1.1"],
                      live={"status_code": 200, "url": "https://a.example.com",
                            "title": "<script>alert(1)</script>", "tech": []})
    out = render(_result([host]))
    assert "<script>alert(1)</script>" not in out
    assert "&lt;script&gt;" in out


def test_render_escapes_malicious_url():
    host = HostRecord(host="a.example.com", ips=["1.1.1.1"],
                      live={"status_code": 200, "url": "javascript:alert(1)\"><script>x</script>",
                           "title": None, "tech": []})
    out = render(_result([host]))
    assert "<script>x</script>" not in out


def test_render_shows_waf_badge_and_still_blocked():
    host = HostRecord(host="protected.example.com", ips=["1.1.1.1"],
                      live={"status_code": 429, "title": "Home", "tech": [],
                            "cdn_name": "cloudflare", "waf": True, "waf_blocked": True})
    out = render(_result([host]))
    assert "cloudflare" in out
    assert "still blocked" in out


def test_render_shows_takeover_findings():
    out = render(_result([], takeover_findings=[
        {"host": "old.example.com", "cname": "x.fly.dev", "service": "Fly.io",
         "confidence": "likely", "evidence": "e"},
    ]))
    assert "old.example.com" in out and "Fly.io" in out
    assert "subdomain takeover" in out.lower()


def test_render_shows_origin_candidates():
    out = render(_result([], origin_candidates=[
        {"ip": "45.33.32.9", "sources": ["spf-record"], "confidence": "confirmed",
         "evidence": "same page title as the CDN-fronted site", "status_code": 200, "title": "Home"},
    ]))
    assert "45.33.32.9" in out
    assert "origin" in out.lower()
    assert "warn" in out


def test_render_escapes_malicious_origin_evidence():
    out = render(_result([], origin_candidates=[
        {"ip": "45.33.32.9", "sources": [], "confidence": "candidate",
         "evidence": "<script>alert(1)</script>", "status_code": 403, "title": None},
    ]))
    assert "<script>alert(1)</script>" not in out


def test_render_shows_public_bucket_as_warn_section():
    out = render(_result([], cloud_buckets=[
        {"provider": "s3", "name": "acme-assets", "url": "https://acme-assets.s3.amazonaws.com",
         "status": "public"},
    ]))
    assert "acme-assets.s3.amazonaws.com" in out
    assert "warn" in out


def test_render_omits_empty_sections():
    out = render(_result([]))
    assert "takeover" not in out.lower()
    assert "cloud storage buckets" not in out.lower()
    assert "origin ip" not in out.lower()


def test_render_shows_sibling_domains_and_related_infrastructure():
    sib = SiblingDomain(domain="example.net", fuzzer="tld-swap",
                        live={"url": "https://example.net", "status_code": 200, "title": "Hi"})
    rel = RelatedHost(host="other.acme.com", ip="9.9.9.9", asn="64500", as_name="ACME",
                      live={"url": "https://other.acme.com", "status_code": 200})
    out = render(_result([], sibling_domains=[sib], related_infrastructure=[rel],
                         asn_info=[{"ip": "9.9.9.9", "asn": "64500", "as_name": "ACME"}]))
    assert "example.net" in out
    assert "other.acme.com" in out
    assert "AS64500" in out


def test_render_shows_mail_posture():
    out = render(_result([], email_security={"mx": ["mail.example.com"], "spf": None, "dmarc": None}))
    assert "mail.example.com" in out
    assert "missing" in out.lower()


def test_render_shows_open_ports_section():
    out = render(_result([], open_ports={"a.example.com": [22, 80, 443]}))
    assert "Full port scan" in out
    assert "a.example.com" in out and "22, 80, 443" in out


def test_render_shows_screenshots_section_with_image_links():
    out = render(_result([], screenshots={"https://a.example.com": "/tmp/shots/a.jpeg"}))
    assert "Screenshots" in out
    assert "/tmp/shots/a.jpeg" in out
    assert "<img" in out


def test_render_escapes_screenshot_url_alt_text():
    out = render(_result([], screenshots={"https://a.example.com/\"><script>x</script>": "/tmp/a.jpeg"}))
    assert "<script>x</script>" not in out


def test_write_html_creates_valid_file(tmp_path):
    p = tmp_path / "report.html"
    write_html(_result([HostRecord(host="a.example.com", live={"status_code": 200}, ips=["1.1.1.1"])]), str(p))
    content = p.read_text()
    assert content.startswith("<!doctype html>")
    assert "a.example.com" in content

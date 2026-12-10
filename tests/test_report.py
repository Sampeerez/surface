"""Tests for surface.report: display filters and console/JSON rendering."""
from __future__ import annotations

import json

from surface.permutations import SiblingDomain
from surface.pipeline import DiscoveryResult, HostRecord, RelatedHost
from surface.report import DisplayFilter, apply_filter, print_report, write_json


def _result(hosts, **kw):
    return DiscoveryResult(target="example.com", domain="example.com", elapsed=1.0, hosts=hosts, **kw)


def test_display_filter_live_only():
    hosts = [
        HostRecord(host="live.example.com", live={"status_code": 200}),
        HostRecord(host="dead.example.com", ips=["1.1.1.1"]),
    ]
    out = apply_filter(_result(hosts), DisplayFilter(live_only=True))
    assert [h.host for h in out.hosts] == ["live.example.com"]


def test_display_filter_status_exact_and_class():
    hosts = [
        HostRecord(host="a.example.com", live={"status_code": 200}),
        HostRecord(host="b.example.com", live={"status_code": 404}),
        HostRecord(host="c.example.com", live={"status_code": 301}),
    ]
    out = apply_filter(_result(hosts), DisplayFilter(statuses=["200"]))
    assert [h.host for h in out.hosts] == ["a.example.com"]

    out = apply_filter(_result(hosts), DisplayFilter(statuses=["3xx"]))
    assert [h.host for h in out.hosts] == ["c.example.com"]


def test_display_filter_tech_substring_case_insensitive():
    hosts = [
        HostRecord(host="a.example.com", live={"tech": ["Nginx", "PHP"]}),
        HostRecord(host="b.example.com", live={"tech": ["Apache"]}),
    ]
    out = apply_filter(_result(hosts), DisplayFilter(tech="nginx"))
    assert [h.host for h in out.hosts] == ["a.example.com"]


def test_display_filter_source():
    hosts = [
        HostRecord(host="a.example.com", sources=["bruteforce"]),
        HostRecord(host="b.example.com", sources=["assetfinder"]),
    ]
    out = apply_filter(_result(hosts), DisplayFilter(source="bruteforce"))
    assert [h.host for h in out.hosts] == ["a.example.com"]


def test_display_filter_search_substring():
    hosts = [HostRecord(host="admin.example.com"), HostRecord(host="www.example.com")]
    out = apply_filter(_result(hosts), DisplayFilter(search="adm"))
    assert [h.host for h in out.hosts] == ["admin.example.com"]


def test_apply_filter_noop_returns_same_object_when_no_filters_set():
    hosts = [HostRecord(host="a.example.com")]
    result = _result(hosts)
    assert apply_filter(result, DisplayFilter()) is result


def test_apply_filter_keeps_sibling_domains_and_wildcard_ips_untouched():
    hosts = [HostRecord(host="dead.example.com")]
    sib = SiblingDomain(domain="example.net", fuzzer="tld-swap")
    result = _result(hosts, sibling_domains=[sib], wildcard_ips=["203.0.113.9"])
    out = apply_filter(result, DisplayFilter(live_only=True))
    assert out.hosts == []
    assert out.sibling_domains == [sib]
    assert out.wildcard_ips == ["203.0.113.9"]


def test_write_json_roundtrips_sibling_domains_and_wildcard(tmp_path):
    hosts = [HostRecord(host="a.example.com", ips=["1.1.1.1"], wildcard_match=True)]
    sib = SiblingDomain(domain="example.net", fuzzer="tld-swap", ips=["2.2.2.2"])
    result = _result(hosts, sibling_domains=[sib], wildcard_ips=["203.0.113.9"])
    p = tmp_path / "out.json"
    write_json(result, str(p))
    data = json.loads(p.read_text())
    assert data["wildcard_ips"] == ["203.0.113.9"]
    assert data["hosts"][0]["wildcard_match"] is True
    assert data["sibling_domains"][0]["domain"] == "example.net"


def test_print_report_runs_with_siblings_and_wildcard(capsys):
    hosts = [
        HostRecord(host="live.example.com", live={"status_code": 200, "title": "Home", "tech": []},
                  ips=["1.1.1.1"]),
        HostRecord(host="wc.example.com", ips=["203.0.113.9"], wildcard_match=True),
    ]
    sib = SiblingDomain(domain="example.net", fuzzer="tld-swap",
                        live={"url": "https://example.net", "status_code": 200})
    result = _result(hosts, sibling_domains=[sib], wildcard_ips=["203.0.113.9"],
                     skipped_tools={"dnstwist": "pip install dnstwist"})
    print_report(result)
    out = capsys.readouterr().out
    assert "Wildcard DNS detected" in out
    assert "[wildcard]" in out
    assert "Sibling/TLD/typo domains" in out
    assert "example.net" in out
    assert "dnstwist" in out


def test_print_report_shows_waf_badge_and_still_blocked_banner(capsys):
    hosts = [
        HostRecord(host="protected.example.com",
                  live={"status_code": 429, "title": "Home", "tech": [],
                        "cdn_name": "cloudflare", "waf": True, "waf_blocked": True},
                  ips=["1.1.1.1"]),
    ]
    result = _result(hosts)
    print_report(result)
    out = capsys.readouterr().out
    assert "[WAF: cloudflare]" in out
    assert "[still blocked]" in out
    assert "still look WAF/rate-limit-blocked" in out
    assert "protected.example.com" in out


def test_print_report_shows_takeover_findings_prominently(capsys):
    result = _result([], takeover_findings=[
        {"host": "old.example.com", "cname": "dead.fly.dev", "service": "Fly.io",
         "confidence": "likely", "evidence": "CNAME target does not resolve (NXDOMAIN)"},
    ])
    print_report(result)
    out = capsys.readouterr().out
    assert "subdomain takeover" in out.lower()
    assert "old.example.com" in out and "Fly.io" in out


def test_print_report_shows_public_and_private_buckets(capsys):
    result = _result([], cloud_buckets=[
        {"provider": "s3", "name": "acme-assets", "url": "https://acme-assets.s3.amazonaws.com",
         "status": "public"},
        {"provider": "gcs", "name": "acme-backup", "url": "https://storage.googleapis.com/acme-backup",
         "status": "private"},
    ])
    print_report(result)
    out = capsys.readouterr().out
    assert "Publicly readable cloud storage" in out
    assert "acme-assets" in out
    assert "1 cloud storage bucket(s) exist but are private" in out
    assert "acme-backup" not in out  # private buckets aren't individually listed, just counted


def test_print_report_shows_organization_infrastructure_and_related_hosts(capsys):
    result = _result([], asn_info=[
        {"ip": "9.9.9.9", "asn": "64500", "as_name": "ACME-CORP", "country": "US",
         "ptr": "host.acme-corp.com", "prefixes": ["9.9.9.0/24"]},
    ], related_infrastructure=[
        RelatedHost(host="other.acme-corp.com", ip="9.9.9.9", asn="64500", as_name="ACME-CORP",
                   live={"url": "https://other.acme-corp.com", "status_code": 200}),
    ])
    print_report(result)
    out = capsys.readouterr().out
    assert "Organization infrastructure" in out
    assert "AS64500" in out and "9.9.9.0/24" in out
    assert "Related infrastructure" in out
    assert "other.acme-corp.com" in out


def test_print_report_shows_shared_infra_label():
    result = _result([], asn_info=[
        {"ip": "1.1.1.1", "asn": "13335", "as_name": "CLOUDFLARENET", "country": "US", "ptr": None},
    ])
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        print_report(result)
    assert "shared cloud/CDN" in buf.getvalue()


def test_print_report_shows_email_security_posture(capsys):
    result = _result([], email_security={"mx": ["mail.example.com"], "spf": "v=spf1 ~all", "dmarc": None})
    print_report(result)
    out = capsys.readouterr().out
    assert "Mail/DNS posture" in out
    assert "mail.example.com" in out
    assert "v=spf1 ~all" in out
    assert "not configured" in out  # DMARC missing


def test_apply_filter_keeps_new_fields_untouched():
    result = _result([HostRecord(host="a.example.com")],
                     takeover_findings=[{"host": "x", "cname": "y", "service": "z",
                                        "confidence": "likely", "evidence": "e"}],
                     cloud_buckets=[{"provider": "s3", "name": "n", "url": "u", "status": "public"}],
                     asn_info=[{"ip": "1.1.1.1", "asn": "1", "as_name": "X"}],
                     email_security={"mx": [], "spf": None, "dmarc": None},
                     screenshots={"https://a.example.com": "/tmp/a.jpeg"},
                     open_ports={"a.example.com": [22, 80, 443]})
    out = apply_filter(result, DisplayFilter(live_only=True))
    assert out.takeover_findings == result.takeover_findings
    assert out.cloud_buckets == result.cloud_buckets
    assert out.asn_info == result.asn_info
    assert out.email_security == result.email_security
    assert out.screenshots == result.screenshots
    assert out.open_ports == result.open_ports


def test_print_report_shows_open_ports_and_screenshots(capsys):
    result = _result([], open_ports={"a.example.com": [22, 80, 443]},
                     screenshots={"https://a.example.com": "/tmp/a.jpeg"})
    print_report(result)
    out = capsys.readouterr().out
    assert "Full port scan" in out
    assert "22" in out and "80" in out and "443" in out
    assert "Screenshots" in out
    assert "/tmp/a.jpeg" in out

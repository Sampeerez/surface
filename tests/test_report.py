"""Tests for surface.report: display filters and console/JSON rendering."""
from __future__ import annotations

import json

from surface.permutations import SiblingDomain
from surface.pipeline import DiscoveryResult, HostRecord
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

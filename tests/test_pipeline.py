"""Tests for surface.pipeline: discovery orchestration, all external tools mocked."""
from __future__ import annotations

from surface import deps, pipeline
from surface.pipeline import HostRecord, discover, normalize_target
from surface.runners import ToolUnavailable


def test_normalize_target_ip():
    assert normalize_target("93.184.216.34") == ("93.184.216.34", None)


def test_normalize_target_domain():
    assert normalize_target("Example.com") == ("example.com", "example.com")


def test_normalize_target_url_extracts_host():
    assert normalize_target("https://Sub.Example.com/path?x=1") == ("sub.example.com", "sub.example.com")


def test_host_record_to_dict_shape():
    rec = HostRecord(host="a.example.com", sources=["wayback", "assetfinder"], ips=["1.2.3.4"],
                     live={"url": "https://a.example.com", "status_code": 200})
    d = rec.to_dict()
    assert d["host"] == "a.example.com"
    assert d["sources"] == ["assetfinder", "wayback"]
    assert d["resolved"] is True
    assert d["live"]["status_code"] == 200


def test_discover_merges_sources_filters_to_domain_and_resolves(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder",
                        lambda domain, timeout: {"sub1.example.com", "unrelated.com"})
    monkeypatch.setattr(pipeline.runners, "run_subfinder",
                        lambda domain, timeout: {"sub2.example.com"})
    monkeypatch.setattr(pipeline.wayback, "hostnames_for_domain",
                        lambda domain, timeout: {"sub1.example.com", "old.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx",
                        lambda hosts, timeout: {h: ["1.2.3.4"] for h in hosts
                                                if h in {"sub1.example.com", "sub2.example.com"}})
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout: {"sub1.example.com":
                                                {"url": "https://sub1.example.com", "status_code": 200,
                                                 "title": "Home", "webserver": "nginx", "tech": []}}
                        if "sub1.example.com" in hosts else {})

    result = discover("example.com", use_wayback=True)

    by_host = {h.host: h for h in result.hosts}
    assert "unrelated.com" not in by_host
    assert set(by_host) == {"example.com", "sub1.example.com", "sub2.example.com", "old.example.com"}
    assert by_host["sub1.example.com"].sources == ["assetfinder", "wayback"]
    assert by_host["sub1.example.com"].resolved is True
    assert by_host["sub1.example.com"].is_live is True
    assert by_host["sub2.example.com"].resolved is True
    assert by_host["sub2.example.com"].is_live is False
    assert by_host["old.example.com"].resolved is False
    assert result.domain == "example.com"


def test_discover_ip_target_skips_subdomain_enum(monkeypatch):
    calls = {"assetfinder": False, "subfinder": False, "wayback": False}
    monkeypatch.setattr(pipeline.runners, "run_assetfinder",
                        lambda *a, **k: calls.update(assetfinder=True) or set())
    monkeypatch.setattr(pipeline.runners, "run_subfinder",
                        lambda *a, **k: calls.update(subfinder=True) or set())
    monkeypatch.setattr(pipeline.wayback, "hostnames_for_domain",
                        lambda *a, **k: calls.update(wayback=True) or set())
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout: {"93.184.216.34": {"url": "https://93.184.216.34",
                                                                   "status_code": 200, "title": None,
                                                                   "webserver": None, "tech": []}})

    result = discover("93.184.216.34")

    assert not any(calls.values())
    assert result.domain is None
    assert len(result.hosts) == 1
    assert result.hosts[0].host == "93.184.216.34"
    assert result.hosts[0].is_live is True


def test_discover_records_skipped_tool_with_manual_hint(monkeypatch):
    def boom(domain, timeout):
        raise ToolUnavailable("assetfinder")

    monkeypatch.setattr(pipeline.runners, "run_assetfinder", boom)
    monkeypatch.setattr(pipeline.runners, "run_subfinder", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.wayback, "hostnames_for_domain", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {})
    monkeypatch.setattr(pipeline.runners, "run_httpx", lambda hosts, timeout: {})

    result = discover("example.com")

    assert "assetfinder" in result.skipped_tools
    assert result.skipped_tools["assetfinder"] == deps.TOOLS["assetfinder"][3]


def test_discovery_result_to_dict_counts():
    hosts = [
        HostRecord(host="a", sources=["x"], ips=["1.1.1.1"], live={"status_code": 200}),
        HostRecord(host="b", sources=["x"], ips=[], live=None),
    ]
    result = pipeline.DiscoveryResult(target="example.com", domain="example.com", elapsed=1.5, hosts=hosts)
    d = result.to_dict()
    assert d["total_hosts"] == 2
    assert d["resolved"] == 1
    assert d["live"] == 1

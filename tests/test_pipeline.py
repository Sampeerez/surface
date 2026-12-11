"""Tests for surface.pipeline: discovery orchestration, every external call mocked."""
from __future__ import annotations

import pytest

from surface import deps, permutations, pipeline
from surface.pipeline import HostRecord, discover, normalize_target
from surface.runners import ToolUnavailable
from surface.scope import ScopeFilter


@pytest.fixture(autouse=True)
def _quiet_stages(monkeypatch):
    """Every pipeline stage defaults to a harmless no-op so each test only has to mock what it
    actually cares about — otherwise every test would need to stub all seven collectors."""
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.runners, "run_subfinder", lambda domain, timeout, **k: set())
    monkeypatch.setattr(pipeline.wayback, "hostnames_for_domain", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.crtsh, "hostnames_for_domain", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.zonetransfer, "hostnames_for_domain", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.wildcard, "detect", lambda domain, timeout, net=None: set())
    monkeypatch.setattr(pipeline.bruteforce, "load_wordlist", lambda path, size: [])
    monkeypatch.setattr(pipeline.bruteforce, "resolve_candidates",
                        lambda domain, words, timeout, skip=None, net=None: {})
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout, **k: {})
    monkeypatch.setattr(pipeline.runners, "run_httpx", lambda hosts, timeout, **k: {})
    monkeypatch.setattr(pipeline.permutations, "discover", lambda domain, **k: [])
    monkeypatch.setattr(pipeline.hackertarget, "hostnames_for_domain", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.urlscan, "hostnames_for_domain", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.certspotter, "hostnames_for_domain", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.rapiddns, "hostnames_for_domain", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.jsmine, "mine_live_hosts", lambda live, domain, timeout: set())
    monkeypatch.setattr(pipeline.github_search, "hostnames_for_domain",
                        lambda domain, token, timeout=20: set())
    monkeypatch.setattr(pipeline.alterations, "generate", lambda found, domain, **k: set())
    monkeypatch.setattr(pipeline.asn, "asn_for_ip", lambda ip, timeout: None)
    monkeypatch.setattr(pipeline.asn, "ptr_for_ip", lambda ip, timeout: None)
    monkeypatch.setattr(pipeline.asn, "prefixes_for_asn", lambda a, timeout: [])
    monkeypatch.setattr(pipeline.asn, "reverse_ip_hosts", lambda ip, timeout: set())
    monkeypatch.setattr(pipeline.takeover, "check", lambda hosts, **k: [])
    monkeypatch.setattr(pipeline.buckets, "scan", lambda words, **k: [])
    monkeypatch.setattr(pipeline.dns_records, "lookup", lambda domain, timeout: {"mx": [], "spf": None, "dmarc": None})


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
    assert d["wildcard_match"] is False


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
                        lambda hosts, timeout, **k: {"sub1.example.com":
                                                     {"url": "https://sub1.example.com", "status_code": 200,
                                                      "title": "Home", "webserver": "nginx", "tech": [],
                                                      "ips": ["1.2.3.4"], "tls_sans": []}}
                        if "sub1.example.com" in hosts else {})

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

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
                        lambda hosts, timeout, **k: {"93.184.216.34": {"url": "https://93.184.216.34",
                                                                        "status_code": 200, "title": None,
                                                                        "webserver": None, "tech": [],
                                                                        "ips": ["93.184.216.34"],
                                                                        "tls_sans": []}})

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

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    assert "assetfinder" in result.skipped_tools
    assert result.skipped_tools["assetfinder"] == deps.TOOLS["assetfinder"][3]


def test_discover_missing_python_package_gets_pip_hint(monkeypatch):
    def boom(domain, timeout):
        raise ToolUnavailable("dnspython")

    monkeypatch.setattr(pipeline.zonetransfer, "hostnames_for_domain", boom)
    result = discover("example.com", use_bruteforce=False, use_permutations=False)
    assert result.skipped_tools["dnspython"] == "pip install dnspython"


def test_discover_missing_bundled_file_is_skipped_not_fatal(monkeypatch):
    """A broken/incomplete install missing a bundled data file (e.g. a bad package build)
    shouldn't crash the whole run and lose everything already found by that point — it should
    be recorded as a skipped stage instead, same as a missing external tool."""
    def boom(hosts, **k):
        raise FileNotFoundError(2, "No such file or directory",
                                "/fake/surface/wordlists/takeover_fingerprints.json")

    monkeypatch.setattr(pipeline.takeover, "check", boom)
    result = discover("example.com", use_bruteforce=False, use_permutations=False)
    assert result.takeover_findings == []
    assert any("missing file" in k for k in result.skipped_tools)
    hint = next(v for k, v in result.skipped_tools.items() if "missing file" in k)
    assert "pipx install --force" in hint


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
    assert d["sibling_domains"] == []
    assert d["wildcard_ips"] == []


def test_discover_bruteforce_hit_is_merged_and_sourced(monkeypatch):
    monkeypatch.setattr(pipeline.bruteforce, "load_wordlist", lambda path, size: ["admin"])
    monkeypatch.setattr(pipeline.bruteforce, "resolve_candidates",
                        lambda domain, words, timeout, skip=None, net=None: {"admin.example.com": ["9.9.9.9"]})

    result = discover("example.com", use_permutations=False)

    by_host = {h.host: h for h in result.hosts}
    assert by_host["admin.example.com"].sources == ["bruteforce"]
    assert by_host["admin.example.com"].ips == ["9.9.9.9"]
    assert by_host["admin.example.com"].wildcard_match is False


def test_discover_wildcard_only_bruteforce_hit_is_labeled_not_dropped(monkeypatch):
    monkeypatch.setattr(pipeline.wildcard, "detect", lambda domain, timeout, net=None: {"203.0.113.9"})
    monkeypatch.setattr(pipeline.bruteforce, "load_wordlist", lambda path, size: ["random1", "random2"])
    monkeypatch.setattr(pipeline.bruteforce, "resolve_candidates",
                        lambda domain, words, timeout, skip=None, net=None: {
                            "random1.example.com": ["203.0.113.9"],   # matches the wildcard exactly
                            "random2.example.com": ["5.5.5.5"],       # does not match -> real finding
                        })

    result = discover("example.com", use_permutations=False)

    by_host = {h.host: h for h in result.hosts}
    assert by_host["random1.example.com"].wildcard_match is True
    assert by_host["random2.example.com"].wildcard_match is False
    assert result.wildcard_ips == ["203.0.113.9"]


def test_discover_wildcard_match_suppressed_when_also_passively_confirmed(monkeypatch):
    """A host must never be treated as a low-confidence wildcard artifact if a passive source
    independently observed the same name — that's corroboration, not a bruteforce false positive."""
    monkeypatch.setattr(pipeline.wildcard, "detect", lambda domain, timeout, net=None: {"203.0.113.9"})
    monkeypatch.setattr(pipeline.runners, "run_assetfinder",
                        lambda domain, timeout: {"api.example.com"})
    monkeypatch.setattr(pipeline.bruteforce, "load_wordlist", lambda path, size: ["api"])
    monkeypatch.setattr(pipeline.bruteforce, "resolve_candidates",
                        lambda domain, words, timeout, skip=None, net=None: {})
    monkeypatch.setattr(pipeline.runners, "run_dnsx",
                        lambda hosts, timeout: ({"api.example.com": ["203.0.113.9"]}
                                                if "api.example.com" in hosts else {}))

    result = discover("example.com", use_permutations=False)

    rec = next(h for h in result.hosts if h.host == "api.example.com")
    assert rec.sources == ["assetfinder"]
    assert rec.wildcard_match is False


def test_discover_tls_san_second_pass_adds_new_in_scope_host(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: {"www.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx",
                        lambda hosts, timeout: {h: ["1.2.3.4"] for h in hosts})

    def fake_httpx(hosts, timeout, **k):
        out = {}
        if "www.example.com" in hosts:
            out["www.example.com"] = {"url": "https://www.example.com", "status_code": 200,
                                      "title": None, "webserver": None, "tech": [],
                                      "ips": ["1.2.3.4"], "tls_sans": ["www.example.com", "app.example.com"]}
        if "app.example.com" in hosts:
            out["app.example.com"] = {"url": "https://app.example.com", "status_code": 200,
                                      "title": None, "webserver": None, "tech": [],
                                      "ips": ["1.2.3.4"], "tls_sans": ["app.example.com"]}
        return out

    monkeypatch.setattr(pipeline.runners, "run_httpx", fake_httpx)

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    by_host = {h.host: h for h in result.hosts}
    assert "app.example.com" in by_host
    assert by_host["app.example.com"].sources == ["tls-sans"]
    assert by_host["app.example.com"].is_live is True


def test_discover_tls_san_ignores_out_of_scope_names(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: {"www.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["1.2.3.4"] for h in hosts})
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout, **k: {"www.example.com":
                                                     {"url": "https://www.example.com", "status_code": 200,
                                                      "title": None, "webserver": None, "tech": [],
                                                      "ips": ["1.2.3.4"],
                                                      "tls_sans": ["totally-unrelated.com"]}})

    result = discover("example.com", use_bruteforce=False, use_permutations=False)
    assert "totally-unrelated.com" not in {h.host for h in result.hosts}


def test_discover_applies_scope_exclude_by_glob(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder",
                        lambda domain, timeout: {"old.example.com", "api.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["1.2.3.4"] for h in hosts})

    result = discover("example.com", use_bruteforce=False, use_permutations=False,
                      scope=ScopeFilter(exclude=["old.*"]))

    hosts = {h.host for h in result.hosts}
    assert "old.example.com" not in hosts
    assert "api.example.com" in hosts


def test_discover_applies_scope_exclude_by_cidr(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder",
                        lambda domain, timeout: {"a.example.com", "b.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx",
                        lambda hosts, timeout: {"a.example.com": ["10.0.0.5"], "b.example.com": ["9.9.9.9"]})

    result = discover("example.com", use_bruteforce=False, use_permutations=False,
                      scope=ScopeFilter(exclude=["10.0.0.0/8"]))

    hosts = {h.host for h in result.hosts}
    assert "a.example.com" not in hosts
    assert "b.example.com" in hosts


def test_discover_include_host_promotes_extra_target(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_dnsx",
                        lambda hosts, timeout: {"sibling.net": ["1.1.1.1"]} if "sibling.net" in hosts else {})
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout, **k: {"sibling.net":
                                                     {"url": "https://sibling.net", "status_code": 200,
                                                      "title": None, "webserver": None, "tech": [],
                                                      "ips": ["1.1.1.1"], "tls_sans": []}}
                        if "sibling.net" in hosts else {})

    result = discover("example.com", use_bruteforce=False, use_permutations=False,
                      scope=ScopeFilter(include_hosts=["sibling.net"]))

    by_host = {h.host: h for h in result.hosts}
    assert by_host["sibling.net"].sources == ["manual"]
    assert by_host["sibling.net"].is_live is True


def test_discover_permutations_populate_sibling_domains(monkeypatch):
    sib = permutations.SiblingDomain(domain="example.net", fuzzer="tld-swap", ips=["5.5.5.5"],
                                     live={"url": "https://example.net", "status_code": 200})
    monkeypatch.setattr(pipeline.permutations, "discover", lambda domain, **k: [sib])

    result = discover("example.com", use_bruteforce=False)

    assert len(result.sibling_domains) == 1
    assert result.sibling_domains[0].domain == "example.net"


def test_discover_scope_exclude_also_filters_sibling_domains(monkeypatch):
    sib = permutations.SiblingDomain(domain="unrelated-business.com", fuzzer="tld-swap")
    monkeypatch.setattr(pipeline.permutations, "discover", lambda domain, **k: [sib])

    result = discover("example.com", use_bruteforce=False,
                      scope=ScopeFilter(exclude=["unrelated-business.com"]))

    assert result.sibling_domains == []


def test_discover_alterations_merge_into_hosts_and_resolve(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: {"api-dev.example.com"})
    monkeypatch.setattr(pipeline.alterations, "generate",
                        lambda found, domain, **k: {"api-staging.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx",
                        lambda hosts, timeout: {h: ["1.2.3.4"] for h in hosts})

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    by_host = {h.host: h for h in result.hosts}
    assert by_host["api-staging.example.com"].sources == ["alterations"]
    assert by_host["api-staging.example.com"].resolved is True


def test_discover_alterations_wildcard_only_hit_is_labeled(monkeypatch):
    monkeypatch.setattr(pipeline.wildcard, "detect", lambda domain, timeout, net=None: {"203.0.113.9"})
    monkeypatch.setattr(pipeline.alterations, "generate",
                        lambda found, domain, **k: {"guessed.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx",
                        lambda hosts, timeout: {h: ["203.0.113.9"] for h in hosts})

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    rec = next(h for h in result.hosts if h.host == "guessed.example.com")
    assert rec.wildcard_match is True


def test_discover_asn_stage_populates_asn_info_and_related_infrastructure(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: {"a.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["9.9.9.9"] for h in hosts})
    monkeypatch.setattr(pipeline.asn, "asn_for_ip",
                        lambda ip, timeout: {"asn": "64500", "as_name": "ACME-CORP", "country": "US"})
    monkeypatch.setattr(pipeline.asn, "ptr_for_ip", lambda ip, timeout: "host.acme-corp.com")
    monkeypatch.setattr(pipeline.asn, "prefixes_for_asn", lambda a, timeout: ["9.9.9.0/24"])
    monkeypatch.setattr(pipeline.asn, "reverse_ip_hosts", lambda ip, timeout: {"other.acme-corp.com"})
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout, **k: {"other.acme-corp.com":
                                                     {"status_code": 200, "url": "https://other.acme-corp.com"}}
                        if "other.acme-corp.com" in hosts else {})

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    assert result.asn_info and result.asn_info[0]["asn"] == "64500"
    assert result.asn_info[0]["prefixes"] == ["9.9.9.0/24"]
    related = {r.host: r for r in result.related_infrastructure}
    assert "other.acme-corp.com" in related
    assert related["other.acme-corp.com"].live["status_code"] == 200


def test_discover_asn_stage_skips_reverse_ip_for_shared_infra(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: {"a.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["1.1.1.1"] for h in hosts})
    monkeypatch.setattr(pipeline.asn, "asn_for_ip",
                        lambda ip, timeout: {"asn": "13335", "as_name": "CLOUDFLARENET", "country": "US"})
    monkeypatch.setattr(pipeline.asn, "ptr_for_ip", lambda ip, timeout: None)
    calls = []
    monkeypatch.setattr(pipeline.asn, "reverse_ip_hosts", lambda ip, timeout: calls.append(ip) or set())

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    assert calls == []
    assert result.related_infrastructure == []
    assert result.asn_info[0]["as_name"] == "CLOUDFLARENET"


def test_discover_origin_finder_runs_when_fronted_by_cdn_tech(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["1.1.1.1"] for h in hosts})
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout, **k: {"example.com": {"status_code": 200, "title": "Home",
                                                                     "tech": ["Cloudflare"], "ips": ["1.1.1.1"],
                                                                     "tls_sans": []}})
    calls = []

    def fake_find_origin(domain, **kw):
        calls.append((domain, kw))
        return [{"ip": "9.9.9.9", "sources": ["spf-record"], "confidence": "confirmed",
                "evidence": "e", "status_code": 200, "title": "Home"}]

    monkeypatch.setattr(pipeline.origin, "find_origin", fake_find_origin)

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    assert len(calls) == 1
    assert calls[0][0] == "example.com"
    assert result.origin_candidates == [{"ip": "9.9.9.9", "sources": ["spf-record"], "confidence": "confirmed",
                                         "evidence": "e", "status_code": 200, "title": "Home"}]


def test_discover_origin_finder_skipped_when_not_fronted(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["1.1.1.1"] for h in hosts})
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout, **k: {"example.com": {"status_code": 200, "title": "Home",
                                                                     "tech": ["nginx"], "ips": ["1.1.1.1"],
                                                                     "tls_sans": []}})
    monkeypatch.setattr(pipeline.asn, "asn_for_ip",
                        lambda ip, timeout: {"asn": "64500", "as_name": "ACME-CORP", "country": "US"})

    def boom(domain, **kw):
        raise AssertionError("find_origin should not run when nothing looks fronted")

    monkeypatch.setattr(pipeline.origin, "find_origin", boom)

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    assert result.origin_candidates == []


def test_discover_origin_finder_disabled_via_flag(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["1.1.1.1"] for h in hosts})
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout, **k: {"example.com": {"status_code": 200, "title": "Home",
                                                                     "tech": ["Cloudflare"], "ips": ["1.1.1.1"],
                                                                     "tls_sans": []}})

    def boom(domain, **kw):
        raise AssertionError("find_origin should not run when use_origin_finder=False")

    monkeypatch.setattr(pipeline.origin, "find_origin", boom)

    result = discover("example.com", use_bruteforce=False, use_permutations=False, use_origin_finder=False)

    assert result.origin_candidates == []


def test_discover_origin_candidates_are_scope_filtered(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: set())
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["1.1.1.1"] for h in hosts})
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout, **k: {"example.com": {"status_code": 200, "title": "Home",
                                                                     "tech": ["Cloudflare"], "ips": ["1.1.1.1"],
                                                                     "tls_sans": []}})
    monkeypatch.setattr(pipeline.origin, "find_origin",
                        lambda domain, **kw: [{"ip": "9.9.9.9", "sources": [], "confidence": "candidate",
                                               "evidence": "e", "status_code": 200, "title": None}])

    result = discover("example.com", use_bruteforce=False, use_permutations=False,
                      scope=ScopeFilter(exclude=["9.9.9.0/24"]))

    assert result.origin_candidates == []


def test_discover_takeover_findings_are_scope_filtered(monkeypatch):
    monkeypatch.setattr(pipeline.takeover, "check",
                        lambda hosts, **k: [{"host": "old.example.com", "cname": "x.fly.dev",
                                            "service": "Fly.io", "confidence": "likely", "evidence": "e"}])

    result = discover("example.com", use_bruteforce=False, use_permutations=False,
                      scope=ScopeFilter(exclude=["old.example.com"]))

    assert result.takeover_findings == []


def test_discover_takeover_findings_pass_through_when_in_scope(monkeypatch):
    monkeypatch.setattr(pipeline.takeover, "check",
                        lambda hosts, **k: [{"host": "old.example.com", "cname": "x.fly.dev",
                                            "service": "Fly.io", "confidence": "likely", "evidence": "e"}])

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    assert len(result.takeover_findings) == 1
    assert result.takeover_findings[0]["host"] == "old.example.com"


def test_discover_buckets_stage_uses_domain_and_host_labels(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: {"assets.example.com"})
    captured = {}

    def fake_scan(words, **k):
        captured["words"] = words
        return [{"provider": "s3", "name": "example-assets", "url": "https://...", "status": "public"}]

    monkeypatch.setattr(pipeline.buckets, "scan", fake_scan)
    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    assert "example" in captured["words"]
    assert "assets" in captured["words"]
    assert result.cloud_buckets[0]["status"] == "public"


def test_discover_buckets_stage_excludes_guessed_only_labels(monkeypatch):
    """A bruteforce/alterations-only hit is an arbitrary wordlist word that happened to resolve
    — a far weaker bucket-name signal than a label confirmed by a real source. Must be excluded
    from the (capped) base-word set so real signal isn't crowded out by wordlist noise."""
    monkeypatch.setattr(pipeline.bruteforce, "resolve_candidates",
                        lambda domain, words, timeout, skip=None, net=None: {"randomword.example.com": ["1.2.3.4"]})
    captured = {}

    def fake_scan(words, **k):
        captured["words"] = words
        return []

    monkeypatch.setattr(pipeline.buckets, "scan", fake_scan)
    discover("example.com", use_permutations=False)

    assert "randomword" not in captured["words"]


def test_discover_email_security_populated_from_dns_records(monkeypatch):
    monkeypatch.setattr(pipeline.dns_records, "lookup",
                        lambda domain, timeout: {"mx": ["mail.example.com"], "spf": "v=spf1 ~all", "dmarc": None})

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    assert result.email_security == {"mx": ["mail.example.com"], "spf": "v=spf1 ~all", "dmarc": None}


def test_discover_ip_target_also_investigates_infrastructure(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout, **k: {"93.184.216.34": {"status_code": 200}})
    monkeypatch.setattr(pipeline.asn, "asn_for_ip",
                        lambda ip, timeout: {"asn": "64500", "as_name": "ACME-CORP", "country": "US"})
    monkeypatch.setattr(pipeline.asn, "ptr_for_ip", lambda ip, timeout: "host.acme-corp.com")
    monkeypatch.setattr(pipeline.asn, "prefixes_for_asn", lambda a, timeout: [])
    monkeypatch.setattr(pipeline.asn, "reverse_ip_hosts", lambda ip, timeout: {"sibling.acme-corp.com"})

    result = discover("93.184.216.34")

    assert result.asn_info and result.asn_info[0]["as_name"] == "ACME-CORP"
    assert any(r.host == "sibling.acme-corp.com" for r in result.related_infrastructure)


def test_discover_proxy_resolvers_rate_limit_flow_through_to_dnsx(monkeypatch):
    captured = {}

    def fake_run_dnsx(hosts, timeout, **k):
        captured["kwargs"] = k
        return {}

    monkeypatch.setattr(pipeline.runners, "run_dnsx", fake_run_dnsx)
    discover("example.com", use_bruteforce=False, use_permutations=False,
            proxy="http://127.0.0.1:8080", resolvers="1.1.1.1", rate_limit=10)

    assert captured["kwargs"] == {"proxy": "http://127.0.0.1:8080", "resolvers": "1.1.1.1", "rate_limit": 10}


def test_discover_omits_net_kwargs_when_not_set(monkeypatch):
    """When proxy/resolvers/rate-limit are never passed, net is empty — callers that don't
    accept arbitrary extra kwargs (most test mocks) must still work."""
    captured = {}

    def fake_run_dnsx(hosts, timeout, **k):
        captured["kwargs"] = k
        return {}

    monkeypatch.setattr(pipeline.runners, "run_dnsx", fake_run_dnsx)
    discover("example.com", use_bruteforce=False, use_permutations=False)

    assert captured["kwargs"] == {}


def test_discover_screenshots_off_by_default(monkeypatch):
    calls = []
    monkeypatch.setattr(pipeline.screenshots, "capture", lambda *a, **k: calls.append(1) or {})
    result = discover("example.com", use_bruteforce=False, use_permutations=False)
    assert calls == []
    assert result.screenshots == {}


def test_discover_screenshots_captures_live_urls_when_enabled(monkeypatch, tmp_path):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: {"a.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["1.2.3.4"] for h in hosts})
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout, **k: {"a.example.com":
                                                     {"url": "https://a.example.com", "status_code": 200,
                                                      "title": None, "webserver": None, "tech": [],
                                                      "ips": ["1.2.3.4"], "tls_sans": []}})
    captured = {}

    def fake_capture(urls, out_dir, **k):
        captured["urls"] = urls
        return {"https://a.example.com": f"{out_dir}/a.jpeg"}

    monkeypatch.setattr(pipeline.screenshots, "capture", fake_capture)
    result = discover("example.com", use_bruteforce=False, use_permutations=False,
                      use_screenshots=True, screenshots_out_dir=str(tmp_path))

    assert captured["urls"] == {"https://a.example.com"}
    assert result.screenshots == {"https://a.example.com": f"{tmp_path}/a.jpeg"}


def test_discover_screenshots_tool_unavailable_recorded_in_skipped(monkeypatch):
    def boom(urls, out_dir, **k):
        raise ToolUnavailable("gowitness")

    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: {"a.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["1.2.3.4"] for h in hosts})
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout, **k: {"a.example.com":
                                                     {"url": "https://a.example.com", "status_code": 200,
                                                      "title": None, "webserver": None, "tech": [],
                                                      "ips": ["1.2.3.4"], "tls_sans": []}})
    monkeypatch.setattr(pipeline.screenshots, "capture", boom)
    result = discover("example.com", use_bruteforce=False, use_permutations=False, use_screenshots=True)
    assert "gowitness" in result.skipped_tools
    # gowitness lives in deps.OPTIONAL_TOOLS, not deps.TOOLS — must still get its real go-install
    # hint, not the generic (and wrong) "pip install gowitness" fallback.
    assert result.skipped_tools["gowitness"] == deps.OPTIONAL_TOOLS["gowitness"][3]
    assert "pip install" not in result.skipped_tools["gowitness"]


def test_discover_full_port_scan_off_by_default(monkeypatch):
    calls = []
    monkeypatch.setattr(pipeline.portscan, "scan", lambda *a, **k: calls.append(1) or {})
    discover("example.com", use_bruteforce=False, use_permutations=False)
    assert calls == []


def test_discover_full_port_scan_runs_on_resolved_hosts_when_enabled(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["1.2.3.4"] for h in hosts})
    captured = {}

    def fake_scan(hosts, **k):
        captured["hosts"] = hosts
        captured["kwargs"] = k
        return {"example.com": [80, 443]}

    monkeypatch.setattr(pipeline.portscan, "scan", fake_scan)
    result = discover("example.com", use_bruteforce=False, use_permutations=False,
                      use_full_port_scan=True, full_port_scan_spec="100")
    assert captured["hosts"] == {"example.com"}
    assert captured["kwargs"]["top_ports"] == "100"
    assert result.open_ports == {"example.com": [80, 443]}


def test_discover_full_port_scan_skipped_when_nothing_resolved(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {})
    calls = []
    monkeypatch.setattr(pipeline.portscan, "scan", lambda *a, **k: calls.append(1) or {})
    discover("example.com", use_bruteforce=False, use_permutations=False, use_full_port_scan=True)
    assert calls == []


def test_discover_full_port_scan_tool_unavailable_recorded(monkeypatch):
    def boom(hosts, **k):
        raise ToolUnavailable("naabu")

    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout: {h: ["1.2.3.4"] for h in hosts})
    monkeypatch.setattr(pipeline.portscan, "scan", boom)
    result = discover("example.com", use_bruteforce=False, use_permutations=False, use_full_port_scan=True)
    assert result.skipped_tools["naabu"] == deps.OPTIONAL_TOOLS["naabu"][3]


def test_discover_merges_certspotter_and_rapiddns(monkeypatch):
    monkeypatch.setattr(pipeline.certspotter, "hostnames_for_domain",
                        lambda domain, timeout: {"cs.example.com"})
    monkeypatch.setattr(pipeline.rapiddns, "hostnames_for_domain",
                        lambda domain, timeout: {"rd.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout, **k: {h: ["1.2.3.4"] for h in hosts})

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    by_host = {h.host: h for h in result.hosts}
    assert by_host["cs.example.com"].sources == ["certspotter"]
    assert by_host["rd.example.com"].sources == ["rapiddns"]


def test_discover_js_mining_round_adds_and_reprobes_new_host(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: {"www.example.com"})

    def fake_dnsx(hosts, timeout, **k):
        return {h: ["1.2.3.4"] for h in hosts}

    def fake_httpx(hosts, timeout, **k):
        out = {}
        if "www.example.com" in hosts:
            out["www.example.com"] = {"url": "https://www.example.com", "status_code": 200,
                                      "title": None, "webserver": None, "tech": [],
                                      "ips": ["1.2.3.4"], "tls_sans": []}
        if "hidden.example.com" in hosts:
            out["hidden.example.com"] = {"url": "https://hidden.example.com", "status_code": 200,
                                         "title": None, "webserver": None, "tech": [],
                                         "ips": ["1.2.3.4"], "tls_sans": []}
        return out

    monkeypatch.setattr(pipeline.runners, "run_dnsx", fake_dnsx)
    monkeypatch.setattr(pipeline.runners, "run_httpx", fake_httpx)
    monkeypatch.setattr(pipeline.jsmine, "mine_live_hosts",
                        lambda live, domain, timeout: {"hidden.example.com"})

    result = discover("example.com", use_bruteforce=False, use_permutations=False)

    by_host = {h.host: h for h in result.hosts}
    assert "hidden.example.com" in by_host
    assert by_host["hidden.example.com"].sources == ["js-mining"]
    assert by_host["hidden.example.com"].is_live is True


def test_discover_js_mining_disabled_via_flag(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_assetfinder", lambda domain, timeout: {"www.example.com"})
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout, **k: {h: ["1.2.3.4"] for h in hosts})
    monkeypatch.setattr(pipeline.runners, "run_httpx",
                        lambda hosts, timeout, **k: {"www.example.com":
                                                     {"url": "https://www.example.com", "status_code": 200,
                                                      "title": None, "webserver": None, "tech": [],
                                                      "ips": ["1.2.3.4"], "tls_sans": []}})
    called = []
    monkeypatch.setattr(pipeline.jsmine, "mine_live_hosts",
                        lambda live, domain, timeout: called.append(1) or {"hidden.example.com"})

    discover("example.com", use_bruteforce=False, use_permutations=False, use_js_mining=False)
    assert called == []


def test_discover_github_source_skipped_without_token(monkeypatch):
    called = []
    monkeypatch.setattr(pipeline.github_search, "hostnames_for_domain",
                        lambda domain, token, timeout=20: called.append(1) or set())
    discover("example.com", use_bruteforce=False, use_permutations=False,
            use_github=True, github_token=None)
    assert called == []


def test_discover_github_source_runs_with_token(monkeypatch):
    monkeypatch.setattr(pipeline.github_search, "hostnames_for_domain",
                        lambda domain, token, timeout=20: {"gh.example.com"} if token == "abc" else set())
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout, **k: {h: ["1.2.3.4"] for h in hosts})

    result = discover("example.com", use_bruteforce=False, use_permutations=False,
                      use_github=True, github_token="abc")
    by_host = {h.host: h for h in result.hosts}
    assert by_host["gh.example.com"].sources == ["github"]


def test_discover_retries_waf_blocked_hosts_slower_and_recovers(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout, **k: {h: ["1.2.3.4"] for h in hosts})
    calls = []

    def fake_httpx(hosts, timeout, **k):
        calls.append((set(hosts), k.get("rate_limit")))
        if len(calls) == 1:
            return {h: {"status_code": 429, "title": "Home"} for h in hosts}
        return {h: {"status_code": 200, "title": "Home"} for h in hosts}

    monkeypatch.setattr(pipeline.runners, "run_httpx", fake_httpx)
    result = discover("example.com", use_bruteforce=False, use_permutations=False)
    assert len(calls) == 2
    assert calls[1][1] == 2  # retried at a forced-slow rate regardless of any --rate-limit
    live_host = next(h for h in result.hosts if h.is_live)
    assert live_host.live["status_code"] == 200
    assert not live_host.live.get("waf_blocked")


def test_discover_waf_still_blocked_after_retry_is_flagged(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout, **k: {h: ["1.2.3.4"] for h in hosts})

    def fake_httpx(hosts, timeout, **k):
        return {h: {"status_code": 429, "title": "Home"} for h in hosts}

    monkeypatch.setattr(pipeline.runners, "run_httpx", fake_httpx)
    result = discover("example.com", use_bruteforce=False, use_permutations=False)
    live_host = next(h for h in result.hosts if h.is_live)
    assert live_host.live.get("waf_blocked") is True


def test_discover_no_retry_when_nothing_looks_blocked(monkeypatch):
    monkeypatch.setattr(pipeline.runners, "run_dnsx", lambda hosts, timeout, **k: {h: ["1.2.3.4"] for h in hosts})
    calls = []

    def fake_httpx(hosts, timeout, **k):
        calls.append(1)
        return {h: {"status_code": 200, "title": "Home"} for h in hosts}

    monkeypatch.setattr(pipeline.runners, "run_httpx", fake_httpx)
    discover("example.com", use_bruteforce=False, use_permutations=False)
    assert calls == [1]

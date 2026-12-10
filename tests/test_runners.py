"""Tests for surface.runners: subprocess output parsing, with subprocess.run mocked."""
from __future__ import annotations

import subprocess as sp

import pytest

from surface import runners


class _Result:
    def __init__(self, stdout=""):
        self.stdout = stdout
        self.stderr = ""


def test_run_assetfinder_missing_binary_raises(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: None)
    with pytest.raises(runners.ToolUnavailable):
        runners.run_assetfinder("example.com")


def test_run_assetfinder_parses_lines(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/assetfinder")
    monkeypatch.setattr(runners.subprocess, "run",
                        lambda *a, **k: _Result("sub1.example.com\nsub2.example.com\n\n"))
    assert runners.run_assetfinder("example.com") == {"sub1.example.com", "sub2.example.com"}


def test_run_subfinder_parses_lines(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/subfinder")
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: _Result("api.example.com\n"))
    assert runners.run_subfinder("example.com") == {"api.example.com"}


def test_run_assetfinder_timeout_returns_empty(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/assetfinder")

    def boom(*a, **k):
        raise sp.TimeoutExpired(cmd="assetfinder", timeout=1)

    monkeypatch.setattr(runners.subprocess, "run", boom)
    assert runners.run_assetfinder("example.com") == set()


def test_run_dnsx_parses_json_lines(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/dnsx")
    out = '{"host":"a.example.com","a":["1.2.3.4"]}\n{"host":"b.example.com","a":["5.6.7.8","5.6.7.9"]}\n'
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: _Result(out))
    resolved = runners.run_dnsx({"a.example.com", "b.example.com"})
    assert resolved == {"a.example.com": ["1.2.3.4"], "b.example.com": ["5.6.7.8", "5.6.7.9"]}


def test_run_dnsx_empty_hosts_short_circuits(monkeypatch):
    calls = []
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: calls.append(1))
    assert runners.run_dnsx(set()) == {}
    assert calls == []


def test_run_dnsx_skips_unresolved_and_malformed_lines(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/dnsx")
    out = '{"host":"a.example.com","a":[]}\nnot json\n{"host":"b.example.com","a":["1.1.1.1"]}\n'
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: _Result(out))
    resolved = runners.run_dnsx({"a.example.com", "b.example.com"})
    assert resolved == {"b.example.com": ["1.1.1.1"]}


def test_run_dnsx_merges_a_and_aaaa_by_default(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/dnsx")
    out = '{"host":"a.example.com","a":["1.2.3.4"],"aaaa":["2a00::1","2a00::2"]}\n'
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: _Result(out))
    resolved = runners.run_dnsx({"a.example.com"})
    assert resolved == {"a.example.com": ["1.2.3.4", "2a00::1", "2a00::2"]}


def test_run_dnsx_default_passes_aaaa_flag(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/dnsx")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    runners.run_dnsx({"a.example.com"})
    assert "-aaaa" in captured["cmd"]


def test_run_dnsx_aaaa_can_be_disabled(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/dnsx")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    runners.run_dnsx({"a.example.com"}, include_aaaa=False)
    assert "-aaaa" not in captured["cmd"]


def test_run_dnsx_cname_parses_list_field(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/dnsx")
    out = '{"host":"www.example.com","cname":["example.github.io."]}\n'
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: _Result(out))
    assert runners.run_dnsx_cname({"www.example.com"}) == {"www.example.com": "example.github.io"}


def test_run_dnsx_cname_empty_hosts_short_circuits(monkeypatch):
    calls = []
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: calls.append(1))
    assert runners.run_dnsx_cname(set()) == {}
    assert calls == []


def test_run_dnsx_cname_missing_binary_raises(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: None)
    with pytest.raises(runners.ToolUnavailable):
        runners.run_dnsx_cname({"a.example.com"})


def test_run_httpx_parses_json_lines_and_prefers_input_field(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/httpx")
    out = ('{"input":"a.example.com","host":"1.2.3.4:443","url":"https://a.example.com",'
          '"status_code":200,"title":"Home","webserver":"nginx","tech":["nginx","PHP"],'
          '"a":["1.2.3.4"],"tls":{"subject_an":["a.example.com","www.a.example.com"]}}\n')
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: _Result(out))
    live = runners.run_httpx({"a.example.com"})
    assert live == {"a.example.com": {"url": "https://a.example.com", "status_code": 200,
                                       "title": "Home", "webserver": "nginx", "tech": ["nginx", "PHP"],
                                       "ips": ["1.2.3.4"],
                                       "tls_sans": ["a.example.com", "www.a.example.com"],
                                       "body_preview": None, "cdn_name": None, "waf": False}}


def test_run_httpx_body_preview_flag_and_field(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/httpx")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result('{"input":"bucket.s3.amazonaws.com","body_preview":"NoSuchBucket..."}\n')

    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    live = runners.run_httpx({"bucket.s3.amazonaws.com"}, body_preview=300)
    assert "-body-preview" in captured["cmd"] and "300" in captured["cmd"]
    assert live["bucket.s3.amazonaws.com"]["body_preview"] == "NoSuchBucket..."


def test_run_httpx_body_preview_omitted_by_default(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/httpx")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    runners.run_httpx({"a.example.com"})
    assert "-body-preview" not in captured["cmd"]


def test_run_httpx_defaults_to_tls_grab(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/httpx")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    runners.run_httpx({"a.example.com"})
    assert "-tls-grab" in captured["cmd"]
    assert "-ports" not in captured["cmd"]


def test_run_httpx_always_requests_cdn_detection(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/httpx")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    runners.run_httpx({"a.example.com"})
    assert "-cdn" in captured["cmd"]


def test_run_httpx_captures_cdn_name_and_waf_flag(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/httpx")
    out = '{"input":"a.example.com","cdn_name":"cloudflare","cdn_type":"waf"}\n'
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: _Result(out))
    live = runners.run_httpx({"a.example.com"})
    assert live["a.example.com"]["cdn_name"] == "cloudflare"
    assert live["a.example.com"]["waf"] is True


def test_run_httpx_non_waf_cdn_sets_waf_false(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/httpx")
    out = '{"input":"a.example.com","cdn_name":"fastly","cdn_type":"cdn"}\n'
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: _Result(out))
    live = runners.run_httpx({"a.example.com"})
    assert live["a.example.com"]["cdn_name"] == "fastly"
    assert live["a.example.com"]["waf"] is False


def test_run_httpx_extra_ports_passed_through(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/httpx")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    runners.run_httpx({"a.example.com"}, extra_ports="8443,9443")
    assert "-ports" in captured["cmd"]
    ports_arg = captured["cmd"][captured["cmd"].index("-ports") + 1]
    # httpx's -ports REPLACES the default 80/443 rather than adding to them (verified live) —
    # the defaults must be spelled out explicitly so extra_ports only ever adds.
    assert ports_arg == "http:80,https:443,8443,9443"


def test_run_httpx_tls_grab_can_be_disabled(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/httpx")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    runners.run_httpx({"a.example.com"}, tls_grab=False)
    assert "-tls-grab" not in captured["cmd"]


def test_run_httpx_missing_binary_raises(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: None)
    with pytest.raises(runners.ToolUnavailable):
        runners.run_httpx({"a.example.com"})


def test_net_flags_builds_proxy_resolver_rate_limit():
    flags = runners._net_flags("http://127.0.0.1:8080", "1.1.1.1,8.8.8.8", 10)
    assert flags == ["-proxy", "http://127.0.0.1:8080", "-r", "1.1.1.1,8.8.8.8", "-rl", "10"]


def test_net_flags_custom_proxy_flag_name():
    flags = runners._net_flags("http://127.0.0.1:8080", None, None, proxy_flag="-http-proxy")
    assert flags == ["-http-proxy", "http://127.0.0.1:8080"]


def test_net_flags_empty_when_nothing_set():
    assert runners._net_flags(None, None, None) == []


def test_run_httpx_passes_through_proxy_resolvers_rate_limit(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/httpx")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    runners.run_httpx({"a.example.com"}, proxy="http://127.0.0.1:8080", resolvers="1.1.1.1", rate_limit=5)
    assert "-http-proxy" in captured["cmd"] and "http://127.0.0.1:8080" in captured["cmd"]
    assert "-r" in captured["cmd"] and "1.1.1.1" in captured["cmd"]
    assert "-rl" in captured["cmd"] and "5" in captured["cmd"]


def test_run_dnsx_passes_through_proxy_resolvers_rate_limit(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/dnsx")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    runners.run_dnsx({"a.example.com"}, proxy="socks5://127.0.0.1:9050", resolvers="9.9.9.9", rate_limit=20)
    assert "-proxy" in captured["cmd"] and "socks5://127.0.0.1:9050" in captured["cmd"]
    assert "-r" in captured["cmd"] and "9.9.9.9" in captured["cmd"]
    assert "-rl" in captured["cmd"] and "20" in captured["cmd"]


def test_run_subfinder_passes_through_proxy_resolvers_rate_limit(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/subfinder")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(runners.subprocess, "run", fake_run)
    runners.run_subfinder("example.com", proxy="http://127.0.0.1:8080")
    assert "-proxy" in captured["cmd"] and "http://127.0.0.1:8080" in captured["cmd"]

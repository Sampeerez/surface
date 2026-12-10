"""Tests for surface.portscan: naabu invocation and output parsing, all mocked."""
from __future__ import annotations

import pytest

from surface import portscan
from surface.runners import ToolUnavailable


class _Result:
    def __init__(self, stdout=""):
        self.stdout = stdout
        self.stderr = ""


def test_scan_empty_hosts_short_circuits(monkeypatch):
    calls = []
    monkeypatch.setattr(portscan.subprocess, "run", lambda *a, **k: calls.append(1))
    assert portscan.scan(set()) == {}
    assert calls == []


def test_scan_raises_when_naabu_missing(monkeypatch):
    monkeypatch.setattr(portscan.deps, "which", lambda b: None)
    with pytest.raises(ToolUnavailable):
        portscan.scan({"example.com"})


def test_scan_parses_json_lines_grouped_by_host(monkeypatch):
    monkeypatch.setattr(portscan.deps, "which", lambda b: "/usr/bin/naabu")
    out = ('{"host":"a.example.com","ip":"1.2.3.4","port":80}\n'
          '{"host":"a.example.com","ip":"1.2.3.4","port":443}\n'
          '{"host":"b.example.com","ip":"5.6.7.8","port":22}\n')
    monkeypatch.setattr(portscan.subprocess, "run", lambda *a, **k: _Result(out))
    result = portscan.scan({"a.example.com", "b.example.com"})
    assert result == {"a.example.com": [80, 443], "b.example.com": [22]}


def test_scan_uses_top_ports_preset(monkeypatch):
    monkeypatch.setattr(portscan.deps, "which", lambda b: "/usr/bin/naabu")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(portscan.subprocess, "run", fake_run)
    portscan.scan({"a.example.com"}, top_ports="full")
    assert "-top-ports" in captured["cmd"] and "full" in captured["cmd"]
    assert "-p" not in captured["cmd"]


def test_scan_uses_explicit_port_spec(monkeypatch):
    monkeypatch.setattr(portscan.deps, "which", lambda b: "/usr/bin/naabu")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(portscan.subprocess, "run", fake_run)
    portscan.scan({"a.example.com"}, top_ports="8000-9000")
    assert "-p" in captured["cmd"] and "8000-9000" in captured["cmd"]
    assert "-top-ports" not in captured["cmd"]


def test_scan_passes_through_rate_proxy_resolvers(monkeypatch):
    monkeypatch.setattr(portscan.deps, "which", lambda b: "/usr/bin/naabu")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(portscan.subprocess, "run", fake_run)
    portscan.scan({"a.example.com"}, rate=500, proxy="socks5://127.0.0.1:9050", resolvers="1.1.1.1")
    assert "-rate" in captured["cmd"] and "500" in captured["cmd"]
    assert "-proxy" in captured["cmd"] and "socks5://127.0.0.1:9050" in captured["cmd"]
    assert "-r" in captured["cmd"] and "1.1.1.1" in captured["cmd"]


def test_scan_timeout_returns_empty(monkeypatch):
    import subprocess as sp

    monkeypatch.setattr(portscan.deps, "which", lambda b: "/usr/bin/naabu")

    def boom(*a, **k):
        raise sp.TimeoutExpired(cmd="naabu", timeout=1)

    monkeypatch.setattr(portscan.subprocess, "run", boom)
    assert portscan.scan({"a.example.com"}) == {}


def test_scan_skips_malformed_lines(monkeypatch):
    monkeypatch.setattr(portscan.deps, "which", lambda b: "/usr/bin/naabu")
    out = 'not json\n{"host":"a.example.com","port":80}\n'
    monkeypatch.setattr(portscan.subprocess, "run", lambda *a, **k: _Result(out))
    assert portscan.scan({"a.example.com"}) == {"a.example.com": [80]}


def test_scan_sweeps_cdn_hosts_fully_by_default(monkeypatch):
    """Max coverage first: naabu's -exclude-cdn is opt-in, not the default."""
    monkeypatch.setattr(portscan.deps, "which", lambda b: "/usr/bin/naabu")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(portscan.subprocess, "run", fake_run)
    portscan.scan({"a.example.com"})
    assert "-exclude-cdn" not in captured["cmd"]


def test_scan_exclude_cdn_opt_in(monkeypatch):
    monkeypatch.setattr(portscan.deps, "which", lambda b: "/usr/bin/naabu")
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("")

    monkeypatch.setattr(portscan.subprocess, "run", fake_run)
    portscan.scan({"a.example.com"}, exclude_cdn=True)
    assert "-exclude-cdn" in captured["cmd"]

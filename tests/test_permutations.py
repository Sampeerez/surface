"""Tests for surface.permutations: dnstwist invocation and sibling-domain assembly."""
from __future__ import annotations

import json

import pytest

from surface import permutations
from surface.runners import ToolUnavailable


class _Result:
    def __init__(self, stdout=""):
        self.stdout = stdout
        self.stderr = ""


def test_generate_raises_when_dnstwist_missing(monkeypatch):
    monkeypatch.setattr(permutations.deps, "has_module", lambda m: False)
    with pytest.raises(ToolUnavailable):
        permutations._generate("example.com", None, 30, 10)


def test_generate_excludes_original_domain_row(monkeypatch):
    monkeypatch.setattr(permutations.deps, "has_module", lambda m: True)
    rows = [
        {"domain": "example.com", "fuzzer": "*original", "dns_a": ["1.1.1.1"]},
        {"domain": "example.net", "fuzzer": "tld-swap", "dns_a": ["2.2.2.2"]},
    ]
    monkeypatch.setattr(permutations.subprocess, "run",
                        lambda cmd, **k: _Result(json.dumps(rows)))
    out = permutations._generate("example.com", None, 30, 10)
    assert out == [{"domain": "example.net", "fuzzer": "tld-swap", "dns_a": ["2.2.2.2"]}]


def test_generate_passes_tld_file_flag(monkeypatch):
    monkeypatch.setattr(permutations.deps, "has_module", lambda m: True)
    captured = {}

    def fake_run(cmd, **k):
        captured["cmd"] = cmd
        return _Result("[]")

    monkeypatch.setattr(permutations.subprocess, "run", fake_run)
    permutations._generate("example.com", "/path/to/tlds.txt", 30, 10)
    assert "--tld" in captured["cmd"]
    assert "/path/to/tlds.txt" in captured["cmd"]


def test_generate_malformed_json_returns_empty(monkeypatch):
    monkeypatch.setattr(permutations.deps, "has_module", lambda m: True)
    monkeypatch.setattr(permutations.subprocess, "run", lambda cmd, **k: _Result("not json"))
    assert permutations._generate("example.com", None, 30, 10) == []


def test_discover_builds_sibling_domains_with_live_probe(monkeypatch):
    rows = [{"domain": "example.net", "fuzzer": "tld-swap", "dns_a": ["2.2.2.2"]}]
    monkeypatch.setattr(permutations, "_generate", lambda domain, tld_file, timeout, threads: rows)
    monkeypatch.setattr(permutations.runners, "run_httpx",
                        lambda hosts, timeout: {"example.net": {"url": "https://example.net",
                                                                 "status_code": 200}})
    siblings = permutations.discover("example.com")
    assert len(siblings) == 1
    s = siblings[0]
    assert s.domain == "example.net"
    assert s.fuzzer == "tld-swap"
    assert s.ips == ["2.2.2.2"]
    assert s.live == {"url": "https://example.net", "status_code": 200}


def test_discover_no_registered_rows_skips_httpx(monkeypatch):
    monkeypatch.setattr(permutations, "_generate", lambda domain, tld_file, timeout, threads: [])
    calls = []
    monkeypatch.setattr(permutations.runners, "run_httpx", lambda *a, **k: calls.append(1))
    assert permutations.discover("example.com") == []
    assert calls == []

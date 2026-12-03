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


def test_run_httpx_parses_json_lines_and_prefers_input_field(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: "/usr/bin/httpx")
    out = ('{"input":"a.example.com","host":"1.2.3.4:443","url":"https://a.example.com",'
          '"status_code":200,"title":"Home","webserver":"nginx","tech":["nginx","PHP"]}\n')
    monkeypatch.setattr(runners.subprocess, "run", lambda *a, **k: _Result(out))
    live = runners.run_httpx({"a.example.com"})
    assert live == {"a.example.com": {"url": "https://a.example.com", "status_code": 200,
                                       "title": "Home", "webserver": "nginx", "tech": ["nginx", "PHP"]}}


def test_run_httpx_missing_binary_raises(monkeypatch):
    monkeypatch.setattr(runners.deps, "which", lambda b: None)
    with pytest.raises(runners.ToolUnavailable):
        runners.run_httpx({"a.example.com"})

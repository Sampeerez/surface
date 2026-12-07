"""Tests for surface.screenshots: gowitness invocation and JSONL result parsing, all mocked."""
from __future__ import annotations

import json

import pytest

from surface import screenshots
from surface.runners import ToolUnavailable


def test_capture_empty_urls_short_circuits(monkeypatch):
    calls = []
    monkeypatch.setattr(screenshots.subprocess, "run", lambda *a, **k: calls.append(1))
    assert screenshots.capture(set(), "/tmp/out") == {}
    assert calls == []


def test_capture_raises_when_gowitness_missing(monkeypatch):
    monkeypatch.setattr(screenshots.deps, "which", lambda b: None)
    with pytest.raises(ToolUnavailable):
        screenshots.capture({"https://example.com"}, "/tmp/out")


def test_capture_parses_jsonl_into_url_to_path_mapping(tmp_path, monkeypatch):
    monkeypatch.setattr(screenshots.deps, "which", lambda b: "/usr/bin/gowitness")
    out_dir = tmp_path / "shots"

    def fake_run(cmd, **k):
        jsonl_path = cmd[cmd.index("--write-jsonl-file") + 1]
        with open(jsonl_path, "w") as f:
            f.write(json.dumps({"url": "https://a.example.com:443", "file_name": "a.jpeg"}) + "\n")
            f.write(json.dumps({"url": "https://b.example.com:443", "file_name": "b.jpeg"}) + "\n")

    monkeypatch.setattr(screenshots.subprocess, "run", fake_run)
    mapping = screenshots.capture({"https://a.example.com", "https://b.example.com"}, str(out_dir))
    assert mapping == {
        "https://a.example.com:443": str(out_dir / "a.jpeg"),
        "https://b.example.com:443": str(out_dir / "b.jpeg"),
    }


def test_capture_timeout_returns_empty_without_crashing(tmp_path, monkeypatch):
    import subprocess as sp

    monkeypatch.setattr(screenshots.deps, "which", lambda b: "/usr/bin/gowitness")

    def boom(cmd, **k):
        raise sp.TimeoutExpired(cmd="gowitness", timeout=1)

    monkeypatch.setattr(screenshots.subprocess, "run", boom)
    assert screenshots.capture({"https://example.com"}, str(tmp_path / "shots")) == {}


def test_capture_skips_malformed_jsonl_lines(tmp_path, monkeypatch):
    monkeypatch.setattr(screenshots.deps, "which", lambda b: "/usr/bin/gowitness")
    out_dir = tmp_path / "shots"

    def fake_run(cmd, **k):
        jsonl_path = cmd[cmd.index("--write-jsonl-file") + 1]
        with open(jsonl_path, "w") as f:
            f.write("not json\n")
            f.write(json.dumps({"url": "https://a.example.com", "file_name": "a.jpeg"}) + "\n")

    monkeypatch.setattr(screenshots.subprocess, "run", fake_run)
    mapping = screenshots.capture({"https://a.example.com"}, str(out_dir))
    assert mapping == {"https://a.example.com": str(out_dir / "a.jpeg")}

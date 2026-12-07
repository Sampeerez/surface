"""Tests for surface.cli: argument parsing, profiles/config layering, multi-target, diff."""
from __future__ import annotations

import json

import pytest

from surface import cli
from surface.pipeline import DiscoveryResult, HostRecord


def _fake_result(target="example.com", hosts=None):
    return DiscoveryResult(target=target, domain=target, elapsed=0.1, hosts=hosts or [])


@pytest.fixture(autouse=True)
def _no_autoinstall_by_default(monkeypatch):
    # Every test passes --no-autoinstall explicitly where it matters; this just keeps a stray
    # missing flag from trying to shell out to brew/go during the test suite.
    monkeypatch.setattr(cli, "_prepare_dependencies", lambda: None)


def test_build_parser_requires_target_or_targets_file():
    parser = cli.build_parser()
    args = parser.parse_args([])
    assert args.target is None and args.targets_file is None


def test_load_targets_single_target():
    parser = cli.build_parser()
    args = parser.parse_args(["example.com"])
    assert cli._load_targets(args) == ["example.com"]


def test_load_targets_from_file(tmp_path):
    p = tmp_path / "targets.txt"
    p.write_text("# comment\nexample.com\n\nexample.org\n")
    parser = cli.build_parser()
    args = parser.parse_args(["--targets-file", str(p)])
    assert cli._load_targets(args) == ["example.com", "example.org"]


def test_main_errors_without_target_or_targets_file(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--no-autoinstall"])
    assert "target" in capsys.readouterr().err.lower()


def test_main_runs_single_target(monkeypatch, capsys):
    monkeypatch.setattr(cli, "discover", lambda target, **k: _fake_result(target))
    rc = cli.main(["example.com", "--no-autoinstall"])
    assert rc == 0
    assert "example.com" in capsys.readouterr().out


def test_main_runs_multiple_targets_from_file(monkeypatch, tmp_path, capsys):
    calls = []
    monkeypatch.setattr(cli, "discover", lambda target, **k: calls.append(target) or _fake_result(target))
    p = tmp_path / "targets.txt"
    p.write_text("example.com\nexample.org\n")
    rc = cli.main(["--targets-file", str(p), "--no-autoinstall"])
    assert rc == 0
    assert calls == ["example.com", "example.org"]


def test_main_writes_combined_json_array_for_multiple_targets(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "discover", lambda target, **k: _fake_result(target))
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("example.com\nexample.org\n")
    out = tmp_path / "out.json"
    cli.main(["--targets-file", str(targets_file), "--json-out", str(out), "--no-autoinstall"])
    data = json.loads(out.read_text())
    assert isinstance(data, list) and len(data) == 2
    assert {d["target"] for d in data} == {"example.com", "example.org"}


def test_main_writes_single_json_object_for_one_target(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "discover", lambda target, **k: _fake_result(target))
    out = tmp_path / "out.json"
    cli.main(["example.com", "--json-out", str(out), "--no-autoinstall"])
    data = json.loads(out.read_text())
    assert isinstance(data, dict) and data["target"] == "example.com"


def test_main_diff_rejected_with_targets_file(tmp_path, capsys):
    p = tmp_path / "targets.txt"
    p.write_text("example.com\nexample.org\n")
    with pytest.raises(SystemExit):
        cli.main(["--targets-file", str(p), "--diff", "prev.json", "--no-autoinstall"])
    assert "single target" in capsys.readouterr().err.lower()


def test_main_diff_prints_comparison(monkeypatch, tmp_path, capsys):
    prev = tmp_path / "prev.json"
    prev.write_text(json.dumps({"hosts": [{"host": "old.example.com", "live": None}]}))
    new_result = _fake_result(hosts=[HostRecord(host="new.example.com", live={"status_code": 200})])
    monkeypatch.setattr(cli, "discover", lambda target, **k: new_result)
    cli.main(["example.com", "--diff", str(prev), "--no-autoinstall"])
    out = capsys.readouterr().out
    assert "diff since last scan" in out.lower()
    assert "new.example.com" in out


def test_main_applies_profile_end_to_end(monkeypatch):
    captured = {}

    def fake_discover(target, **k):
        captured.update(k)
        return _fake_result(target)

    monkeypatch.setattr(cli, "discover", fake_discover)
    cli.main(["example.com", "--profile", "quick", "--no-autoinstall"])
    assert captured["use_bruteforce"] is False
    assert captured["wordlist_size"] == "small"


def test_main_config_file_applies_settings(monkeypatch, tmp_path):
    import surface.deps as deps_mod
    if not deps_mod.has_module("yaml"):
        pytest.skip("PyYAML not installed in this environment")
    captured = {}

    def fake_discover(target, **k):
        captured.update(k)
        return _fake_result(target)

    monkeypatch.setattr(cli, "discover", fake_discover)
    cfg = tmp_path / "surface.yaml"
    cfg.write_text("no_takeover: true\nrate_limit: 7\n")
    cli.main(["example.com", "--config", str(cfg), "--no-autoinstall"])
    assert captured["use_takeover"] is False
    assert captured["rate_limit"] == 7


def test_main_explicit_flag_wins_over_profile(monkeypatch):
    captured = {}

    def fake_discover(target, **k):
        captured.update(k)
        return _fake_result(target)

    monkeypatch.setattr(cli, "discover", fake_discover)
    # quick profile disables bruteforce, but a later --no-bruteforce-less run with the
    # opposite explicit intent must still win over the profile default.
    cli.main(["example.com", "--profile", "quick", "--wordlist-size", "large", "--no-autoinstall"])
    assert captured["wordlist_size"] == "large"


def test_main_writes_html_report(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "discover",
                        lambda target, **k: _fake_result(target, hosts=[
                            HostRecord(host="a.example.com", live={"status_code": 200}, ips=["1.1.1.1"])]))
    out = tmp_path / "report.html"
    cli.main(["example.com", "--html-out", str(out), "--no-autoinstall"])
    content = out.read_text()
    assert content.startswith("<!doctype html>")
    assert "a.example.com" in content


def test_main_html_out_rejected_with_targets_file(tmp_path, capsys):
    p = tmp_path / "targets.txt"
    p.write_text("example.com\nexample.org\n")
    with pytest.raises(SystemExit):
        cli.main(["--targets-file", str(p), "--html-out", "out.html", "--no-autoinstall"])
    assert "single target" in capsys.readouterr().err.lower()

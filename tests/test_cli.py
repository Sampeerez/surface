"""Tests for surface.cli: argument parsing, profiles/config layering, multi-target, diff."""
from __future__ import annotations

import json

import pytest

from surface import cli
from surface.cli import _prepare_dependencies as _real_prepare_dependencies
from surface.pipeline import DiscoveryResult, HostRecord


def _fake_result(target="example.com", hosts=None):
    return DiscoveryResult(target=target, domain=target, elapsed=0.1, hosts=hosts or [])


@pytest.fixture(autouse=True)
def _no_autoinstall_by_default(monkeypatch):
    # Every test passes --no-autoinstall explicitly where it matters; this just keeps a stray
    # missing flag from trying to shell out to brew/go during the test suite.
    monkeypatch.setattr(cli, "_prepare_dependencies", lambda args: None)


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


def test_main_screenshots_and_full_port_scan_off_by_default(monkeypatch):
    captured = {}

    def fake_discover(target, **k):
        captured.update(k)
        return _fake_result(target)

    monkeypatch.setattr(cli, "discover", fake_discover)
    cli.main(["example.com", "--no-autoinstall"])
    assert captured["use_screenshots"] is False
    assert captured["use_full_port_scan"] is False


def test_main_screenshots_and_full_port_scan_flags_flow_through(monkeypatch):
    captured = {}

    def fake_discover(target, **k):
        captured.update(k)
        return _fake_result(target)

    monkeypatch.setattr(cli, "discover", fake_discover)
    cli.main(["example.com", "--screenshots", "--screenshots-out", "/tmp/shots",
             "--full-port-scan", "--full-port-scan-ports", "full", "--full-port-scan-rate", "500",
             "--no-autoinstall"])
    assert captured["use_screenshots"] is True
    assert captured["screenshots_out_dir"] == "/tmp/shots"
    assert captured["use_full_port_scan"] is True
    assert captured["full_port_scan_spec"] == "full"
    assert captured["full_port_scan_rate"] == 500


def test_prepare_dependencies_only_installs_optional_tools_when_flag_set(monkeypatch):
    install_calls = []
    # gowitness/naabu report as missing, so the only thing that can prevent an install attempt
    # is the "was its flag even passed" guard being tested here.
    monkeypatch.setattr(cli.deps, "which",
                        lambda b: None if b in ("gowitness", "naabu") else "/usr/bin/x")
    monkeypatch.setattr(cli.deps, "ensure_tool", lambda name, **k: install_calls.append(name) or (True, ""))
    monkeypatch.setattr(cli.deps, "has_module", lambda m: True)  # python packages already present
    parser = cli.build_parser()
    args = parser.parse_args(["example.com"])  # neither --screenshots nor --full-port-scan
    _real_prepare_dependencies(args)
    assert "gowitness" not in install_calls
    assert "naabu" not in install_calls


def test_prepare_dependencies_installs_gowitness_when_screenshots_flag_set(monkeypatch):
    install_calls = []
    monkeypatch.setattr(cli.deps, "which",
                        lambda b: None if b in ("gowitness", "naabu") else "/usr/bin/x")
    monkeypatch.setattr(cli.deps, "ensure_tool", lambda name, **k: install_calls.append(name) or (True, ""))
    monkeypatch.setattr(cli.deps, "has_module", lambda m: True)
    parser = cli.build_parser()
    args = parser.parse_args(["example.com", "--screenshots"])
    _real_prepare_dependencies(args)
    assert "gowitness" in install_calls
    assert "naabu" not in install_calls


def test_main_scan_secrets_runs_once_per_target_with_targets_file(monkeypatch, tmp_path):
    p = tmp_path / "targets.txt"
    p.write_text("example.com\nexample.org\n")
    monkeypatch.setattr(cli, "discover", lambda target, **k: _fake_result(target))
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/local/bin/exhume")
    calls = []

    def fake_run(cmd):
        calls.append(cmd)
        with open(cmd[1], encoding="utf-8") as f:
            return json.load(f)

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    cli.main(["--targets-file", str(p), "--scan-secrets", "--no-autoinstall"])
    assert len(calls) == 2


def test_main_scan_secrets_with_targets_file_ignores_combined_json_out(monkeypatch, tmp_path):
    """The combined --json-out is a JSON array across every target, not a shape exhume's
    surface-report detection understands — a batch run must always hand exhume its own
    single-target temp report instead of pointing it at that combined file."""
    p = tmp_path / "targets.txt"
    p.write_text("example.com\nexample.org\n")
    monkeypatch.setattr(cli, "discover", lambda target, **k: _fake_result(target))
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/local/bin/exhume")
    out = tmp_path / "all.json"
    calls = []
    monkeypatch.setattr(cli.subprocess, "run", lambda cmd: calls.append(cmd))
    cli.main(["--targets-file", str(p), "--json-out", str(out), "--scan-secrets", "--no-autoinstall"])
    assert len(calls) == 2
    assert all(cmd[1] != str(out) for cmd in calls)


def test_main_scan_secrets_hints_when_exhume_missing(monkeypatch, capsys):
    monkeypatch.setattr(cli, "discover", lambda target, **k: _fake_result(target))
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    cli.main(["example.com", "--scan-secrets", "--no-autoinstall"])
    err = capsys.readouterr().err
    assert "exhume not found" in err
    assert "github.com/Sampeerez/exhume" in err


def test_main_scan_secrets_invokes_exhume_on_json_out(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "discover", lambda target, **k: _fake_result(target))
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/local/bin/exhume")
    calls = []
    monkeypatch.setattr(cli.subprocess, "run", lambda cmd: calls.append(cmd))
    out = tmp_path / "report.json"
    cli.main(["example.com", "--json-out", str(out), "--scan-secrets", "--no-autoinstall"])
    assert calls == [["/usr/local/bin/exhume", str(out)]]


def test_main_scan_secrets_writes_its_own_temp_report_without_json_out(monkeypatch):
    import os

    monkeypatch.setattr(cli, "discover", lambda target, **k: _fake_result(target))
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/local/bin/exhume")
    calls = []

    def fake_run(cmd):
        calls.append(cmd)
        with open(cmd[1], encoding="utf-8") as f:
            assert json.load(f)["target"] == "example.com"

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    cli.main(["example.com", "--scan-secrets", "--no-autoinstall"])
    assert len(calls) == 1
    assert not os.path.exists(calls[0][1])  # cleaned up after use


def test_main_watch_rejected_with_targets_file(tmp_path, capsys):
    p = tmp_path / "targets.txt"
    p.write_text("example.com\nexample.org\n")
    with pytest.raises(SystemExit):
        cli.main(["--targets-file", str(p), "--watch", "10", "--no-autoinstall"])
    assert "--watch" in capsys.readouterr().err


def test_main_watch_first_cycle_prints_report_then_diffs_on_later_cycles(monkeypatch, capsys):
    calls = []

    def fake_discover(target, **k):
        calls.append(target)
        hosts = [HostRecord(host="a.example.com", sources=["x"], ips=["1.2.3.4"])] if len(calls) > 1 else []
        return _fake_result(target, hosts=hosts)

    monkeypatch.setattr(cli, "discover", fake_discover)
    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) >= 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    rc = cli.main(["example.com", "--watch", "5", "--no-autoinstall"])
    assert rc == 0
    out = capsys.readouterr()
    assert out.err.count("watch cycle") == 2
    assert "Stopped watching after 2 cycle(s)" in out.err
    assert "+ 1 new host(s)" in out.out  # second cycle's diff vs the first (empty) cycle
    assert sleeps == [5, 5]


def test_main_watch_rewrites_json_and_html_each_cycle(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "discover", lambda target, **k: _fake_result(target))
    calls = {"json": 0, "html": 0}
    monkeypatch.setattr(cli, "write_json", lambda result, path: calls.__setitem__("json", calls["json"] + 1))
    monkeypatch.setattr(cli, "write_html", lambda result, path: calls.__setitem__("html", calls["html"] + 1))

    def fake_sleep(seconds):
        if calls["json"] >= 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    out_json, out_html = tmp_path / "r.json", tmp_path / "r.html"
    cli.main(["example.com", "--watch", "1", "--json-out", str(out_json), "--html-out", str(out_html),
             "--no-autoinstall"])
    assert calls == {"json": 2, "html": 2}


def test_main_watch_with_scan_secrets_chains_every_cycle(monkeypatch):
    monkeypatch.setattr(cli, "discover", lambda target, **k: _fake_result(target))
    chain_calls = []
    monkeypatch.setattr(cli, "_chain_into_exhume", lambda result, json_out: chain_calls.append(1))

    def fake_sleep(seconds):
        if len(chain_calls) >= 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    cli.main(["example.com", "--watch", "1", "--scan-secrets", "--no-autoinstall"])
    assert len(chain_calls) == 2


def test_main_watch_seeds_first_cycle_from_diff_baseline(monkeypatch, tmp_path):
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"hosts": [], "takeover_findings": [], "origin_candidates": []}))
    monkeypatch.setattr(cli, "discover", lambda target, **k: _fake_result(
        target, hosts=[HostRecord(host="new.example.com", sources=["x"], ips=["1.2.3.4"])]))

    def fake_sleep(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    rc = cli.main(["example.com", "--watch", "1", "--diff", str(baseline), "--no-autoinstall"])
    assert rc == 0


def _power_args(**overrides):
    import argparse
    base = dict(targets_file=None, no_prompt=False,
                screenshots=False, full_port_scan=False, scan_secrets=False)
    base.update(overrides)
    return argparse.Namespace(**base)


def test_interactive_power_prompt_skipped_when_not_a_tty(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    args = _power_args()
    cli._interactive_power_prompt(args, ["example.com"])
    assert args.screenshots is False and args.full_port_scan is False and args.scan_secrets is False


def test_interactive_power_prompt_skipped_with_targets_file(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("should not prompt"))
    args = _power_args(targets_file="targets.txt")
    cli._interactive_power_prompt(args, ["--targets-file", "targets.txt"])


def test_interactive_power_prompt_skipped_with_no_prompt_flag(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("should not prompt"))
    args = _power_args(no_prompt=True)
    cli._interactive_power_prompt(args, ["example.com", "--no-prompt"])


def test_interactive_power_prompt_skipped_when_opt_in_flag_already_given(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("should not prompt"))
    args = _power_args(screenshots=True)
    cli._interactive_power_prompt(args, ["example.com", "--screenshots"])


def test_interactive_power_prompt_choice_2_enables_max_flags(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: "2")
    args = _power_args()
    cli._interactive_power_prompt(args, ["example.com"])
    assert args.screenshots is True and args.full_port_scan is True and args.scan_secrets is True


def test_interactive_power_prompt_default_enter_keeps_standard(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: "")
    args = _power_args()
    cli._interactive_power_prompt(args, ["example.com"])
    assert args.screenshots is False and args.full_port_scan is False and args.scan_secrets is False


def test_find_repo_root_locates_git_dir(tmp_path):
    (tmp_path / ".git").mkdir()
    nested = tmp_path / "pkg" / "sub"
    nested.mkdir(parents=True)
    assert cli._find_repo_root(str(nested / "cli.py")) == str(tmp_path)


def test_find_repo_root_returns_none_without_a_git_dir(tmp_path):
    nested = tmp_path / "pkg" / "sub"
    nested.mkdir(parents=True)
    assert cli._find_repo_root(str(nested / "cli.py")) is None


def test_check_for_updates_skipped_with_no_prompt(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: pytest.fail("should not look"))
    cli._check_for_updates(no_prompt=True)


def test_check_for_updates_skipped_when_not_a_tty(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: pytest.fail("should not look"))
    cli._check_for_updates(no_prompt=False)


def test_check_for_updates_skipped_without_a_git_root(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: None)
    monkeypatch.setattr(cli.subprocess, "run", lambda *a, **k: pytest.fail("should not run git"))
    cli._check_for_updates(no_prompt=False)


def test_check_for_updates_offers_pull_when_commits_differ(monkeypatch, tmp_path):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: str(tmp_path))

    pulled = []

    def fake_run(cmd, **kwargs):
        if cmd[3] == "ls-remote":
            return type("R", (), {"stdout": "deadbeef\tHEAD\n"})()
        if cmd[3] == "rev-parse":
            return type("R", (), {"stdout": "cafef00d\n"})()
        pulled.append(cmd)
        return type("R", (), {"stdout": ""})()

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    monkeypatch.setattr("builtins.input", lambda *a: "y")
    cli._check_for_updates(no_prompt=False)
    assert pulled and pulled[0][-2:] == ["pull", "--ff-only"]


def test_check_for_updates_skips_pull_when_commits_match(monkeypatch, tmp_path):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: str(tmp_path))

    def fake_run(cmd, **kwargs):
        if cmd[3] == "ls-remote":
            return type("R", (), {"stdout": "cafef00d\tHEAD\n"})()
        return type("R", (), {"stdout": "cafef00d\n"})()

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    monkeypatch.setattr("builtins.input", lambda *a: pytest.fail("should not prompt"))
    cli._check_for_updates(no_prompt=False)


def test_main_update_pulls_and_exits_without_scanning(monkeypatch, tmp_path):
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: str(tmp_path))
    calls = []
    monkeypatch.setattr(cli.subprocess, "run", lambda cmd, **k: calls.append(cmd) or type(
        "R", (), {"returncode": 0})())
    monkeypatch.setattr(cli, "discover", lambda *a, **k: pytest.fail("should not scan"))
    rc = cli.main(["--update"])
    assert rc == 0
    assert calls and calls[0][-2:] == ["pull", "--ff-only"]


def test_main_update_without_a_git_root_errors(monkeypatch, capsys):
    monkeypatch.setattr(cli, "_find_repo_root", lambda f: None)
    rc = cli.main(["--update"])
    assert rc == 1
    assert "pipx install --force" in capsys.readouterr().err


def test_spinner_starts_and_stops_cleanly():
    spinner = cli._Spinner("doing a thing")
    spinner.start()
    spinner.stop()  # should not hang or raise even if stopped almost immediately


def test_run_one_prints_plain_progress_when_not_a_tty(monkeypatch, capsys):
    monkeypatch.setattr(cli.sys.stderr, "isatty", lambda: False)
    captured = {}

    def fake_discover(target, **k):
        captured["on_progress"] = k["on_progress"]
        k["on_progress"]("a stage happened")
        return _fake_result(target)

    monkeypatch.setattr(cli, "discover", fake_discover)
    cli._run_one("example.com", _args_with_defaults())
    assert "-> a stage happened" in capsys.readouterr().err


def test_run_one_uses_spinner_when_a_tty(monkeypatch):
    monkeypatch.setattr(cli.sys.stderr, "isatty", lambda: True)
    started = []
    stopped = []
    real_init = cli._Spinner.__init__

    def tracking_init(self, label):
        real_init(self, label)
        started.append(label)

    monkeypatch.setattr(cli._Spinner, "__init__", tracking_init)
    monkeypatch.setattr(cli._Spinner, "start", lambda self: None)  # don't actually spawn a thread
    monkeypatch.setattr(cli._Spinner, "stop", lambda self: stopped.append(self.label))

    def fake_discover(target, **k):
        k["on_progress"]("stage one")
        k["on_progress"]("stage two")
        return _fake_result(target)

    monkeypatch.setattr(cli, "discover", fake_discover)
    cli._run_one("example.com", _args_with_defaults())
    assert started == ["stage one", "stage two"]
    assert stopped == ["stage one", "stage two"]  # each stage's spinner stopped before the next


def _args_with_defaults():
    parser = cli.build_parser()
    return parser.parse_args(["example.com"])


def test_fit_to_terminal_truncates_lines_longer_than_the_terminal(monkeypatch):
    monkeypatch.setattr(cli.shutil, "get_terminal_size",
                        lambda fallback=(80, 24): type("S", (), {"columns": 20, "lines": 24})())
    out = cli._fit_to_terminal("-> a very long stage description that would otherwise wrap")
    assert len(out) == 20
    assert out.endswith("…")


def test_fit_to_terminal_leaves_short_lines_untouched(monkeypatch):
    monkeypatch.setattr(cli.shutil, "get_terminal_size",
                        lambda fallback=(80, 24): type("S", (), {"columns": 80, "lines": 24})())
    assert cli._fit_to_terminal("-> short stage") == "-> short stage"

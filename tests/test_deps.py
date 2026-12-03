"""Tests for surface.deps: brew/go install strategies, all external effects mocked."""
from __future__ import annotations

from surface import deps


def test_which_finds_on_path(monkeypatch):
    monkeypatch.setattr(deps.shutil, "which", lambda b: "/usr/local/bin/" + b if b == "foo" else None)
    assert deps.which("foo") == "/usr/local/bin/foo"


def test_which_falls_back_to_go_bin_dir(monkeypatch, tmp_path):
    gobin = tmp_path / "go" / "bin"
    gobin.mkdir(parents=True)
    binary = gobin / "assetfinder"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)
    deps.go_bin_dir.cache_clear()
    monkeypatch.setattr(deps.shutil, "which", lambda b: None)
    monkeypatch.setenv("GOBIN", str(gobin))
    assert deps.which("assetfinder") == str(binary)
    deps.go_bin_dir.cache_clear()


def test_which_missing_everywhere_returns_none(monkeypatch, tmp_path):
    deps.go_bin_dir.cache_clear()
    monkeypatch.setattr(deps.shutil, "which", lambda b: None)
    monkeypatch.setenv("GOBIN", str(tmp_path / "nope"))
    assert deps.which("nothingatall") is None
    deps.go_bin_dir.cache_clear()


def test_install_via_brew_skips_when_already_present(monkeypatch):
    monkeypatch.setattr(deps, "which", lambda b: "/usr/bin/" + b)
    calls = []
    monkeypatch.setattr(deps.subprocess, "run", lambda *a, **k: calls.append(a))
    assert deps.install_via_brew("formula", "binary") is True
    assert calls == []


def test_install_via_brew_runs_brew_install_then_rechecks(monkeypatch):
    present = {"val": False}
    monkeypatch.setattr(deps, "which", lambda b: ("/usr/bin/" + b) if present["val"] else None)
    monkeypatch.setattr(deps.shutil, "which", lambda b: "/opt/homebrew/bin/brew" if b == "brew" else None)

    def fake_run(cmd, **kwargs):
        assert cmd == ["brew", "install", "tap/formula"]
        present["val"] = True

    monkeypatch.setattr(deps.subprocess, "run", fake_run)
    assert deps.install_via_brew("tap/formula", "binary") is True


def test_install_via_brew_false_without_brew(monkeypatch):
    monkeypatch.setattr(deps, "which", lambda b: None)
    monkeypatch.setattr(deps.shutil, "which", lambda b: None)
    assert deps.install_via_brew("formula", "binary") is False


def test_install_via_brew_false_on_subprocess_error(monkeypatch):
    monkeypatch.setattr(deps, "which", lambda b: None)
    monkeypatch.setattr(deps.shutil, "which", lambda b: "/opt/homebrew/bin/brew")

    def boom(*a, **k):
        raise OSError("no network")

    monkeypatch.setattr(deps.subprocess, "run", boom)
    assert deps.install_via_brew("formula", "binary") is False


def test_ensure_go_skips_when_present(monkeypatch):
    monkeypatch.setattr(deps.shutil, "which", lambda b: "/usr/bin/go" if b == "go" else None)
    assert deps.ensure_go() is True


def test_ensure_go_installs_via_brew(monkeypatch):
    state = {"go": False}
    monkeypatch.setattr(deps.shutil, "which",
                        lambda b: ("/usr/bin/go" if state["go"] else None) if b == "go"
                        else ("/opt/homebrew/bin/brew" if b == "brew" else None))

    def fake_run(cmd, **kwargs):
        assert cmd == ["brew", "install", "go"]
        state["go"] = True

    monkeypatch.setattr(deps.subprocess, "run", fake_run)
    assert deps.ensure_go() is True


def test_install_via_go_requires_go_toolchain(monkeypatch):
    monkeypatch.setattr(deps, "which", lambda b: None)
    monkeypatch.setattr(deps, "ensure_go", lambda timeout=240: False)
    assert deps.install_via_go("module@latest", "binary") is False


def test_ensure_tool_skips_install_when_already_present(monkeypatch):
    monkeypatch.setattr(deps, "which", lambda b: "/usr/bin/" + b)
    calls = []
    monkeypatch.setattr(deps.subprocess, "run", lambda *a, **k: calls.append(a))
    ok, hint = deps.ensure_tool("dnsx")
    assert ok is True and calls == []


def test_ensure_tool_installs_missing_go_strategy_tool(monkeypatch):
    state = {"present": False}
    monkeypatch.setattr(deps, "which", lambda b: ("/x/" + b) if state["present"] else None)
    monkeypatch.setattr(deps, "ensure_go", lambda timeout=240: True)

    def fake_run(cmd, **k):
        assert cmd[:2] == ["go", "install"]
        state["present"] = True

    monkeypatch.setattr(deps.subprocess, "run", fake_run)
    ok, hint = deps.ensure_tool("assetfinder")
    assert ok is True
    assert "assetfinder" in hint


def test_ensure_tool_known_names_match_table():
    for name in ("assetfinder", "subfinder", "dnsx", "httpx"):
        assert name in deps.TOOLS
        spec, binary, strategy, hint = deps.TOOLS[name]
        assert strategy in ("brew", "go")
        assert binary and hint


def test_has_module_true_for_stdlib_module():
    assert deps.has_module("json") is True


def test_has_module_false_for_nonexistent_module():
    assert deps.has_module("definitely_not_a_real_module_xyz") is False


def test_ensure_python_package_skips_install_when_already_importable(monkeypatch):
    monkeypatch.setattr(deps, "has_module", lambda m: True)
    calls = []
    monkeypatch.setattr(deps.subprocess, "run", lambda *a, **k: calls.append(a))
    assert deps.ensure_python_package("dnstwist") is True
    assert calls == []


def test_ensure_python_package_installs_with_pip_name(monkeypatch):
    state = {"installed": False}
    monkeypatch.setattr(deps, "has_module", lambda m: state["installed"])

    def fake_run(cmd, **k):
        assert cmd[-2:] == ["pip", "install"][-2:] or "pip" in cmd
        assert cmd[-1] == "dnspython"
        state["installed"] = True

    monkeypatch.setattr(deps.subprocess, "run", fake_run)
    assert deps.ensure_python_package("dns", pip_name="dnspython") is True


def test_ensure_python_package_false_on_install_failure(monkeypatch):
    monkeypatch.setattr(deps, "has_module", lambda m: False)

    def boom(*a, **k):
        raise OSError("no network")

    monkeypatch.setattr(deps.subprocess, "run", boom)
    assert deps.ensure_python_package("dnstwist") is False

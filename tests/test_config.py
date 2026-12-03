"""Tests for surface.config: built-in profiles and YAML config loading."""
from __future__ import annotations

from surface import config


def test_quick_profile_disables_slow_stages():
    p = config.PROFILES["quick"]
    assert p["no_bruteforce"] is True
    assert p["no_zonetransfer"] is True
    assert p["wordlist_size"] == "small"


def test_full_profile_is_empty_keeps_builtin_defaults():
    assert config.PROFILES["full"] == {}


def test_stealth_profile_sets_low_rate_limit():
    p = config.PROFILES["stealth"]
    assert p["rate_limit"] <= 10
    assert p["no_bruteforce"] is True


def test_load_config_file_parses_yaml(tmp_path):
    import surface.deps as deps_mod
    if not deps_mod.has_module("yaml"):
        import pytest
        pytest.skip("PyYAML not installed in this environment")
    p = tmp_path / "surface.yaml"
    p.write_text("no_bruteforce: true\nwordlist_size: medium\nrate_limit: 15\n")
    settings = config.load_config_file(str(p))
    assert settings == {"no_bruteforce": True, "wordlist_size": "medium", "rate_limit": 15}


def test_load_config_file_empty_file_returns_empty_dict(tmp_path):
    import surface.deps as deps_mod
    if not deps_mod.has_module("yaml"):
        import pytest
        pytest.skip("PyYAML not installed in this environment")
    p = tmp_path / "empty.yaml"
    p.write_text("")
    assert config.load_config_file(str(p)) == {}

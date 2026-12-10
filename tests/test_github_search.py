"""Tests for surface.github_search: opt-in, token-gated code-search hostname mining."""
from __future__ import annotations

import json
from unittest.mock import MagicMock

from surface import github_search


def test_hostnames_for_domain_without_token_contributes_nothing():
    assert github_search.hostnames_for_domain("example.com", token="") == set()
    assert github_search.hostnames_for_domain("example.com", token=None) == set()


def test_hostnames_for_domain_extracts_fragment_hostnames(monkeypatch):
    page1 = {
        "items": [
            {"text_matches": [{"fragment": "API_BASE = 'https://api.example.com/v1'"}]},
        ]
    }

    def fake_urlopen(req, timeout=None):
        cm = MagicMock()
        cm.__enter__.return_value.read.return_value = json.dumps(page1).encode()
        return cm

    monkeypatch.setattr(github_search.urllib.request, "urlopen", fake_urlopen)
    found = github_search.hostnames_for_domain("example.com", token="fake-token", max_pages=1)
    assert found == {"api.example.com"}


def test_hostnames_for_domain_stops_on_request_failure(monkeypatch):
    def fake_urlopen(req, timeout=None):
        raise OSError("boom")

    monkeypatch.setattr(github_search.urllib.request, "urlopen", fake_urlopen)
    assert github_search.hostnames_for_domain("example.com", token="fake-token") == set()

"""Tests for surface.bruteforce: wordlist loading and candidate resolution."""
from __future__ import annotations

from surface import bruteforce


def _wordlist(tmp_path, words, name="words.txt"):
    p = tmp_path / name
    p.write_text("# header comment\n" + "\n".join(words) + "\n")
    return str(p)


def test_load_wordlist_skips_comments_and_blanks(tmp_path):
    path = _wordlist(tmp_path, ["www", "", "admin"])
    assert bruteforce.load_wordlist(path, "large") == ["www", "admin"]


def test_load_wordlist_size_prefix(tmp_path):
    path = _wordlist(tmp_path, [f"word{i}" for i in range(10)])
    assert bruteforce.load_wordlist(path, "small") == [f"word{i}" for i in range(10)]  # under the 5k cap
    assert len(bruteforce.load_wordlist(path, "large")) == 10

    big_path = _wordlist(tmp_path, [f"word{i}" for i in range(6000)], name="big.txt")
    assert len(bruteforce.load_wordlist(big_path, "small")) == 5000


def test_load_wordlist_default_uses_bundled_file():
    words = bruteforce.load_wordlist(size="small")
    assert len(words) <= 5000
    assert "www" in words[:20]  # frequency-ranked, "www" is the most common subdomain


def test_candidates_builds_fqdns_and_respects_skip():
    cands = bruteforce.candidates("example.com", ["www", "admin"], skip={"www.example.com"})
    assert cands == {"admin.example.com"}


def test_resolve_candidates_calls_dnsx_with_generated_fqdns(monkeypatch):
    seen = {}

    def fake_dnsx(hosts, timeout):
        seen["hosts"] = hosts
        return {h: ["1.2.3.4"] for h in hosts}

    monkeypatch.setattr(bruteforce.runners, "run_dnsx", fake_dnsx)
    resolved = bruteforce.resolve_candidates("example.com", ["www", "admin"], timeout=30)
    assert seen["hosts"] == {"www.example.com", "admin.example.com"}
    assert resolved == {"www.example.com": ["1.2.3.4"], "admin.example.com": ["1.2.3.4"]}


def test_resolve_candidates_empty_wordlist_short_circuits(monkeypatch):
    calls = []
    monkeypatch.setattr(bruteforce.runners, "run_dnsx", lambda *a, **k: calls.append(1))
    assert bruteforce.resolve_candidates("example.com", [], timeout=30) == {}
    assert calls == []

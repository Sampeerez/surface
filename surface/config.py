"""Config file + named profiles, layered as: built-in profile -> config file -> explicit CLI flags.

Keys match the CLI's own argparse dest names (e.g. "no_bruteforce", "wordlist_size", "rate_limit")
so a profile or config file can be merged straight into the parser's defaults with one
`parser.set_defaults(**settings)` call — an explicitly-passed CLI flag still always wins, since
that's argparse's own built-in override behavior, not something this module has to reimplement.
"""
from __future__ import annotations

PROFILES = {
    "quick": {
        "no_zonetransfer": True, "no_bruteforce": True, "no_alterations": True,
        "no_permutations": True, "no_takeover": True, "no_buckets": True,
        "no_origin_finder": True, "no_certspotter": True, "no_rapiddns": True,
        "no_js_mining": True,
        "wordlist_size": "small",
    },
    "full": {},  # the tool's own built-in defaults are already exhaustive
    "stealth": {
        "no_bruteforce": True, "no_alterations": True, "no_buckets": True,
        "no_origin_finder": True,  # connecting straight to a candidate IP, bypassing the CDN/WAF
        # entirely, is exactly the kind of request a WAF/IDS is tuned to notice — skip it for stealth.
        "no_js_mining": True,  # extra HTTP requests against every live host isn't "quiet"
        "rate_limit": 5,
    },
}


def load_config_file(path: str) -> dict:
    """A YAML file of the same dest-named keys as PROFILES. Needs PyYAML (optional dependency,
    auto-installed here the same way every other optional dependency in this project is)."""
    from . import deps

    if not deps.has_module("yaml") and not deps.ensure_python_package("yaml", "PyYAML"):
        raise RuntimeError("--config needs PyYAML: pip install PyYAML")
    import yaml

    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    return data or {}

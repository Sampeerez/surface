"""Compare two discovery JSON results — the basis of continuous/repeat-scan monitoring: what
appeared or disappeared since the last run, by hostname.
"""
from __future__ import annotations


def compare(old: dict, new: dict) -> dict:
    """old/new are the dicts DiscoveryResult.to_dict() produces (or loaded straight from JSON).

    Returns {"new_hosts", "gone_hosts", "new_live", "gone_live", "new_takeovers"} — hostname
    lists, plus the raw takeover findings that weren't there before (the one category worth
    surfacing in full, since a new takeover finding is urgent).
    """
    old_hosts = {h["host"]: h for h in old.get("hosts", [])}
    new_hosts = {h["host"]: h for h in new.get("hosts", [])}

    new_host_names = sorted(set(new_hosts) - set(old_hosts))
    gone_host_names = sorted(set(old_hosts) - set(new_hosts))

    old_live = {h for h, v in old_hosts.items() if v.get("live")}
    new_live = {h for h, v in new_hosts.items() if v.get("live")}
    new_live_names = sorted(new_live - old_live)
    gone_live_names = sorted(old_live - new_live)

    old_takeover_hosts = {f["host"] for f in old.get("takeover_findings", [])}
    new_takeovers = [f for f in new.get("takeover_findings", []) if f["host"] not in old_takeover_hosts]

    old_origin_ips = {c["ip"] for c in old.get("origin_candidates", [])}
    new_origin_candidates = [c for c in new.get("origin_candidates", []) if c["ip"] not in old_origin_ips]

    return {
        "new_hosts": new_host_names,
        "gone_hosts": gone_host_names,
        "new_live": new_live_names,
        "gone_live": gone_live_names,
        "new_takeovers": new_takeovers,
        "new_origin_candidates": new_origin_candidates,
    }

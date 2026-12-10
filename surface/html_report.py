"""Self-contained dark-themed HTML report for a DiscoveryResult.

Same visual language as Exhume's own report (dark palette, pill-shaped stat chips) — this
project's author already settled on that look — scoped to what `surface` actually has: live
hosts, sibling domains, related infrastructure, takeover findings, cloud buckets, organization
infrastructure, and mail/DNS posture. Every value that can come from the network (titles, tech
names, PTR records, ...) is HTML-escaped before being written into the page.
"""
from __future__ import annotations

import html as _html

from .asn import is_shared_infra
from .pipeline import DiscoveryResult

_CSS = """
:root{
 --bg:#0a0d13;--panel:#121722;--panel2:#171e2b;--line:#222c3c;--txt:#e7ebf2;--mut:#8a97ab;
 --crit:#f43f5e;--high:#f59e0b;--med:#38bdf8;--live:#22c55e;--accent:#8b5cf6;--accent2:#6d8cff;
 --crit-bg:rgba(244,63,94,.12);--live-bg:rgba(34,197,94,.12);
 --shadow:0 10px 30px -12px rgba(0,0,0,.55);
}
*{box-sizing:border-box}
html{scrollbar-color:#2c3a52 var(--bg)}
body{margin:0;background:
 radial-gradient(900px 480px at 15% -8%,rgba(139,92,246,.09),transparent 60%),
 radial-gradient(900px 480px at 100% 0%,rgba(56,189,248,.07),transparent 55%),
 var(--bg);
 color:var(--txt);-webkit-font-smoothing:antialiased;
 font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,sans-serif;font-size:14px}
a{color:var(--med);text-decoration:none}
a:hover{text-decoration:underline}
header{padding:18px 28px;background:linear-gradient(180deg,#151c2c,#0c1019);border-bottom:1px solid var(--line);
 box-shadow:var(--shadow)}
header::before{content:"";display:block;height:3px;margin:-18px -28px 15px;
 background:linear-gradient(90deg,var(--accent),var(--accent2),var(--med))}
.brand{display:flex;align-items:center;gap:9px;font-size:19px;font-weight:800}
.brand::before{content:"";width:9px;height:9px;border-radius:50%;background:var(--accent);
 box-shadow:0 0 0 4px rgba(139,92,246,.18)}
.meta{color:var(--mut);font-size:12.5px;margin-top:7px}
.chips{display:flex;flex-wrap:wrap;gap:7px;margin-top:9px}
.chip{background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:3px 11px;
 font-size:12px;color:var(--mut)}
.chip b{color:var(--txt);font-weight:700}
main{padding:24px 28px;max-width:1200px;margin:0 auto}
section{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px 20px;
 margin-bottom:20px}
section h2{margin:0 0 6px;font-size:15px;letter-spacing:.2px}
section p.hint{color:var(--mut);font-size:12.5px;margin:0 0 12px}
.warn{border-color:rgba(244,63,94,.4);background:linear-gradient(180deg,rgba(244,63,94,.07),var(--panel))}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--mut);font-weight:600;padding:8px 10px;border-bottom:1px solid var(--line)}
td{padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:none}
.badge{display:inline-block;border-radius:999px;padding:1px 8px;font-size:11.5px;font-weight:700}
.b-live{background:var(--live-bg);color:var(--live)}
.b-crit{background:var(--crit-bg);color:var(--crit)}
.b-mut{background:var(--panel2);color:var(--mut)}
.tech{color:var(--mut);font-size:12px}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px}
footer{text-align:center;color:var(--mut);font-size:11.5px;padding:20px}
.shots{display:flex;flex-wrap:wrap;gap:14px}
.shot{width:220px}
.shot img{width:100%;border-radius:8px;border:1px solid var(--line);display:block}
.shot-url{color:var(--mut);font-size:11.5px;margin-top:5px;overflow-wrap:anywhere}
"""


def _e(x) -> str:
    return _html.escape(str(x)) if x is not None else ""


def _badge(text: str, cls: str) -> str:
    return f'<span class="badge {cls}">{_e(text)}</span>'


def _section(title: str, body: str, hint: str = "", warn: bool = False) -> str:
    cls = "warn" if warn else ""
    hint_html = f'<p class="hint">{_e(hint)}</p>' if hint else ""
    return f'<section class="{cls}"><h2>{_e(title)}</h2>{hint_html}{body}</section>'


def _live_hosts_table(result: DiscoveryResult) -> str:
    rows = []
    for h in result.hosts:
        if not h.is_live:
            continue
        info = h.live or {}
        status = info.get("status_code")
        badge = _badge(str(status), "b-live" if status and 200 <= status < 400 else "b-crit")
        wc = _badge("wildcard", "b-mut") if h.wildcard_match else ""
        url = info.get("url") or h.host
        tech = ", ".join(info.get("tech") or [])
        waf = _badge(info["cdn_name"], "b-mut") if info.get("waf") and info.get("cdn_name") else ""
        if info.get("waf_blocked"):
            waf += " " + _badge("still blocked", "b-crit")
        rows.append(
            f"<tr><td><a href='{_e(url)}' target='_blank' rel='noopener'>{_e(url)}</a> {wc}</td>"
            f"<td>{badge}</td><td>{_e(info.get('title') or '')}</td>"
            f"<td class='tech'>{_e(tech)}</td><td>{waf}</td>"
            f"<td class='mono'>{_e(', '.join(h.ips))}</td></tr>"
        )
    if not rows:
        return ""
    return (f"<table><thead><tr><th>URL</th><th>Status</th><th>Title</th><th>Tech</th><th>WAF</th>"
           f"<th>IP(s)</th></tr></thead><tbody>{''.join(rows)}</tbody></table>")


def _resolved_not_live_table(result: DiscoveryResult) -> str:
    rows = []
    for h in result.hosts:
        if h.is_live or not h.resolved:
            continue
        wc = _badge("wildcard", "b-mut") if h.wildcard_match else ""
        rows.append(f"<tr><td>{_e(h.host)} {wc}</td><td class='mono'>{_e(', '.join(h.ips))}</td>"
                   f"<td class='tech'>{_e(', '.join(sorted(h.sources)))}</td></tr>")
    if not rows:
        return ""
    return (f"<table><thead><tr><th>Host</th><th>IP(s)</th><th>Source(s)</th></tr></thead>"
           f"<tbody>{''.join(rows)}</tbody></table>")


def _takeover_section(result: DiscoveryResult) -> str:
    if not result.takeover_findings:
        return ""
    rows = "".join(
        f"<tr><td>{_e(f['host'])}</td><td class='mono'>{_e(f['cname'])}</td>"
        f"<td>{_e(f['service'])}</td><td>{_e(f['confidence'])}</td><td>{_e(f['evidence'])}</td></tr>"
        for f in result.takeover_findings
    )
    table = (f"<table><thead><tr><th>Host</th><th>CNAME</th><th>Service</th><th>Confidence</th>"
            f"<th>Evidence</th></tr></thead><tbody>{rows}</tbody></table>")
    return _section(f"⚠ Possible subdomain takeover ({len(result.takeover_findings)})", table, warn=True)


def _origin_section(result: DiscoveryResult) -> str:
    if not result.origin_candidates:
        return ""
    def _row(c: dict) -> str:
        badge = _badge(c["confidence"], "b-crit" if c["confidence"] == "confirmed" else "b-mut")
        return (f"<tr><td class='mono'>{_e(c['ip'])}</td><td>{badge}</td>"
               f"<td>{_e(c['evidence'])}</td><td>{_e(', '.join(c['sources']))}</td></tr>")

    rows = "".join(_row(c) for c in result.origin_candidates)
    table = (f"<table><thead><tr><th>IP</th><th>Confidence</th><th>Evidence</th><th>Source(s)</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>")
    confirmed = any(c["confidence"] == "confirmed" for c in result.origin_candidates)
    label = "Likely real origin IP" if confirmed else "Possible real origin IP"
    return _section(f"⚠ {label} behind the WAF/CDN ({len(result.origin_candidates)})", table,
                    hint="OSINT only, not an attack on the WAF — a forgotten DNS record or "
                        "subdomain answering with the real site, verified directly.", warn=True)


def _buckets_section(result: DiscoveryResult) -> str:
    public = [b for b in result.cloud_buckets if b["status"] == "public"]
    private = [b for b in result.cloud_buckets if b["status"] == "private"]
    if not public and not private:
        return ""
    rows = "".join(
        f"<tr><td><a href='{_e(b['url'])}' target='_blank' rel='noopener'>{_e(b['url'])}</a></td>"
        f"<td>{_e(b['provider'])}</td>"
        f"<td>{_badge('public', 'b-crit') if b['status'] == 'public' else _badge('private', 'b-mut')}</td></tr>"
        for b in public + private
    )
    table = f"<table><thead><tr><th>URL</th><th>Provider</th><th>Status</th></tr></thead><tbody>{rows}</tbody></table>"
    return _section(f"⚠ Cloud storage buckets ({len(public)} public, {len(private)} private)",
                    table, warn=bool(public))


def _siblings_section(result: DiscoveryResult) -> str:
    if not result.sibling_domains:
        return ""
    rows = []
    for s in result.sibling_domains:
        info = s.live or {}
        if s.live:
            rows.append(f"<tr><td><a href='{_e(info.get('url') or s.domain)}' target='_blank' "
                       f"rel='noopener'>{_e(info.get('url') or s.domain)}</a></td>"
                       f"<td>{_e(s.fuzzer)}</td><td>{_badge(str(info.get('status_code')), 'b-live')}</td>"
                       f"<td>{_e(info.get('title') or '')}</td></tr>")
        else:
            rows.append(f"<tr><td>{_e(s.domain)}</td><td>{_e(s.fuzzer)}</td>"
                       f"<td>{_badge('not live', 'b-mut')}</td><td></td></tr>")
    table = (f"<table><thead><tr><th>Domain</th><th>Fuzzer</th><th>Status</th><th>Title</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>")
    return _section(f"Sibling / TLD / typo domains ({len(result.sibling_domains)})", table,
                    hint="NOT subdomains of the target — may be an unrelated third party.")


def _related_infra_section(result: DiscoveryResult) -> str:
    if not result.related_infrastructure:
        return ""
    rows = []
    for r in result.related_infrastructure:
        info = r.live or {}
        status = _badge(str(info.get("status_code")), "b-live") if r.live else _badge("not live", "b-mut")
        rows.append(f"<tr><td>{_e(info.get('url') or r.host)}</td><td class='mono'>{_e(r.ip)}</td>"
                   f"<td>AS{_e(r.asn)} {_e(r.as_name)}</td><td>{status}</td></tr>")
    table = (f"<table><thead><tr><th>Host</th><th>IP</th><th>ASN</th><th>Live</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>")
    return _section(f"Related infrastructure — reverse-IP ({len(result.related_infrastructure)})", table,
                    hint="Other hostnames sharing the target's own (non-shared) IP.")


def _asn_section(result: DiscoveryResult) -> str:
    if not result.asn_info:
        return ""
    rows = []
    for row in sorted(result.asn_info, key=lambda r: r["ip"]):
        shared = _badge("shared cloud/CDN", "b-mut") if is_shared_infra(row.get("as_name")) else ""
        prefixes = row.get("prefixes") or []
        extra = f" (+{len(prefixes) - 5} more)" if len(prefixes) > 5 else ""
        pfx = (", ".join(prefixes[:5]) + extra) if prefixes else ""
        rows.append(f"<tr><td class='mono'>{_e(row['ip'])}</td><td>AS{_e(row['asn'])} {_e(row.get('as_name'))} "
                   f"{shared}</td><td>{_e(row.get('ptr') or '')}</td><td class='mono'>{_e(pfx)}</td></tr>")
    table = (f"<table><thead><tr><th>IP</th><th>ASN</th><th>PTR</th><th>Netblocks</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>")
    return _section("Organization infrastructure", table)


def _mail_section(result: DiscoveryResult) -> str:
    es = result.email_security
    if not es:
        return ""
    spf_badge = _badge("configured", "b-live") if es.get("spf") else _badge("missing", "b-crit")
    dmarc_badge = _badge("configured", "b-live") if es.get("dmarc") else _badge("missing", "b-crit")
    body = (f"<p><b>MX:</b> {_e(', '.join(es['mx']) if es['mx'] else 'none')}</p>"
           f"<p><b>SPF:</b> {spf_badge} <span class='mono'>{_e(es.get('spf') or '')}</span></p>"
           f"<p><b>DMARC:</b> {dmarc_badge} <span class='mono'>{_e(es.get('dmarc') or '')}</span></p>")
    return _section("Mail / DNS posture", body)


def _open_ports_section(result: DiscoveryResult) -> str:
    if not result.open_ports:
        return ""
    total = sum(len(p) for p in result.open_ports.values())
    rows = "".join(
        f"<tr><td>{_e(host)}</td><td class='mono'>{_e(', '.join(str(p) for p in ports))}</td></tr>"
        for host, ports in sorted(result.open_ports.items())
    )
    table = f"<table><thead><tr><th>Host</th><th>Open ports</th></tr></thead><tbody>{rows}</tbody></table>"
    return _section(f"Full port scan ({total} open port(s) on {len(result.open_ports)} host(s))", table)


def _screenshots_section(result: DiscoveryResult) -> str:
    if not result.screenshots:
        return ""
    import os

    attempted = sum(1 for h in result.hosts if h.is_live)
    cards = "".join(
        f"<div class='shot'><a href='file://{_e(os.path.abspath(path))}' target='_blank' "
        f"rel='noopener'><img src='file://{_e(os.path.abspath(path))}' loading='lazy' "
        f"alt='{_e(url)}'></a><div class='shot-url'>{_e(url)}</div></div>"
        for url, path in sorted(result.screenshots.items())
    )
    hint = ("The rest failed to load in a headless browser (blocked/malformed response, "
           "timeout, ...) — not a surface bug, just what the target served."
           if len(result.screenshots) < attempted else "")
    return _section(f"Screenshots ({len(result.screenshots)} of {attempted} live host(s))",
                    f"<div class='shots'>{cards}</div>", hint=hint)


def render(result: DiscoveryResult) -> str:
    resolved = sum(1 for h in result.hosts if h.resolved)
    live = sum(1 for h in result.hosts if h.is_live)
    chips = (
        f"<span class='chip'>found <b>{len(result.hosts)}</b></span>"
        f"<span class='chip'>resolved <b>{resolved}</b></span>"
        f"<span class='chip'>live <b>{live}</b></span>"
        f"<span class='chip'>time <b>{result.elapsed:.1f}s</b></span>"
    )
    if result.wildcard_ips:
        chips += f"<span class='chip'>wildcard <b>{_e(', '.join(result.wildcard_ips))}</b></span>"

    sections = [
        _origin_section(result),
        _takeover_section(result),
        _buckets_section(result),
        _section(f"Live hosts ({live})", _live_hosts_table(result)) if live else "",
        _section(f"Resolved, no live HTTP(S) ({resolved - live})", _resolved_not_live_table(result))
        if resolved - live > 0 else "",
        _asn_section(result),
        _related_infra_section(result),
        _siblings_section(result),
        _mail_section(result),
        _open_ports_section(result),
        _screenshots_section(result),
    ]

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>surface — {_e(result.target)}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>{_CSS}</style></head>
<body>
<header>
  <div class="brand">surface</div>
  <div class="meta">Target: <b>{_e(result.target)}</b></div>
  <div class="chips">{chips}</div>
</header>
<main>
{''.join(s for s in sections if s)}
</main>
<footer>Generated by surface — authorized targets only.</footer>
</body></html>"""


def write_html(result: DiscoveryResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(render(result))

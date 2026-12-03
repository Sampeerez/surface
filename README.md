# surface

Attack-surface discovery: given a domain, IP, or URL, find every subdomain, resolve it, and
confirm which hosts are actually live — using free sources only.

```
surface example.com
```

```
surface — attack-surface discovery. Authorized targets only.
Preparing dependencies...

surface — attack-surface discovery
Target: example.com  time: 42.1s
Hosts: 8 found · 6 resolved · 3 live

── Live hosts (3) ──
  ▸ https://example.com 200 — Example Domain [...]
  ▸ https://www.example.com 200 — Example Domain [...]
  ...
```

## ⚠️ Authorized targets only

This tool actively queries third-party DNS resolvers (dnsx) and sends real HTTP(S) requests to
every live host it finds (httpx). Only point it at domains/IPs you own or have explicit, written
authorization to test — the same rule [Exhume](https://github.com/Sampeerez/exhume) (the
secrets-discovery tool this project feeds into) already holds itself to.

## How it works

```
assetfinder ─┐
subfinder   ─┼─> merge & dedupe candidate hostnames ─> dnsx (resolve A records) ─> httpx (confirm live, title, tech)
wayback     ─┘
```

- **assetfinder** / **subfinder** — passive subdomain enumeration against public sources (certs,
  search engines, DNS aggregators — no bruteforce).
- **Wayback Machine** (`web.archive.org`'s CDX API) — mines every hostname it has ever archived
  under `*.domain`, for free, over plain HTTPS, no binary required.
- **dnsx** — resolves every candidate hostname to its A-record IP(s); unresolved candidates are
  kept in the report (useful to know a source claims a dead subdomain) but flagged as such.
- **httpx** — probes every resolved host for a live HTTP(S) service, following redirects, and
  captures status code, page title, web server, and detected technologies.

A bare IP target skips subdomain enumeration and just confirms the IP is live via httpx. A URL
target is reduced to its hostname.

## Install

```
pip install -e .
```

The external binaries (`assetfinder`, `subfinder`, `dnsx`, `httpx`) are **not** Python packages —
they're installed the first time you run `surface`, automatically, via Homebrew (`subfinder`,
`dnsx`, `httpx`) or `go install` (`assetfinder`, plus Go itself via Homebrew if missing). No `sudo`
is ever run. Pass `--no-autoinstall` to skip this and get a manual-install hint instead.

A tool that couldn't be installed is skipped, not fatal — the report lists what was skipped and
the exact command to install it yourself (`skipped_tools` in `--json-out`, or a `Skipped` line in
the console report).

## Output

```
surface example.com --json-out report.json
```

The JSON report lists every candidate hostname with its sources (`assetfinder`/`subfinder`/
`wayback`/`input`), resolved IPs, and live-probe result (URL, status code, title, web server,
detected tech) — or `null` where that stage never confirmed anything.

## Roadmap

This is Milestone 1 (passive discovery) of a larger plan:

1. **Passive discovery** (this) — assetfinder, subfinder, Wayback hostnames, dnsx, httpx.
2. **Active bruteforce** — `puredns` + a wordlist, for subdomains no passive source knows about.
3. **Passive file harvesting** — pull every URL the Wayback Machine has archived for each
   discovered host (`surface.wayback.urls_for_host` already exists for this).
4. **Active crawl** — a headless, JS-rendering crawl of every live host, same-origin scope.
5. **Exhume integration** — point Exhume's scanner at everything this tool downloads, so a
   secrets scan can start from "a domain" instead of "a folder you already have."

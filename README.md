<div align="center">

# 🛰️ surface

**Find the whole attack surface — not just the subdomains someone already knows about.**

Attack-surface discovery for security audits and pentests: subdomains from every free source,
the organization's own infrastructure, real risk findings, and the real IP behind a WAF/CDN.

![Python](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)
![Exhaustive by default](https://img.shields.io/badge/discovery-exhaustive%20by%20default-8b5cf6)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

</div>

> ⚠️ **Authorized targets only.** This tool actively queries third-party DNS resolvers, attempts a
> zone transfer against the domain's nameservers, brute-forces subdomains (up to ~110k DNS queries
> by default), looks up the organization's ASN/netblocks and other hosts sharing its IPs, probes
> for subdomain takeover, public cloud storage buckets and the real origin IP behind a WAF/CDN,
> fuzzes sibling/TLD/typo domains, and sends real HTTP(S) requests to every live host it finds.
> Only point it at domains/IPs you own or have explicit, written authorization to test — the same
> rule [Exhume](https://github.com/Sampeerez/exhume) (the secrets-discovery tool this project feeds
> into) already holds itself to.

```
surface example.com
```

```
surface — attack-surface discovery. Authorized targets only.
Preparing dependencies...

surface — attack-surface discovery
Target: example.com  time: 180.4s
Hosts: 42 found · 31 resolved · 9 live

── Live hosts (9) ──
  ▸ https://example.com 200 — Example Domain [...]
  ▸ https://www.example.com 200 — Example Domain [...]
  ...

── Organization infrastructure ──
  ▸ 93.184.216.34  AS15133 EDGECAST, US (shared cloud/CDN)

── Sibling/TLD/typo domains (5 registered, 2 live) ──
  ▸ https://example.net (tld-swap) 200 — ...
  ...
```

## Why surface

- **Finds the org's whole infrastructure, not just one domain's subdomains** — ASN, announced
  netblocks, PTR records and reverse-IP, gated by a shared-cloud/CDN check so sweeping all of AWS
  never happens by accident.
- **Finds the real origin IP behind a WAF/CDN** — SPF records, historical passive DNS, forgotten
  "direct"/`staging`/`mail` subdomains and already-resolved hosts, each candidate verified by
  connecting to it directly and comparing what comes back against the fronted page.
- **Reports risk, not just inventory** — subdomain takeover (dangling CNAMEs against ~29 known
  services), and public S3/GCS/Azure buckets, both verified before being reported as findings.
- **Detects absolutely everything it can for free** — 9 passive sources (two independent CT-log
  aggregators), zone transfer, wildcard-aware bruteforce, Amass-style name permutation, TLS-SAN
  harvesting, IPv6, mail/DNS posture, and sibling/TLD/typo-domain fuzzing — exhaustive by default.
- **Mines live pages' own JS/CSS for hidden hostnames** — API endpoints and feature-flag hosts
  that only ever existed inside a page's own code, never in a CT log, passive-DNS service, or any
  wordlist, get found and fed straight back through the same resolve+probe path as everything else.
- **Highly customizable** — profiles, config files, proxy/resolvers/rate-limiting, scope control,
  result filters, multi-domain batch mode, diff/continuous monitoring, an HTML report, opt-in
  GitHub code search, and opt-in screenshots + full port scanning when you explicitly want them.
- **One command into [exhume](https://github.com/Sampeerez/exhume)** — `--scan-secrets` hands
  every live host straight to a locally-installed exhume for a secrets scan, no manual chaining.

## Install

Starting from scratch (no local clone yet)? Install straight from GitHub:

```bash
pipx install "git+https://github.com/Sampeerez/surface"
```

No `pipx`? `pip install pipx` (or `brew install pipx`), then rerun the line above.

If you already have (or plan to keep) a local clone of this repo — e.g. because you're going to
edit it — install from that instead:

```bash
git clone https://github.com/Sampeerez/surface && cd surface
pipx install --editable .
```

Either way, this puts `surface` on your `PATH` (via `~/.local/bin`, which `pipx` manages) without
ever needing to activate a virtualenv. The difference is how you get new versions later:

- **Editable (local clone)**: `git pull` inside the repo is the entire update — no reinstall step,
  code changes are live immediately. `surface` also checks once a day, when run from a real
  terminal, whether `origin` has new commits and offers to pull them for you (`--no-prompt` to
  disable). Don't remember/care where the clone lives? `surface --update` finds it and pulls
  immediately from anywhere `surface` is on `PATH`, no target needed.
- **GitHub-URL install**: this is a frozen snapshot. `pipx upgrade surface` won't fetch new commits
  (it'll say "unchanged", since there's no version bump to detect) — force a fresh snapshot
  instead: `pipx install --force "git+https://github.com/Sampeerez/surface"`.

The external binaries (`assetfinder`, `subfinder`, `dnsx`, `httpx`) and the optional Python
packages (`dnspython` for zone transfer, `dnstwist` for sibling-domain fuzzing, `PyYAML` for
`--config`) install themselves the first time you run `surface` — binaries via Homebrew or
`go install` (plus Go itself via Homebrew if missing), Python packages via `pip`. No `sudo` is
ever run. Pass `--no-autoinstall` to skip this and get a manual-install hint instead.
`gowitness`/`naabu` (the two opt-in tools) are only installed when `--screenshots`/
`--full-port-scan` is actually passed.

A tool that couldn't be installed is skipped, not fatal — the report lists exactly what was
skipped and the install command for it (`skipped_tools` in `--json-out`, or a `Skipped` line in
the console report).

## Use

```bash
surface example.com                                      # full exhaustive discovery
surface example.com --profile quick                      # fast pass instead
surface example.com --html-out report.html                # self-contained HTML report
surface 203.0.113.9                                       # bare IP: ASN/PTR/reverse-IP only
surface --targets-file roots.txt --json-out all.json      # batch, one root domain per line
surface example.com --scan-secrets                         # + scan every live host with exhume
surface example.com --watch 3600 --json-out state.json     # continuous monitoring, hourly
```

From a real terminal, each stage shows a live spinner with elapsed time (e.g.
`-> fuzzing 110000 candidate subdomain(s) with dnsx ⠹ 42s`) instead of sitting silent — stages
like a large bruteforce or a full port scan can otherwise run for minutes with nothing printed.
Piped/redirected output (scripts, CI, `| tee log.txt`) gets the plain one-line-per-stage output
instead, same as always.

<details>
<summary><b>All the options</b></summary>

| Option | Effect |
|---|---|
| `--profile quick\|full\|stealth` | A built-in trade-off between speed and thoroughness |
| `--config FILE.yaml` | Your own settings file, same keys as this CLI's flags |
| `--no-wayback` · `--no-crtsh` · `--no-zonetransfer` · `--no-hackertarget` · `--no-urlscan` · `--no-certspotter` · `--no-rapiddns` | Turn off one passive source |
| `--no-js-mining` | Skip mining live pages' own JS/CSS for hidden hostnames |
| `--github-token TOKEN` | Opt-in GitHub code search as a hostname source (free token, off unless provided) |
| `--no-alterations` · `--no-bruteforce` · `--no-permutations` | Skip name permutation · fuzzing · sibling/TLD/typo domains |
| `--no-asn` · `--no-takeover` · `--no-buckets` · `--no-dns-records` | Skip infra lookup · takeover check · bucket scan · mail posture |
| `--no-origin-finder` | Skip looking for the real IP behind a WAF/CDN |
| `--scan-secrets` | After discovery, scan every live host with a locally-installed `exhume` |
| `--wordlist-size small\|medium\|large` · `--wordlist FILE` | Bruteforce wordlist size · bring your own |
| `--exclude PATTERN` · `--include-host HOST` | Scope control (repeatable; see below) |
| `--live-only` · `--status` · `--source` · `--tech` · `--search` | Display/export filters (see below) |
| `--proxy URL` · `--resolvers LIST` · `--rate-limit N` | Network controls, passed to dnsx/httpx/subfinder |
| `--targets-file FILE` | Multiple root domains, one per line |
| `--diff PREVIOUS.json` | What's new/gone since a prior `--json-out` run |
| `--watch SECONDS` | Continuous monitoring: repeat discovery on an interval, diffing each cycle (Ctrl+C to stop) |
| `--screenshots` · `--full-port-scan` | Opt-in only — see below |
| `--json-out FILE` · `--html-out FILE` | Output formats |
| `--no-autoinstall` | Never install anything automatically |

Run `surface --help` for the full list.
</details>

## How it works

<details>
<summary><b>The full pipeline, stage by stage</b></summary>

```
assetfinder, subfinder, wayback, crt.sh, zone xfer, hackertarget, urlscan,     ─┐
certspotter, rapiddns, github (opt-in, token)                                  ├─> merge/dedupe
alterations (permute already-found names) ────────────────────────────────────┘
                 │
                 ├─> wildcard-aware bruteforce ──┐
                 │                                ├─> dnsx (resolve) ─> httpx (live, multi-port, TLS-SAN)
                 └────────────────────────────────┘                        │
                                                      new in-scope SAN hosts <──┘
                                                                 │
                 JS-mining (live pages' own JS/CSS) ──> new in-scope hosts ──> own resolve+probe
                 ASN/PTR/reverse-IP per unique IP (gated by shared-infra) ──> related infrastructure
                 MX/SPF/DMARC for the apex domain ──────────────────────────> mail posture
                 real-origin-IP finder, only when fronted by a WAF/CDN ────> origin candidates
                 takeover check (dangling CNAMEs) ──────────────────────────> takeover findings
                 cloud bucket enumeration (S3/GCS/Azure) ───────────────────> cloud buckets
                 dnstwist (TLD/typo siblings) -> own resolve+probe ────────> sibling domains (never merged)
                 --scan-secrets ──> hands every live host to a local exhume for a secrets scan
```

### Subdomain discovery (merged into one list)
- **assetfinder** / **subfinder** / **HackerTarget** / **urlscan.io** — passive enumeration
  against public sources, all free and keyless.
- **Wayback Machine** (`web.archive.org`'s CDX API), **crt.sh** and **certspotter.com** —
  certificate transparency and web-archive history for `*.domain`. Two independent CT-log
  aggregators, since crt.sh is known to be intermittently slow/502 under load.
- **RapidDNS** — a third free, keyless passive-DNS aggregator with its own, largely non-overlapping
  dataset.
- **GitHub code search** — opt-in only (`--github-token`/`$GITHUB_TOKEN`; a personal token is free
  to create but the endpoint always requires one, verified live). Mines hardcoded hostnames out of
  config files, CI scripts, etc. that mention the target domain.
- **Zone transfer (AXFR)** — attempts a full zone transfer against each authoritative nameserver.
  Almost always refused (correctly); when it isn't, the entire zone comes back in one shot.
- **Alterations** — Amass-style permutation of names *already found* (swap `dev`/`staging`/`prod`
  when present, bump trailing numbers, common suffixes) — catches naming patterns specific to
  this organization that a static wordlist never would.
- **Bruteforce/fuzzing** — `word.domain` candidates from a bundled, frequency-ranked wordlist
  (~110k entries by default, from SecLists), resolved in one batched `dnsx` call. **Wildcard-DNS
  aware**: hits matching only the wildcard's IP(s) are labeled `[wildcard]`, never dropped.
- **TLS certificate SANs** — every live host is probed with `httpx -tls-grab`; any *new*,
  in-scope hostname in a cert's SAN list triggers one bounded extra resolve+probe round.
- **JS-mining** — every live page's HTML plus its same-origin JS/CSS is scanned for `*.domain`
  substrings; any new, in-scope hostname found this way triggers the same bounded resolve+probe
  round. The one source of coverage no passive API or wordlist can ever reach: a hostname that
  only exists inside a page's own JS (an API endpoint, a feature-flag host) was never registered
  anywhere a CT log or passive-DNS service would see it.
- **IPv6** — every resolve step pulls AAAA alongside A records.

### Resolution & probing
`dnsx` resolves every candidate (A + AAAA); `httpx` probes every resolved host (80/443 plus a
few common alternates), following redirects and capturing status, title, server, tech and TLS
cert info.

### Organization infrastructure
For every unique resolved IP: its **ASN** (Team Cymru's DNS-based lookup), **PTR**, and — *only
when the ASN isn't a known shared cloud/CDN* (a reverse-IP sweep on a shared IP is pure noise,
reproduced live against 8.8.8.8, which returned thousands of unrelated domains) — its announced
**netblocks** (RIPEstat) and any other hostnames sharing that IP (**reverse-IP**, HackerTarget).

### WAF/CDN detection and automatic backoff
Every live-host probe asks httpx to flag CDN/WAF infrastructure by IP range (`cdncheck` — catches
providers even when nothing in the page content gives it away), shown as a `[WAF: name]` badge in
the report. Everything else stays at full power by default: the point of maximum coverage is to
*get* everything, not to pre-emptively skip hosts that merely look protected. Backing off only
happens in reaction to real evidence of being blocked — a bare `429`, or a `403`/`406`/`503` paired
with a known challenge-page title (Cloudflare's "Attention Required", Akamai/Incapsula block
pages, generic rate-limit pages, ...). Blocked hosts get one automatic retry at a forced-slow rate
(2 req/s); whatever's still blocked afterward is flagged `[still blocked]` with a hint to go even
slower or test from an allow-listed source, rather than silently failing or giving up. A full TCP
port sweep (`--full-port-scan`) also runs at full width on CDN/WAF hosts by default — a stateful
firewall just silently drops probes it doesn't like rather than giving a retriable signal, so
there's nothing to adaptively back off from there; `--full-port-scan-exclude-cdn` opts into
naabu's own `-exclude-cdn` (80/443 only on flagged hosts) when you already know the full sweep is
wasted effort on a given host.

### Real origin IP behind a WAF/CDN
When a target's front-facing host is detected as fronted by a WAF/CDN (Cloudflare, Akamai, Sucuri,
Imperva/Incapsula, Amazon CloudFront, Fastly, ...), surface looks for the forgotten direct path to
the same backend using every free method it has:
- IPs literally named in the apex domain's **SPF record** — a smaller org's mail server is often
  the very box that served the website before it moved behind a CDN.
- **Historical passive DNS** (mnemonic's free, keyless API) — an IP seen before the CDN/WAF was
  adopted frequently still runs the live origin.
- A bundled list of **subdomains organizations forget to route through their CDN** (`direct`,
  `origin`, `staging`, `ftp`, `cpanel`, `webmail`, `mail`, `admin`, `vpn`, `old`, ...), resolved
  with `dnsx`.
- Any **already-resolved subdomain's own IP** that isn't a CDN edge and isn't itself shared
  cloud/CDN infrastructure.

Every candidate is then **verified directly** — connecting to it with the real domain's Host
header and SNI (`curl --resolve`) and comparing the response against the CDN-fronted page — before
being reported as `confirmed` (same page title), `likely` (responds OK, can't fully confirm) or
`candidate` (responds, but looks unrelated). This is OSINT, not an attack on the WAF: it never
sends the WAF/CDN anything, it only asks a *different*, already-public IP for the same site.

### Risk findings, not just inventory
- **Subdomain takeover** — fetches every candidate's CNAME, matches it against a hand-curated
  fingerprint list (S3, GitHub Pages, Heroku, Azure, Fastly, Shopify, Netlify, Vercel, ...), and
  confirms via NXDOMAIN or a body fingerprint before reporting.
- **Cloud storage buckets** — permutes the domain name and every discovered subdomain label
  against common suffixes and checks S3/GCS/Azure Blob, classifying NoSuchBucket/AccessDenied/
  public-listing correctly.
- **Mail/DNS posture** — MX hosts, and whether SPF/DMARC are configured for the apex domain.

### Sibling/TLD/typo domains (`dnstwist`)
Fuzzes the registrable domain itself (typos, homoglyphs, bit-squatting, TLD swaps) and actively
probes every *registered* result too. Reported in a **separate** section — never merged into the
target's own subdomain list, since a match here can be a totally unrelated organization.

A bare IP target skips subdomain enumeration (still gets the ASN/PTR/reverse-IP treatment) and
just confirms the IP is live via httpx. A URL target is reduced to its hostname.

</details>

## Scope control

```
surface example.com --exclude '*.cdn.example.com' --exclude 203.0.113.0/24 --exclude-file scope.txt
surface example.com --include-host sibling-i-confirmed-is-ours.net --scope-file extra.txt
```

`--exclude` drops a match entirely — an exact hostname, a glob, or a CIDR (matched against
resolved IPs) — regardless of which source found it; this also filters related-infrastructure,
takeover findings and origin candidates. `--include-host` promotes an extra host into first-class
scope. Both take a `--*-file` with one pattern per line (`#` comments).

## Filtering results

```
surface example.com --live-only --status 2xx,3xx
surface example.com --source bruteforce        # only what fuzzing found
surface example.com --tech nginx --search admin
```

Pure display/export filters, applied identically to the console report and `--json-out`.

## Profiles, config files, and dialing speed vs. thoroughness

Everything is on by default (exhaustive). Three built-in profiles bundle common trade-offs:

```
surface example.com --profile quick     # skips the slowest/noisiest stages, small wordlist
surface example.com --profile full      # the exhaustive default (same as no --profile at all)
surface example.com --profile stealth   # low rate-limit, no bruteforce, no direct-IP probing
```

Or write your own `--config surface.yaml` (same keys as this CLI's own flags) — layered as
*built-in profile → config file → explicit CLI flag*, so a flag you actually type always wins.

## Network: proxy, custom resolvers, rate limiting

```
surface example.com --proxy http://127.0.0.1:8080          # route through Burp
surface example.com --resolvers 1.1.1.1,9.9.9.9             # use trusted resolvers
surface example.com --rate-limit 10                         # go slow for stealth
```

Passed straight through to dnsx/httpx/subfinder (all three support this natively).

## Multiple targets and continuous monitoring

```
surface --targets-file roots.txt --json-out all.json     # one root domain per line
surface example.com --diff previous.json                 # what's new/gone since last time
```

`--diff` compares against a prior `--json-out` snapshot: new/gone hosts, newly-live/no-longer-live,
any new takeover finding, and any new origin-IP candidate — the basis for scheduled scanning.

`--watch SECONDS` runs that same diff continuously in one process: discovery repeats every
SECONDS, each cycle diffed against the one before it (the first cycle, or every cycle when
`--diff PREVIOUS.json` seeds a baseline, prints the full report instead). `--json-out`/`--html-out`
get overwritten each cycle with the latest state; `--scan-secrets` runs every cycle too if passed.
Stop with Ctrl+C. There's no on-disk state between separate runs — stopping and starting again
begins a fresh baseline unless you seed it with `--diff`.

## Opt-in only (off by default — more invasive or resource-heavy)

```
surface example.com --screenshots                                    # gowitness, needs Chromium
surface example.com --full-port-scan --full-port-scan-ports full     # naabu, every TCP port
```

Screenshotting every live host downloads a Chromium binary on first use. A full TCP port scan is
noisier and far more likely to trip an IDS/firewall than anything else this tool does — both need
to be asked for explicitly, every time.

**Running from a real terminal without any of `--screenshots`/`--full-port-scan`/`--scan-secrets`
given?** surface asks once, interactively, whether to turn all three on together ("Maximum mode")
or stay with the standard pass — instead of making you remember and type three flags. Scripts, CI,
and anything piped (no terminal attached) skip the question automatically and just get the
standard pass, same as always. Pass any of those three flags yourself, or `--no-prompt`, to skip
the question outright.

## Output

```
surface example.com --json-out report.json
surface example.com --html-out report.html
```

The JSON report lists every candidate hostname with its sources, resolved IPs and live-probe
result; organization infrastructure; related infrastructure; **origin-IP candidates**; takeover
findings; cloud buckets; mail posture; sibling/TLD/typo domains; screenshots; open ports; and
which optional tools were skipped. `--html-out` renders the same data as a single self-contained
dark-themed page.

Feed the JSON straight into [exhume](https://github.com/Sampeerez/exhume)
(`exhume report.json`) to fetch every live host found here and scan it for exposed secrets —
leaked `.env`/config files, JS bundles, source maps, backups. Or skip the manual step entirely
with `--scan-secrets`, which does exactly that in one command (needs exhume installed
separately). Works with `--targets-file` too — exhume runs once per target in the file, each
against its own report (the combined `--json-out` array across every target isn't a single
report exhume can read, so a batch run always hands it a per-target one instead).

<details>
<summary><b>Development</b></summary>

```bash
git clone https://github.com/Sampeerez/surface && cd surface
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pytest -q      ruff check .
```

```
surface/
├── pipeline.py       orchestrates the full discovery pipeline
├── runners.py        subprocess wrappers for assetfinder/subfinder/dnsx/httpx
├── asn.py            ASN/netblock/PTR/reverse-IP
├── origin.py         real origin-IP discovery behind a WAF/CDN
├── takeover.py       subdomain-takeover detection
├── buckets.py        S3/GCS/Azure bucket enumeration
├── bruteforce.py      permutations.py      alterations.py       dns_records.py
├── cli.py            config.py             diff.py              scope.py
└── report.py         html_report.py
```
</details>

The bundled wordlist (`surface/wordlists/subdomains-110k.txt`) is
[SecLists](https://github.com/danielmiessler/SecLists)' `subdomains-top1million-110000.txt`
(MIT-licensed). The takeover fingerprint list is a small, hand-curated subset of the
community-maintained [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz)
project — best-effort, not exhaustive.

## Roadmap

Discovery is now exhaustive and risk-aware: passive sources, certificate transparency, zone
transfer, wildcard-aware bruteforce + name alterations, TLS-SAN harvesting, IPv6, organization
infrastructure, real-origin-IP discovery, subdomain takeover + cloud bucket detection, mail
posture, sibling/TLD/typo fuzzing, scope control, result filtering, profiles/config files, proxy/
resolvers/rate-limiting, multi-domain batch mode, diff/continuous monitoring, an HTML report, and
opt-in screenshots + full port scanning. What's left:

1. **Passive file harvesting** — pull every URL the Wayback Machine has archived for each
   discovered host (`surface.wayback.urls_for_host` already exists for this).
2. **Active crawl** — a headless, JS-rendering crawl of every live host, same-origin scope.
3. **Exhume integration** — point Exhume's scanner at everything this tool downloads, so a
   secrets scan can start from "a domain" instead of "a folder you already have."

(AlienVault OTX was tried as a passive source and dropped — it now requires auth. GitHub code
search was considered and never built — anonymous rate limits make it unreliable without a
personal token. ViewDNS's IP-history page was tried for the origin-IP finder and dropped — it now
sits behind a Cloudflare JS challenge, confirmed live, so it can't be scraped keylessly; mnemonic's
passive-DNS API replaced it.)

## Legal

For **security professionals performing authorized audits** only. You are solely responsible for
having explicit written authorization over the systems and data you analyze.

MIT licensed — see [LICENSE](LICENSE).

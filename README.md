# surface

Attack-surface discovery: given a domain, IP, or URL, find the *entire* attack surface —
subdomains from every source that can find them, the organization's own infrastructure (ASN,
netblocks, reverse-IP), sibling domains under other TLDs, real risk findings (subdomain takeover,
public cloud buckets), and subdomains no passive source has ever seen — resolve all of it, and
confirm which hosts are actually live. Exhaustive by default; dial back with flags, a profile, or
a config file when you want speed instead.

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

## ⚠️ Authorized targets only

This tool actively queries third-party DNS resolvers, attempts a zone transfer against the
domain's nameservers, brute-forces subdomains (up to ~110k DNS queries by default), looks up the
organization's ASN/netblocks and other hosts sharing its IPs, probes for subdomain takeover and
public cloud storage buckets, fuzzes sibling/TLD/typo domains, and sends real HTTP(S) requests to
every live host it finds — including sibling and related-infrastructure hosts, which can belong
to an unrelated third party if the match is coincidental. Only point it at domains/IPs you own or
have explicit, written authorization to test — the same rule
[Exhume](https://github.com/Sampeerez/exhume) (the secrets-discovery tool this project feeds
into) already holds itself to.

## How it works

```
assetfinder, subfinder, wayback, crt.sh, zone xfer, hackertarget, urlscan  ─┐
                                                                             ├─> merge/dedupe
alterations (permute already-found names) ────────────────────────────────┘
                 │
                 ├─> wildcard-aware bruteforce ──┐
                 │                                ├─> dnsx (resolve) ─> httpx (live, multi-port, TLS-SAN)
                 └────────────────────────────────┘                        │
                                                      new in-scope SAN hosts <──┘
                                                                 │
                 ASN/PTR/reverse-IP per unique IP (gated by shared-infra) ──> related infrastructure
                 takeover check (dangling CNAMEs) ──────────────────────────> takeover findings
                 cloud bucket enumeration (S3/GCS/Azure) ───────────────────> cloud buckets
                 MX/SPF/DMARC for the apex domain ──────────────────────────> mail posture
                 dnstwist (TLD/typo siblings) -> own resolve+probe ────────> sibling domains (never merged)
```

### Subdomain discovery (merged into one list)
- **assetfinder** / **subfinder** / **HackerTarget** / **urlscan.io** — passive enumeration
  against public sources, all free and keyless.
- **Wayback Machine** (`web.archive.org`'s CDX API) and **crt.sh** (certificate transparency) —
  every hostname ever archived or ever on a cert's SANs for `*.domain`. Pure HTTPS, no binary.
  Both are known to be intermittently slow/overloaded — treated as routine, not fatal.
- **Zone transfer (AXFR)** — attempts a full zone transfer against each authoritative nameserver.
  Almost always refused (correctly); when it isn't, the entire zone comes back in one shot.
- **Alterations** — Amass-style permutation of names *already found* (swap `dev`/`staging`/`prod`
  when present, bump trailing numbers, common suffixes) — catches naming patterns specific to
  this organization that a static wordlist never would.
- **Bruteforce/fuzzing** — `word.domain` candidates from a bundled, frequency-ranked wordlist
  (~110k entries by default, from SecLists), resolved in one batched `dnsx` call. **Wildcard-DNS
  aware**: if `*.domain` has a catch-all record, a few random labels are resolved first to detect
  it — hits matching only the wildcard's IP(s) are labeled `[wildcard]`, never dropped, and
  anything also confirmed by a passive source is never treated as a wildcard artifact.
- **TLS certificate SANs** — every live host is probed with `httpx -tls-grab`; any *new*,
  in-scope hostname in a cert's SAN list triggers one bounded extra resolve+probe round.
- **IPv6** — every resolve step pulls AAAA alongside A records.

### Resolution & probing
- **dnsx** resolves every candidate (A + AAAA); unresolved candidates stay in the report (useful
  to know a source claimed a dead subdomain) but are flagged as such.
- **httpx** probes every resolved host (80/443 plus a few common alternates — 8443/9443/8080 by
  default, not a full port scan), following redirects, capturing status, title, server, tech, and
  TLS cert info.

### Organization infrastructure
For every unique resolved IP: its **ASN** (Team Cymru's DNS-based lookup), **PTR**, and —
*only when the ASN isn't a known shared cloud/CDN* (AWS/Cloudflare/Google/Akamai/Fastly/...; a
reverse-IP sweep on a shared IP is pure noise, reproduced live against 8.8.8.8, which returned
thousands of unrelated domains) — its announced **netblocks** (RIPEstat) and any other hostnames
sharing that IP (**reverse-IP**, HackerTarget). Reverse-IP hits land in their own section, never
merged into the main list, and get actively probed too.

### Risk findings, not just inventory
- **Subdomain takeover** — fetches every candidate's CNAME, matches it against a small
  hand-curated fingerprint list (ported from the community `can-i-take-over-xyz` project:
  S3, GitHub Pages, Heroku, Azure, Fastly, Shopify, Netlify, Vercel, ...), and confirms via
  NXDOMAIN or a body fingerprint (e.g. S3's `NoSuchBucket`) before reporting.
- **Cloud storage buckets** — permutes the domain name and every discovered subdomain label
  against common suffixes (`-prod`, `-backup`, `-assets`, ...) and checks S3/GCS/Azure Blob,
  classifying NoSuchBucket/AccessDenied/public-listing correctly.
- **Mail/DNS posture** — MX hosts, and whether SPF/DMARC are configured for the apex domain.

### Sibling/TLD/typo domains (`dnstwist`)
Fuzzes the registrable domain itself (typos, homoglyphs, bit-squatting, and TLD swaps against a
bundled common-TLD list) and actively probes every *registered* result with httpx too. Reported
in a **separate** section — never merged into the target's own subdomain list, since a match
here can be a totally unrelated organization (confirmed live: `zonetransfer.com/.net/.info/.org`
are all real, unrelated businesses, found while fuzzing `zonetransfer.me`).

A bare IP target skips subdomain enumeration (still gets the ASN/PTR/reverse-IP treatment) and
just confirms the IP is live via httpx. A URL target is reduced to its hostname.

## Scope control

```
surface example.com --exclude '*.cdn.example.com' --exclude 203.0.113.0/24 --exclude-file scope.txt
surface example.com --include-host sibling-i-confirmed-is-ours.net --scope-file extra.txt
```

`--exclude` drops a match entirely from the final result — an exact hostname, a glob
(`*.cdn.example.com`), or a CIDR (matched against resolved IPs) — regardless of which source found
it; this also filters related-infrastructure and takeover findings by host. `--include-host`
promotes an extra host (e.g. a sibling domain you've confirmed is actually yours) into
first-class scope: it gets the same resolve + probe + TLS-SAN treatment as the target itself.
Both take a `--*-file` with one pattern per line (`#` comments).

## Filtering results

```
surface example.com --live-only --status 2xx,3xx
surface example.com --source bruteforce        # only what fuzzing found
surface example.com --tech nginx --search admin
```

Pure display/export filters, applied identically to the console report and `--json-out` — if you
want everything, just don't pass a filter flag.

## Profiles, config files, and dialing speed vs. thoroughness

Everything is on by default (exhaustive). Three built-in profiles bundle common trade-offs:

```
surface example.com --profile quick     # skips the slowest/noisiest stages, small wordlist
surface example.com --profile full      # the exhaustive default (same as no --profile at all)
surface example.com --profile stealth   # low rate-limit, no bruteforce
```

Or write your own `--config surface.yaml` (same keys as this CLI's own flag dest names, e.g.
`no_bruteforce: true`, `wordlist_size: small`, `rate_limit: 10`) — layered as *built-in profile →
config file → explicit CLI flag*, so a flag you actually type always wins. Or just turn off
individual stages:

```
surface example.com --wordlist-size small --no-permutations --no-zonetransfer   # fast pass
surface example.com --no-bruteforce                                             # skip fuzzing entirely
surface example.com --wordlist /path/to/your/list.txt                           # bring your own
```

## Network: proxy, custom resolvers, rate limiting

```
surface example.com --proxy http://127.0.0.1:8080          # route through Burp
surface example.com --resolvers 1.1.1.1,9.9.9.9             # use trusted resolvers
surface example.com --rate-limit 10                         # go slow for stealth
```

Passed straight through to dnsx/httpx/subfinder (all three support this natively). Not applied
to the low-volume, one-shot passive HTTP sources (Wayback, crt.sh, HackerTarget, urlscan.io, ASN
lookups, bucket checks) — it matters far less there than for the high-volume stages.

## Multiple targets and continuous monitoring

```
surface --targets-file roots.txt --json-out all.json     # one root domain per line
surface example.com --diff previous.json                 # what's new/gone since last time
```

`--diff` compares against a prior `--json-out` snapshot: new/gone hosts, newly-live/no-longer-live,
and any new takeover finding — the basis for repeat or scheduled scanning.

## Opt-in only (off by default — more invasive or resource-heavy)

```
surface example.com --screenshots                                    # gowitness, needs Chromium
surface example.com --full-port-scan --full-port-scan-ports full     # naabu, every TCP port
```

Screenshotting every live host (`gowitness`) downloads a Chromium binary on first use and adds
real runtime. A full TCP port scan (`naabu`) is noisier and far more likely to trip an IDS/firewall
than anything else this tool does — both need to be asked for explicitly, every time.

## Install

```
pip install -e .
```

The external binaries (`assetfinder`, `subfinder`, `dnsx`, `httpx`) and the optional Python
packages (`dnspython` for zone transfer, `dnstwist` for sibling-domain fuzzing, `PyYAML` for
`--config`) are installed the first time you run `surface`, automatically — binaries via Homebrew
or `go install` (plus Go itself via Homebrew if missing), Python packages via `pip`. No `sudo` is
ever run. Pass `--no-autoinstall` to skip this and get a manual-install hint instead.
`gowitness`/`naabu` (the two opt-in tools) are only installed when `--screenshots`/
`--full-port-scan` is actually passed.

A tool that couldn't be installed is skipped, not fatal — the report lists what was skipped and
the exact command to install it yourself (`skipped_tools` in `--json-out`, or a `Skipped` line in
the console report).

The bundled wordlist (`surface/wordlists/subdomains-110k.txt`) is
[SecLists](https://github.com/danielmiessler/SecLists)' `subdomains-top1million-110000.txt`
(MIT-licensed). The takeover fingerprint list is a small, hand-curated subset of the
community-maintained [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz)
project — best-effort, not exhaustive; extend `surface/wordlists/takeover_fingerprints.json`
yourself if you need more.

## Output

```
surface example.com --json-out report.json
surface example.com --html-out report.html
```

The JSON report lists every candidate hostname with its sources, resolved IPs, live-probe result,
and whether it's a wildcard-only artifact; wildcard IP(s) detected; organization infrastructure
(ASN/netblocks/PTR); related infrastructure (reverse-IP); takeover findings; cloud buckets; mail
posture; sibling/TLD/typo domains; screenshots; open ports (if scanned); and which optional tools
were skipped. `--html-out` renders the same data as a single self-contained dark-themed page.

## Roadmap

Discovery is now exhaustive and risk-aware: passive sources (7, all free/keyless), certificate
transparency, zone transfer, wildcard-aware bruteforce + name alterations, TLS-SAN harvesting,
IPv6, organization infrastructure (ASN/netblocks/reverse-IP), subdomain takeover + cloud bucket
detection, mail posture, sibling/TLD/typo fuzzing, scope control, result filtering, profiles/
config files, proxy/resolvers/rate-limiting, multi-domain batch mode, diff/continuous monitoring,
an HTML report, and opt-in screenshots + full port scanning. What's left:

1. **Passive file harvesting** — pull every URL the Wayback Machine has archived for each
   discovered host (`surface.wayback.urls_for_host` already exists for this).
2. **Active crawl** — a headless, JS-rendering crawl of every live host, same-origin scope.
3. **Exhume integration** — point Exhume's scanner at everything this tool downloads, so a
   secrets scan can start from "a domain" instead of "a folder you already have."

(Bruteforce originally planned around `puredns`/`massdns` — superseded by feeding candidates
straight through the already-installed `dnsx`, which needs no fragile from-source build and is
just as fast for this. AlienVault OTX was tried as a passive source and dropped — it now requires
auth, breaking this project's no-accounts-needed rule. GitHub code search was considered for the
same reason and never built — anonymous rate limits make it unreliable without a personal token.)

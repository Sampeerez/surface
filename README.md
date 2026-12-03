# surface

Attack-surface discovery: given a domain, IP, or URL, find the *entire* attack surface —
subdomains from every source that can find them, sibling domains under other TLDs, and
subdomains no passive source has ever seen — resolve all of it, and confirm which hosts are
actually live. Exhaustive by default; dial back with flags when you want speed instead.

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

── Sibling/TLD/typo domains (5 registered, 2 live) ──
  ▸ https://example.net (tld-swap) 200 — ...
  ...
```

## ⚠️ Authorized targets only

This tool actively queries third-party DNS resolvers, attempts a zone transfer against the
domain's nameservers, brute-forces subdomains (up to ~110k DNS queries by default), fuzzes
sibling/TLD/typo domains, and sends real HTTP(S) requests to every live host it finds — including
sibling domains, which can belong to an unrelated third party if the name match is coincidental.
Only point it at domains/IPs you own or have explicit, written authorization to test — the same
rule [Exhume](https://github.com/Sampeerez/exhume) (the secrets-discovery tool this project feeds
into) already holds itself to.

## How it works

```
assetfinder ─┐
subfinder   ─┤
wayback     ─┼─> merge/dedupe ─┬─> dnsx (resolve) ─> httpx (live, multi-port, TLS-SAN) ─┐
crt.sh      ─┤                 │                                                        │
zone xfer   ─┘   bruteforce ───┘                              new in-scope SAN hosts <──┘

dnstwist (TLD/typo siblings) ─> own resolve+probe ─> reported separately, never merged in
```

**Subdomain discovery (merged into one list):**
- **assetfinder** / **subfinder** — passive enumeration against public sources.
- **Wayback Machine** (`web.archive.org`'s CDX API) — every hostname it has ever archived under
  `*.domain`. Pure HTTPS, no binary.
- **crt.sh** — every hostname that has ever appeared on a certificate's SANs for `*.domain`
  (Certificate Transparency). Pure HTTPS, no binary. Known to be intermittently slow/overloaded —
  treated as routine, not fatal.
- **Zone transfer (AXFR)** — attempts a full zone transfer against each authoritative nameserver.
  Almost always refused (correctly); when it isn't, the entire zone comes back in one shot.
- **Bruteforce/fuzzing** — `word.domain` candidates from a bundled, frequency-ranked wordlist
  (~110k entries by default, from SecLists), resolved in one batched `dnsx` call. **Wildcard-DNS
  aware**: if `*.domain` has a catch-all record, a few random labels are resolved first to detect
  it — bruteforce hits matching only the wildcard's IP(s) are labeled `[wildcard]`, never dropped,
  and anything also confirmed by a passive source is never treated as a wildcard artifact.
- **TLS certificate SANs** — every live host is probed with `httpx -tls-grab`; any *new*,
  in-scope hostname in a cert's SAN list triggers one bounded extra resolve+probe round.

**Resolution & probing:**
- **dnsx** resolves every candidate to its A-record IP(s); unresolved candidates stay in the
  report (useful to know a source claimed a dead subdomain) but are flagged as such.
- **httpx** probes every resolved host (80/443 plus a few common alternates — 8443/9443/8080 by
  default, not a full port scan), following redirects, capturing status, title, server, tech, and
  TLS cert info.

**Sibling/TLD/typo domains (`dnstwist`)** — fuzzes the registrable domain itself (typos,
homoglyphs, bit-squatting, and TLD swaps against a bundled common-TLD list) and actively probes
every *registered* result with httpx too. Reported in a **separate** section — never merged into
the target's own subdomain list, since a match here can be a totally unrelated organization.

A bare IP target skips subdomain enumeration and just confirms the IP is live via httpx. A URL
target is reduced to its hostname.

## Scope control

```
surface example.com --exclude '*.cdn.example.com' --exclude 203.0.113.0/24 --exclude-file scope.txt
surface example.com --include-host sibling-i-confirmed-is-ours.net --scope-file extra.txt
```

`--exclude` drops a match entirely from the final result — an exact hostname, a glob
(`*.cdn.example.com`), or a CIDR (matched against resolved IPs) — regardless of which source found
it. `--include-host` promotes an extra host (e.g. a sibling domain you've confirmed is actually
yours) into first-class scope: it gets the same resolve + probe + TLS-SAN treatment as the target
itself. Both take a `--*-file` with one pattern per line (`#` comments).

## Filtering results

```
surface example.com --live-only --status 2xx,3xx
surface example.com --source bruteforce        # only what fuzzing found
surface example.com --tech nginx --search admin
```

Pure display/export filters, applied identically to the console report and `--json-out` — if you
want everything, just don't pass a filter flag.

## Dialing speed vs. thoroughness

Everything is on by default (exhaustive). Turn any stage off, or shrink the wordlist, for a faster
pass:

```
surface example.com --wordlist-size small --no-permutations --no-zonetransfer   # fast pass
surface example.com --no-bruteforce                                             # skip fuzzing entirely
surface example.com --wordlist /path/to/your/list.txt                           # bring your own
```

## Install

```
pip install -e .
```

The external binaries (`assetfinder`, `subfinder`, `dnsx`, `httpx`) and the optional Python
packages (`dnspython` for zone transfer, `dnstwist` for sibling-domain fuzzing) are installed the
first time you run `surface`, automatically — binaries via Homebrew or `go install` (plus Go
itself via Homebrew if missing), Python packages via `pip`. No `sudo` is ever run. Pass
`--no-autoinstall` to skip this and get a manual-install hint instead.

A tool that couldn't be installed is skipped, not fatal — the report lists what was skipped and
the exact command to install it yourself (`skipped_tools` in `--json-out`, or a `Skipped` line in
the console report).

The bundled wordlist (`surface/wordlists/subdomains-110k.txt`) is
[SecLists](https://github.com/danielmiessler/SecLists)' `subdomains-top1million-110000.txt`
(MIT-licensed).

## Output

```
surface example.com --json-out report.json
```

The JSON report lists every candidate hostname with its sources, resolved IPs, live-probe result,
and whether it's a wildcard-only bruteforce artifact; any wildcard IP(s) detected; sibling/TLD/typo
domains in their own section; and which optional tools were skipped.

## Roadmap

Milestone 1 (discovery, now exhaustive — passive sources, certificate transparency, zone
transfer, wildcard-aware bruteforce, TLS-SAN harvesting, sibling/TLD/typo fuzzing, scope control,
and result filtering) is done. What's left:

1. **Passive file harvesting** — pull every URL the Wayback Machine has archived for each
   discovered host (`surface.wayback.urls_for_host` already exists for this).
2. **Active crawl** — a headless, JS-rendering crawl of every live host, same-origin scope.
3. **Exhume integration** — point Exhume's scanner at everything this tool downloads, so a
   secrets scan can start from "a domain" instead of "a folder you already have."

(Bruteforce originally planned around `puredns`/`massdns` — superseded by feeding candidates
straight through the already-installed `dnsx`, which needs no fragile from-source build and is
just as fast for this.)

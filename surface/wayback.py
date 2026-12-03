"""Mine hostnames out of the Wayback Machine's CDX index. Pure HTTP — no binary needed."""
from __future__ import annotations

import json
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request

_CDX_URL = "https://web.archive.org/cdx/search/cdx"
_UA = "surface-recon/0.1 (+https://github.com/Sampeerez/surface)"


def _fetch(url: str, timeout: int) -> bytes | None:
    """GET url. Falls back to `curl` on a TLS verification failure — on a network with a
    TLS-intercepting proxy/VPN, Python's bundled CA bundle may reject a cert the OS (and
    curl, which uses the OS trust store) accepts just fine. Same root cause as the
    `UV_NATIVE_TLS=1` workaround this project's CLI tooling has needed before."""
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except urllib.error.URLError as e:
        if not isinstance(e.reason, Exception) or "CERTIFICATE_VERIFY_FAILED" not in str(e.reason):
            return None
    except (TimeoutError, OSError):
        return None
    if not shutil.which("curl"):
        return None
    try:
        out = subprocess.run(["curl", "-s", "-A", _UA, url], capture_output=True, timeout=timeout)
    except Exception:
        return None
    return out.stdout if out.returncode == 0 else None


def hostnames_for_domain(domain: str, timeout: int = 30) -> set[str]:
    """Every distinct hostname the Wayback Machine has ever archived under *.domain."""
    params = {
        "url": f"*.{domain}",
        "output": "json",
        "fl": "original",
        "collapse": "urlkey",
    }
    url = f"{_CDX_URL}?{urllib.parse.urlencode(params)}"
    raw = _fetch(url, timeout)
    if raw is None:
        return set()
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return set()
    if not data or len(data) < 2:
        return set()
    # First row is the header (["original"]); every row after is one match.
    hosts: set[str] = set()
    for row in data[1:]:
        if not row:
            continue
        try:
            host = urllib.parse.urlparse(row[0]).hostname
        except ValueError:
            continue
        if host:
            hosts.add(host.lower())
    return hosts


def urls_for_host(host: str, timeout: int = 30, limit: int = 5000) -> list[dict]:
    """Every archived URL under a single host, with its latest snapshot metadata — the input
    to the file-harvesting stage (Milestone 3), not used by the discovery pipeline itself."""
    params = {
        "url": f"{host}/*",
        "output": "json",
        "fl": "original,timestamp,mimetype,statuscode",
        "collapse": "urlkey",
        "limit": str(limit),
    }
    url = f"{_CDX_URL}?{urllib.parse.urlencode(params)}"
    raw = _fetch(url, timeout)
    if raw is None:
        return []
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return []
    if not data or len(data) < 2:
        return []
    cols = data[0]
    return [dict(zip(cols, row)) for row in data[1:]]

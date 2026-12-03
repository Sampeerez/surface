"""Shared HTTP GET with a curl fallback for TLS-intercepting networks.

On a network with a TLS-intercepting proxy/VPN, Python's bundled CA bundle can reject a cert the
OS (and curl, which uses the OS trust store) accepts just fine — reproduced live against
web.archive.org on the machine this was built on. Same root cause as the `UV_NATIVE_TLS=1`
workaround this project's CLI tooling has needed before. Every pure-HTTP collector (Wayback,
crt.sh, ...) should go through here instead of calling urllib directly.
"""
from __future__ import annotations

import shutil
import subprocess
import urllib.error
import urllib.request

UA = "surface-recon/0.1 (+https://github.com/Sampeerez/surface)"


def fetch(url: str, timeout: int) -> bytes | None:
    """GET url, returning the body or None on any failure."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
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
        out = subprocess.run(["curl", "-s", "-A", UA, url], capture_output=True, timeout=timeout)
    except Exception:
        return None
    return out.stdout if out.returncode == 0 else None


def fetch_status(url: str, timeout: int) -> tuple[int | None, bytes]:
    """GET url, returning (status_code, body) — status is None when the request never got a
    response at all (DNS failure, connection refused, timeout), as opposed to an HTTP error
    status, which IS returned normally (needed to tell "doesn't exist" from "exists, private")."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        try:
            body = e.read()
        except Exception:
            body = b""
        return e.code, body
    except urllib.error.URLError as e:
        if isinstance(e.reason, Exception) and "CERTIFICATE_VERIFY_FAILED" in str(e.reason):
            return _fetch_status_via_curl(url, timeout)
        return None, b""
    except (TimeoutError, OSError):
        return None, b""


def _fetch_status_via_curl(url: str, timeout: int) -> tuple[int | None, bytes]:
    if not shutil.which("curl"):
        return None, b""
    try:
        out = subprocess.run(["curl", "-s", "-A", UA, "-o", "-", "-w", "\n__STATUS__%{http_code}", url],
                             capture_output=True, timeout=timeout)
    except Exception:
        return None, b""
    if out.returncode != 0:
        return None, b""
    body, _, status = out.stdout.rpartition(b"\n__STATUS__")
    try:
        return int(status), body
    except ValueError:
        return None, b""

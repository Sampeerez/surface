"""Install the external recon binaries this tool orchestrates, where that's safely automatable.

Mirrors Exhume's `install_system_tool` precedent (brew, no sudo, no interactive prompts) and adds
a second strategy for tools that only ship as `go install` targets (no brew formula exists).
"""
from __future__ import annotations

import functools
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path


def which(binary: str) -> str | None:
    """Like shutil.which, but also checks the `go install` bin dir (often not on PATH)."""
    found = shutil.which(binary)
    if found:
        return found
    gobin = go_bin_dir()
    candidate = gobin / binary
    if candidate.exists() and os.access(candidate, os.X_OK):
        return str(candidate)
    return None


@functools.lru_cache(maxsize=1)
def go_bin_dir() -> Path:
    """Where `go install` puts binaries: $GOBIN, else $GOPATH/bin, else ~/go/bin."""
    gobin = os.environ.get("GOBIN")
    if gobin:
        return Path(gobin)
    try:
        out = subprocess.run(["go", "env", "GOPATH"], capture_output=True, timeout=10, text=True)
        gopath = out.stdout.strip()
        if gopath:
            return Path(gopath) / "bin"
    except Exception:
        pass
    return Path.home() / "go" / "bin"


def ensure_go(timeout: int = 240) -> bool:
    """`go install` needs a Go toolchain; install it via brew if missing."""
    if shutil.which("go"):
        return True
    if not shutil.which("brew"):
        return False
    try:
        subprocess.run(["brew", "install", "go"], capture_output=True, timeout=timeout)
    except Exception:
        return False
    return shutil.which("go") is not None


def install_via_brew(formula: str, binary: str, timeout: int = 240) -> bool:
    """Install `binary` via `brew install <formula>` (formula may be tap-qualified, e.g.
    'projectdiscovery/tap/subfinder'); brew auto-taps a slash-qualified formula on install."""
    if which(binary):
        return True
    if not shutil.which("brew"):
        return False
    try:
        subprocess.run(["brew", "install", formula], capture_output=True, timeout=timeout)
    except Exception:
        return False
    return which(binary) is not None


def install_via_go(module: str, binary: str, timeout: int = 240) -> bool:
    """Install `binary` via `go install <module>@latest` (module should include @latest)."""
    if which(binary):
        return True
    if not ensure_go(timeout=timeout):
        return False
    try:
        subprocess.run(["go", "install", module], capture_output=True, timeout=timeout)
    except Exception:
        return False
    return which(binary) is not None


# (formula_or_module, binary, strategy, manual_hint) for every external tool this pipeline uses.
TOOLS = {
    "assetfinder": ("github.com/tomnomnom/assetfinder@latest", "assetfinder", "go",
                     "go install github.com/tomnomnom/assetfinder@latest"),
    "subfinder": ("subfinder", "subfinder", "brew", "brew install subfinder"),
    "dnsx": ("dnsx", "dnsx", "brew", "brew install dnsx"),
    "httpx": ("httpx", "httpx", "brew",
              "brew install httpx  (NOT the unrelated python httpx package)"),
}

# Opt-in-only tools (naabu for --full-port-scan, gowitness for --screenshots): kept out of
# TOOLS/_prepare_dependencies' eager install loop, since most runs never touch them. Installed
# on demand, only when their flag is actually passed.
OPTIONAL_TOOLS = {
    "naabu": ("naabu", "naabu", "brew", "brew install naabu"),
    "gowitness": ("github.com/sensepost/gowitness@latest", "gowitness", "go",
                  "go install github.com/sensepost/gowitness@latest"),
}


def ensure_tool(name: str, timeout: int = 240) -> tuple[bool, str]:
    """Make sure a tool from TOOLS or OPTIONAL_TOOLS is available, installing it if possible.

    Returns (available, manual_hint). manual_hint is only meaningful when available is False.
    """
    spec, binary, strategy, hint = TOOLS.get(name) or OPTIONAL_TOOLS[name]
    if which(binary):
        return True, hint
    if strategy == "go":
        ok = install_via_go(spec, binary, timeout=timeout)
    else:
        ok = install_via_brew(spec, binary, timeout=timeout)
    return ok, hint


def has_module(module: str) -> bool:
    return importlib.util.find_spec(module) is not None


def ensure_python_package(module: str, pip_name: str | None = None, timeout: int = 120) -> bool:
    """Make sure a pure-Python optional dependency (dnstwist, dnspython, ...) is importable,
    installing it with pip into the current interpreter if it's missing."""
    if has_module(module):
        return True
    try:
        subprocess.run([sys.executable, "-m", "pip", "install", pip_name or module],
                       capture_output=True, timeout=timeout)
    except Exception:
        return False
    importlib.invalidate_caches()
    return has_module(module)

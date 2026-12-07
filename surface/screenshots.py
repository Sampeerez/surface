"""Screenshot every live URL with gowitness. Opt-in only (--screenshots) — it downloads a
Chromium binary on first run and meaningfully adds runtime, so it's never part of the
exhaustive-by-default behavior the rest of this tool has.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile

from . import deps
from .runners import ToolUnavailable


def capture(urls: set[str], out_dir: str, *, timeout: int = 600, threads: int = 6,
           per_page_timeout: int = 30) -> dict[str, str]:
    """Screenshot every URL, saving images into out_dir. Returns {url: image_path}."""
    if not urls:
        return {}
    binary = deps.which("gowitness")
    if not binary:
        raise ToolUnavailable("gowitness")
    os.makedirs(out_dir, exist_ok=True)
    jsonl_path = os.path.join(out_dir, "gowitness.jsonl")
    fd, targets_file = tempfile.mkstemp(suffix=".txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(sorted(urls)))
        cmd = [binary, "scan", "file", "-f", targets_file, "-s", out_dir, "-t", str(threads),
              "-T", str(per_page_timeout), "--write-jsonl", "--write-jsonl-file", jsonl_path,
              "--skip-html", "--skip-network-logs"]
        try:
            subprocess.run(cmd, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
    finally:
        os.unlink(targets_file)

    mapping: dict[str, str] = {}
    if not os.path.exists(jsonl_path):
        return mapping
    with open(jsonl_path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            url, file_name = row.get("url"), row.get("file_name")
            if url and file_name:
                mapping[url] = os.path.join(out_dir, file_name)
    return mapping

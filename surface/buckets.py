"""Cloud storage bucket enumeration (S3 / GCS / Azure Blob), by name permutation — same idea as
S3Scanner/cloud_enum. Classifies each candidate: doesn't exist (not reported), exists-private
(401/403 — worth noting), or exists-and-publicly-readable (200 — the real finding).
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from .http_fetch import fetch_status

SUFFIXES = ["", "-prod", "-dev", "-staging", "-backup", "-assets", "-static", "-files",
           "-data", "-private", "-public", "-media", "-uploads", "-cdn", "-www", "-test"]

PROVIDERS = {
    "s3": lambda name: f"https://{name}.s3.amazonaws.com",
    "gcs": lambda name: f"https://storage.googleapis.com/{name}",
    "azure": lambda name: f"https://{name}.blob.core.windows.net/{name}?restype=container&comp=list",
}

_NOT_FOUND_MARKERS = ("nosuchbucket", "bucketnotfound", "containernotfound",
                      "the specified bucket does not exist")


def candidate_names(base_words: set[str], max_base_words: int = 30) -> set[str]:
    """base_words x SUFFIXES, capped so a large discovered-subdomain set can't blow this up."""
    words = sorted({w.strip().lower() for w in base_words if w and len(w.strip()) >= 3})[:max_base_words]
    return {f"{word}{suf}" for word in words for suf in SUFFIXES}


def _check_one(provider: str, name: str, timeout: int) -> dict | None:
    url = PROVIDERS[provider](name)
    status, body = fetch_status(url, timeout)
    if status is None:
        return None  # DNS/connection failure -> doesn't exist (the common case for Azure)
    text = body.decode("utf-8", "replace").lower()
    if status == 404 and any(marker in text for marker in _NOT_FOUND_MARKERS):
        return None
    if status in (401, 403):
        return {"provider": provider, "name": name, "url": url, "status": "private"}
    if status == 200:
        return {"provider": provider, "name": name, "url": url, "status": "public"}
    return None


def scan(base_words: set[str], timeout: int = 10, max_workers: int = 30,
         max_base_words: int = 30) -> list[dict]:
    names = candidate_names(base_words, max_base_words=max_base_words)
    jobs = [(provider, name) for provider in PROVIDERS for name in names]
    found: list[dict] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(_check_one, provider, name, timeout) for provider, name in jobs]
        for fut in futures:
            result = fut.result()
            if result:
                found.append(result)
    return sorted(found, key=lambda r: (r["status"] != "public", r["provider"], r["name"]))

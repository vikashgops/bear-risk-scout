"""JSON HTTP client with an on-disk cache.

Every response the pipeline depends on is cached under .cache/, keyed by URL and
request body, so a re-run does not hit the public APIs again and the collected
numbers stay reproducible from the same cache.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request

CACHE_DIR = os.environ.get("RISK_SCOUT_CACHE", ".cache")
USER_AGENT = "bear-risk-scout/0.1 (+https://github.com/vikashgops/bear-risk-scout)"


def _cache_path(url: str, body) -> str:
    digest = hashlib.sha256(url.encode() + b"\n" + (body or b"")).hexdigest()[:40]
    return os.path.join(CACHE_DIR, digest + ".json")


def get_json(url, body=None, retries=5, timeout=45, use_cache=True):
    """Return the decoded JSON payload, or None when the source answers 404.

    Raises RuntimeError for anything that stays broken after the retries, so a
    caller can record "source unavailable" instead of inventing a value.
    """
    encoded = None
    if body is not None:
        encoded = json.dumps(body).encode()
    path = _cache_path(url, encoded)
    if use_cache and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            cached = json.load(fh)
        if cached.get("status") == 404:
            return None
        return cached["payload"]

    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if encoded is not None:
        headers["Content-Type"] = "application/json"

    last_error = None
    for attempt in range(retries):
        request = urllib.request.Request(url, data=encoded, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
            os.makedirs(CACHE_DIR, exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"status": 200, "url": url, "payload": payload}, fh)
            return payload
        except urllib.error.HTTPError as error:
            if error.code == 404:
                os.makedirs(CACHE_DIR, exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"status": 404, "url": url}, fh)
                return None
            if error.code in (429, 500, 502, 503, 504):
                last_error = error
                time.sleep(2 ** attempt)
                continue
            raise RuntimeError("HTTP %s for %s" % (error.code, url)) from error
        except Exception as error:  # timeouts, connection resets
            last_error = error
            time.sleep(2 ** attempt)
    raise RuntimeError("gave up on %s: %s" % (url, last_error))

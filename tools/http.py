# -*- coding: utf-8 -*-
"""Minimal shared HTTP helper built only on the stdlib.

All advisory / registry clients use :func:`get_json` / :func:`post_json` so the
project has zero third-party runtime dependencies. A small retry + timeout
wrapper keeps behaviour predictable and avoids hanging the harness when a feed
is temporarily unreachable (graceful degradation per CLAUDE.md).
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

DEFAULT_TIMEOUT = 30
DEFAULT_RETRIES = 2
USER_AGENT = "opensource-dependency-risk-audit/1.0 (+https://github.com/audit)"


class FetchError(Exception):
    pass


def _request(url: str, method: str = "GET", data: Optional[bytes] = None,
             headers: Optional[Dict[str, str]] = None,
             timeout: int = DEFAULT_TIMEOUT, retries: int = DEFAULT_RETRIES) -> bytes:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    last_err: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(0.5 * (attempt + 1))
                continue
            raise FetchError("HTTP %s for %s: %s" % (e.code, url, e.reason)) from e
        except urllib.error.URLError as e:
            last_err = e
            if attempt < retries:
                time.sleep(0.5 * (attempt + 1))
                continue
            raise FetchError("URL error for %s: %s" % (url, e.reason)) from e
        except Exception as e:  # pragma: no cover - defensive
            last_err = e
            if attempt < retries:
                time.sleep(0.5 * (attempt + 1))
                continue
            raise FetchError("Request failed for %s: %s" % (url, e)) from e
    raise FetchError("Exhausted retries for %s: %s" % (url, last_err))


def get_json(url: str, headers: Optional[Dict[str, str]] = None,
             timeout: int = DEFAULT_TIMEOUT, retries: int = DEFAULT_RETRIES) -> Any:
    raw = _request(url, "GET", None, headers, timeout, retries)
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8", "ignore"))
    except json.JSONDecodeError as e:
        raise FetchError("Invalid JSON from %s: %s" % (url, e)) from e


def post_json(url: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None,
              timeout: int = DEFAULT_TIMEOUT, retries: int = DEFAULT_RETRIES) -> Any:
    data = json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    raw = _request(url, "POST", data, hdrs, timeout, retries)
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8", "ignore"))
    except json.JSONDecodeError as e:
        raise FetchError("Invalid JSON from %s: %s" % (url, e)) from e


def get_text(url: str, headers: Optional[Dict[str, str]] = None,
             timeout: int = DEFAULT_TIMEOUT, retries: int = DEFAULT_RETRIES) -> str:
    return _request(url, "GET", None, headers, timeout, retries).decode("utf-8", "ignore")

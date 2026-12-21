"""Shared by the CI callers of the KubePosture gate API (kp_evaluate.py, kp_check.py).
Standard library only: these scripts run on a bare CI runner.

Token: `KUBEPOSTURE_TOKEN`, else the GitHub Actions OIDC token for `--audience`.
Cloudflare Access service-token headers from `CF_ACCESS_CLIENT_ID` / `CF_ACCESS_CLIENT_SECRET`,
more with `--header NAME=VALUE`. The token is never printed.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import time
from collections.abc import Callable, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

TIMEOUT = 60
RETRY_STATUSES = frozenset({502, 503, 504})
RETRY_DELAY = 2.0
USER_AGENT = "kubeposture-ci-client/1"
DEFAULT_AUDIENCE = "kubeposture-gate"
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_RESERVED_HEADERS = frozenset({"authorization", "content-type", "content-length"})


class ClientError(Exception):
    """Exit 2. `transient`: kP was unreachable or failed (5xx, timeout); only these may fail open."""

    def __init__(self, message: str, *, transient: bool = False):
        super().__init__(message)
        self.transient = transient


def add_common_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--url", help="KubePosture base URL (default: env KUBEPOSTURE_URL)")
    p.add_argument("--audience", default=DEFAULT_AUDIENCE,
                   help=f"audience of the GitHub Actions OIDC token (default {DEFAULT_AUDIENCE})")
    p.add_argument("--header", action="append", default=[], metavar="NAME=VALUE",
                   help="an extra request header (repeatable)")
    p.add_argument("--fail-open", action="store_true",
                   help="exit 0 with a warning when kP is unreachable or fails (5xx, timeout)")


def base_url(arg: str | None, env: Mapping[str, str]) -> str:
    url = (arg or env.get("KUBEPOSTURE_URL") or "").strip().rstrip("/")
    if not url:
        raise ClientError("no KubePosture URL: pass --url or set KUBEPOSTURE_URL")
    parts = urlsplit(url)
    if not parts.hostname:
        raise ClientError(f"--url: not a URL: {url!r}")
    if parts.scheme == "https":
        return url
    if parts.scheme == "http" and parts.hostname in LOCAL_HOSTS:
        return url
    raise ClientError("--url: https:// only (http:// only for localhost)")


def extra_headers(pairs: list[str], env: Mapping[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    cf_id, cf_secret = env.get("CF_ACCESS_CLIENT_ID", ""), env.get("CF_ACCESS_CLIENT_SECRET", "")
    if bool(cf_id) != bool(cf_secret):
        raise ClientError("set both CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET, or neither")
    if cf_id:
        out["CF-Access-Client-Id"] = cf_id
        out["CF-Access-Client-Secret"] = cf_secret
    for pair in pairs:
        name, sep, value = pair.partition("=")
        name = name.strip()
        if not sep or not name or any(c in pair for c in "\r\n"):
            raise ClientError(f"--header: NAME=VALUE expected, got {name or pair!r}")
        if name.lower() in _RESERVED_HEADERS:
            raise ClientError(f"--header: {name} is set by the client")
        out[name] = value.strip()
    return out


def _read_json(resp) -> object:
    raw = resp.read()
    try:
        return json.loads(raw.decode("utf-8") if raw else "null")
    except (UnicodeDecodeError, ValueError):
        return None


def get_token(audience: str, env: Mapping[str, str], opener: Callable = urlopen) -> str:
    token = env.get("KUBEPOSTURE_TOKEN", "").strip()
    if token:
        return token
    req_url, req_token = env.get("ACTIONS_ID_TOKEN_REQUEST_URL", ""), env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    if not (req_url and req_token):
        raise ClientError(
            "no token: set KUBEPOSTURE_TOKEN, or run in GitHub Actions with `permissions: id-token: write`"
        )
    sep = "&" if "?" in req_url else "?"
    req = Request(f"{req_url}{sep}audience={quote(audience, safe='')}",
                  headers={"Authorization": f"bearer {req_token}", "Accept": "application/json",
                           "User-Agent": USER_AGENT})
    try:
        with opener(req, timeout=TIMEOUT) as resp:
            doc = _read_json(resp)
    except (HTTPError, URLError, OSError, http.client.HTTPException) as exc:
        raise ClientError(f"GitHub OIDC token request failed: {_reason(exc)}") from None
    value = doc.get("value") if isinstance(doc, dict) else None
    if not isinstance(value, str) or not value:
        raise ClientError("GitHub OIDC token request: no token in the answer")
    return value


def _reason(exc: BaseException) -> str:
    if isinstance(exc, HTTPError):
        return f"HTTP {exc.code}"
    if isinstance(exc, URLError):
        return str(exc.reason)
    return exc.__class__.__name__ + (f": {exc}" if str(exc) else "")


def _is_reset(exc: BaseException) -> bool:
    return isinstance(exc, ConnectionResetError) or (
        isinstance(exc, URLError) and isinstance(exc.reason, ConnectionResetError))


def _http_detail(exc: HTTPError) -> str:
    try:
        raw = exc.read() or b""
    except OSError:
        raw = b""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        doc = None
    if isinstance(doc, dict):
        detail = doc.get("detail") or doc.get("error")
        if detail:
            return str(detail)[:500]
    return (exc.reason or "") if isinstance(exc.reason, str) else ""


def post_json(url: str, body: dict, *, token: str, headers: Mapping[str, str],
              opener: Callable = urlopen, sleep: Callable[[float], None] = time.sleep) -> dict:
    """POST `body`; → the JSON object answered. One retry on 502/503/504 or a reset connection."""
    data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    hdrs = {**headers, "Authorization": f"Bearer {token}", "Content-Type": "application/json",
            "Accept": "application/json", "User-Agent": USER_AGENT}
    for attempt in (1, 2):
        req = Request(url, data=data, headers=hdrs, method="POST")
        try:
            with opener(req, timeout=TIMEOUT) as resp:
                doc = _read_json(resp)
        except HTTPError as exc:
            if exc.code in RETRY_STATUSES and attempt == 1:
                sleep(RETRY_DELAY)
                continue
            detail = _http_detail(exc)
            raise ClientError(f"kP answered HTTP {exc.code}" + (f": {detail}" if detail else ""),
                              transient=exc.code >= 500) from None
        except (URLError, OSError, http.client.HTTPException) as exc:
            if _is_reset(exc) and attempt == 1:
                sleep(RETRY_DELAY)
                continue
            raise ClientError(f"kP unreachable: {_reason(exc)}", transient=True) from None
        if not isinstance(doc, dict):
            raise ClientError("kP answered something other than a JSON object (an access proxy's login page?)")
        return doc
    raise AssertionError("unreachable")  # pragma: no cover


def emit(markdown: str, env: Mapping[str, str]) -> None:
    """To stdout, and appended to the job summary in GitHub Actions."""
    print(markdown)
    path = env.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(markdown.rstrip("\n") + "\n\n")


def cell(value) -> str:
    """A Markdown table cell."""
    return str("" if value is None else value).replace("|", "\\|").replace("\n", " ")


def fail(exc: ClientError, fail_open: bool) -> int:
    if fail_open and exc.transient:
        print(f"::warning::KubePosture gate skipped (--fail-open): {exc}", file=sys.stderr)
        return 0
    print(f"::error::{exc}", file=sys.stderr)
    return 2


def environ(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env

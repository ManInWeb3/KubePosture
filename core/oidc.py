"""OIDC workload identity: verify a token against the `TrustedIdentity` rows.

A Kubernetes cluster signs its projected service account tokens and publishes
the keys at its issuer (EKS: `oidc.eks.<region>.amazonaws.com/id/<id>`, public
even without an IAM OIDC provider); GitHub Actions does the same at
`token.actions.githubusercontent.com`. KubePosture accepts a token when one
enabled identity of the right scope names its issuer, audience, subject and
claims, and the signature checks out with that issuer's keys.

Keys are cached per JWKS URL. A failed refresh keeps serving the last keys it
got, so an issuer's brief outage does not stop imports or the gate; a token
signed with an unknown `kid` triggers one refresh (rate-limited).
"""
from __future__ import annotations

import json
import logging
import threading
import time
import urllib.request
from dataclasses import dataclass
from typing import Iterable

import jwt
from django.conf import settings
from django.utils import timezone

from core.cve.repos import glob_match

log = logging.getLogger("core.oidc")

ALGORITHMS = ["RS256", "ES256", "RS384", "ES384", "RS512", "ES512", "PS256"]
_MAX_DOC = 1 << 20
_LEEWAY = 30
_KID_REFRESH_EVERY = 60.0
_FAIL_FOR = 10.0


class OIDCError(Exception):
    """A token that is not accepted; the message is safe to log, never to return in full."""


@dataclass(frozen=True)
class Principal:
    """`request.auth` for a request authenticated by a workload identity."""

    identity_id: int
    name: str
    scope: str
    cluster: str
    may_record: bool
    subject: str
    claims: dict


def _fetch_json(url: str) -> dict:
    if not url.startswith("https://") and not getattr(settings, "OIDC_ALLOW_HTTP", False):
        raise OIDCError(f"{url}: https only")
    req = urllib.request.Request(url, headers={"User-Agent": "kubeposture-oidc", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=getattr(settings, "OIDC_HTTP_TIMEOUT", 5)) as resp:  # noqa: S310 — scheme checked above
        body = resp.read(_MAX_DOC + 1)
    if len(body) > _MAX_DOC:
        raise OIDCError(f"{url}: document over {_MAX_DOC} bytes")
    doc = json.loads(body)
    if not isinstance(doc, dict):
        raise OIDCError(f"{url}: not a JSON object")
    return doc


class _KeyCache:
    """Discovery documents and key sets, per issuer.

    A refresh that fails keeps the cached value and is tried again _KID_REFRESH_EVERY
    later, not on every request. With nothing cached, the failure itself is remembered
    for _FAIL_FOR: an issuer that is down costs one fetch per window, not one (and a
    worker held for its timeout) per request."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values: dict[tuple, tuple[float, object]] = {}
        self._tried: dict[tuple, float] = {}
        self._failed: dict[tuple, tuple[float, str]] = {}

    def clear(self) -> None:
        with self._lock:
            self._values.clear()
            self._tried.clear()
            self._failed.clear()

    def _get(self, key: tuple[str, str], fetch, *, force: bool = False):
        """`key`: (what is fetched, where from). `force`: refresh although the value is fresh."""
        ttl = getattr(settings, "OIDC_JWKS_CACHE_TTL", 3600)
        now = time.monotonic()
        with self._lock:
            hit = self._values.get(key)
            if hit and not force and now - hit[0] < ttl:
                return hit[1]
            tried = self._tried.get(key)
            if hit and tried is not None and now - tried < _KID_REFRESH_EVERY:
                return hit[1]
            failed = self._failed.get(key)
            if not hit and failed and now - failed[0] < _FAIL_FOR:
                raise OIDCError(failed[1])
            self._tried[key] = now
        try:
            value = fetch()
        except Exception as exc:  # network, JSON, mismatch
            if hit:
                log.warning("oidc.refresh_failed_using_cached", extra={"what": key[0], "url": key[1], "error": str(exc)})
                return hit[1]
            message = f"{key[1]}: {key[0]} failed: {exc}"
            with self._lock:
                self._failed[key] = (now, message)
            raise OIDCError(message) from exc
        with self._lock:
            self._values[key] = (now, value)
            self._failed.pop(key, None)
        return value

    def jwks_url(self, issuer: str) -> str:
        def fetch() -> str:
            doc = _fetch_json(issuer.rstrip("/") + "/.well-known/openid-configuration")
            if doc.get("issuer") != issuer or not isinstance(doc.get("jwks_uri"), str):
                raise OIDCError(f"the document names issuer {doc.get('issuer')!r}")
            return doc["jwks_uri"]

        return self._get(("discovery", issuer), fetch)

    def keys(self, url: str, *, force: bool = False) -> jwt.PyJWKSet:
        return self._get(("JWKS fetch", url), lambda: jwt.PyJWKSet.from_dict(_fetch_json(url)), force=force)


_cache = _KeyCache()


def _signing_key(identity, kid: str | None):
    if identity.jwks:
        keyset = jwt.PyJWKSet.from_dict(identity.jwks)
        return _pick(keyset, kid)
    url = identity.jwks_url or _cache.jwks_url(identity.issuer)
    key = _pick(_cache.keys(url), kid)
    if key is None:
        key = _pick(_cache.keys(url, force=True), kid)
    return key


def _pick(keyset: jwt.PyJWKSet, kid: str | None):
    keys = [k for k in keyset.keys if k.public_key_use in (None, "sig")]
    if kid is not None:
        keys = [k for k in keys if k.key_id == kid]
    return keys[0] if len(keys) == 1 or (kid is not None and keys) else None


def looks_like_jwt(token: str) -> bool:
    return token.count(".") == 2 and len(token) > 40


def _claims_match(wanted: dict, claims: dict) -> bool:
    for name, value in (wanted or {}).items():
        got = claims.get(name)
        if isinstance(got, (list, tuple)):
            if not any(glob_match(str(value), str(g)) for g in got):
                return False
        elif got is None or not glob_match(str(value), str(got)):
            return False
    return True


def verify(token: str, identities: Iterable) -> tuple[object, dict]:
    """→ (identity, claims) for the first identity the token satisfies, else OIDCError."""
    try:
        header = jwt.get_unverified_header(token)
        unverified = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as exc:
        raise OIDCError(f"malformed token: {exc}") from exc
    iss = unverified.get("iss")
    candidates = [i for i in identities if i.enabled and i.issuer == iss]
    if not candidates:
        raise OIDCError(f"no trusted identity for issuer {iss!r}")
    errors = []
    for identity in candidates:
        try:
            key = _signing_key(identity, header.get("kid"))
            if key is None:
                raise OIDCError(f"no key {header.get('kid')!r} at the issuer")
            claims = jwt.decode(
                token, key.key, algorithms=ALGORITHMS, audience=identity.audience, issuer=identity.issuer,
                leeway=_LEEWAY, options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except (jwt.PyJWTError, OIDCError) as exc:
            errors.append(f"{identity.name}: {exc}")
            continue
        if claims["exp"] - claims["iat"] > identity.max_lifetime_seconds:
            errors.append(f"{identity.name}: lifetime over {identity.max_lifetime_seconds}s")
            continue
        if not glob_match(identity.subject, str(claims.get("sub", ""))):
            errors.append(f"{identity.name}: subject does not match")
            continue
        if not _claims_match(identity.claims, claims):
            errors.append(f"{identity.name}: claims do not match")
            continue
        return identity, claims
    raise OIDCError("; ".join(errors))


def authenticate(token: str, scope: str) -> Principal:
    from core.models import TrustedIdentity

    identity, claims = verify(token, TrustedIdentity.objects.filter(scope=scope, enabled=True))
    now = timezone.now()
    if identity.last_used_at is None or (now - identity.last_used_at).total_seconds() > 60:
        TrustedIdentity.objects.filter(pk=identity.pk).update(last_used_at=now)
    return Principal(
        identity_id=identity.pk, name=identity.name, scope=identity.scope, cluster=identity.cluster,
        may_record=identity.may_record, subject=str(claims.get("sub", "")), claims=claims,
    )


def clear_cache() -> None:
    _cache.clear()

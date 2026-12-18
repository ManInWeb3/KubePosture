"""Proxy-forwarded JWT auth middleware.

Generic header-JWT auth for reverse-proxy front-ends that authenticate
users upstream and forward a signed JWT (Pomerium, oauth2-proxy in JWT
mode, Cloudflare Access, Authelia jwt mode, Traefik forward-auth + OIDC).

When ``JWT_AUTH_ENABLED`` is true, requests carrying a valid JWT in
``JWT_AUTH_HEADER`` are verified against ``JWT_AUTH_JWKS_URL`` and the
matching Django ``User`` is auto-created. Its role comes from
``core.access`` (the ``access`` configuration) at every login; with no
such configuration a new user is a ``viewer``. A session is started so
subsequent requests skip the verification cost.

Importer paths (``/api/v1/imports/``, ``/api/v1/cluster-metadata/``)
and probes (``/healthz``, ``/readyz``,
``/metrics``) bypass this middleware unconditionally.

Verification failures fall through silently so ``/accounts/login/``
password auth remains available as a break-glass path.
"""
from __future__ import annotations

import logging
import threading
import time

import jwt
from django.conf import settings
from django.contrib.auth import login
from django.contrib.auth.models import Group, User
from jwt import PyJWKClient, PyJWKClientError

from core import access

logger = logging.getLogger(__name__)


# Importer + probe paths that must never go through JWT auth.
BYPASS_PREFIXES: tuple[str, ...] = (
    "/api/v1/imports/",
    "/api/v1/cluster-metadata/",
    "/healthz",
    "/readyz",
    "/metrics",
)


class _JWKSCache:
    """Per-URL JWKS cache. PyJWKClient handles fetch + parse; we
    just bound its lifetime so key rotation eventually propagates."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # url -> (created_at, PyJWKClient)
        self._entries: dict[str, tuple[float, PyJWKClient]] = {}

    def get(self, url: str, ttl: int) -> PyJWKClient:
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(url)
            if entry is not None and (now - entry[0]) < ttl:
                return entry[1]
            # Explicit UA: Cloudflare-fronted JWKS endpoints 403 PyJWT's
            # default `Python-urllib/x.y`, failing every login silently.
            client = PyJWKClient(url, cache_keys=True, headers={"User-Agent": "kubeposture-jwt-auth"})
            self._entries[url] = (now, client)
            return client

    def invalidate(self, url: str) -> None:
        with self._lock:
            self._entries.pop(url, None)


_jwks_cache = _JWKSCache()


class ProxyJWTAuthMiddleware:
    """Verify proxy-forwarded JWTs and start a Django session."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not getattr(settings, "JWT_AUTH_ENABLED", False):
            return self.get_response(request)

        if request.path.startswith(BYPASS_PREFIXES):
            return self.get_response(request)

        if request.user.is_authenticated:
            return self.get_response(request)

        token = self._extract_token(request)
        if not token:
            return self.get_response(request)

        claims = self._verify(token)
        if claims is None:
            return self.get_response(request)

        try:
            user = _get_or_create_user(claims)
        except Exception:
            logger.exception("jwt_auth: user provisioning failed")
            return self.get_response(request)

        if user is None:
            logger.info("jwt_auth: refused, the access configuration gives this user no role")
            return self.get_response(request)
        # A deactivated account stays out even with a valid upstream JWT.
        if not user.is_active:
            logger.info("jwt_auth: refused inactive user id=%s", user.pk)
            return self.get_response(request)

        login(request, user)
        return self.get_response(request)

    # ── helpers ──

    @staticmethod
    def _extract_token(request) -> str | None:
        header_name: str = settings.JWT_AUTH_HEADER
        # Django stringifies HTTP headers as HTTP_<UPPER_UNDERSCORE>.
        meta_key = "HTTP_" + header_name.upper().replace("-", "_")
        raw = request.META.get(meta_key)
        if not raw:
            return None
        # Support both bare JWT and "Bearer <jwt>" framing (Authelia uses Bearer).
        if raw.lower().startswith("bearer "):
            return raw.split(None, 1)[1].strip() or None
        return raw.strip() or None

    def _verify(self, token: str) -> dict | None:
        jwks_url: str = settings.JWT_AUTH_JWKS_URL
        audience: str = settings.JWT_AUTH_AUDIENCE
        if not jwks_url or not audience:
            logger.warning("jwt_auth: JWT_AUTH_JWKS_URL/AUDIENCE not configured")
            return None

        ttl: int = settings.JWT_AUTH_JWKS_CACHE_TTL
        issuer: str = settings.JWT_AUTH_ISSUER or None

        for attempt in (1, 2):
            client = _jwks_cache.get(jwks_url, ttl)
            try:
                signing_key = client.get_signing_key_from_jwt(token)
                claims = jwt.decode(
                    token,
                    signing_key.key,
                    algorithms=["ES256", "RS256", "ES384", "RS384", "ES512", "RS512"],
                    audience=audience,
                    issuer=issuer,
                    options={"require": ["exp", "iat", "sub"]},
                )
                return claims
            except jwt.InvalidSignatureError:
                # Key may have rotated — invalidate cache and retry once.
                _jwks_cache.invalidate(jwks_url)
                if attempt == 2:
                    logger.warning("jwt_auth: signature invalid after JWKS refresh")
                    return None
            except (jwt.PyJWTError, PyJWKClientError) as exc:
                logger.warning("jwt_auth: verification failed: %s", exc)
                return None
        return None


def _get_or_create_user(claims: dict) -> User | None:
    """The user of a verified JWT, with the role the access configuration names.
    None: the configuration gives this email no role and no account exists."""
    email = (claims.get("email") or claims.get("sub") or "").lower().strip()
    if not email:
        raise ValueError("JWT has no email/sub claim")

    # The account SSO created (username = the JWT's email, which nobody edits) first;
    # then by email, but only accounts SSO did not create, so a user made with
    # `createsuperuser` under another username (e.g. "admin") and the same real email
    # is adopted, not duplicated. Another SSO account whose email field was changed is
    # never handed over.
    user = (User.objects.filter(username__iexact=email).first()
            or User.objects.filter(email__iexact=email).exclude(username__contains="@").first())
    if user is not None:
        access.apply(user)
        return user

    managed = access.managed()
    role = access.role_for(email) if managed else "viewer"
    if role is None:
        return None
    name = (claims.get("name") or "").strip()
    first, _, last = name.partition(" ")
    user = User.objects.create(
        username=email,
        email=email,
        first_name=first[:30],
        last_name=last[:30],
        is_active=True,
    )
    user.set_unusable_password()
    user.save(update_fields=["password"])
    if managed:
        access.apply(user)
    else:
        user.groups.add(Group.objects.get_or_create(name=role)[0])
    return user

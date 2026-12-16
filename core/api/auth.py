"""Auth for the importer and the gate.

Two ways in, both `Authorization: Bearer <…>`:

- An OIDC workload identity (`core.oidc`, `TrustedIdentity`): a projected
  service account token of a cluster (ingest), or a CI job's token (gate).
  An ingest identity bound to a cluster writes that cluster only.
- A named `IngestToken` (hashed bearer secret), ingest only, NOT bound to a
  cluster: the cluster comes from the payload's `cluster` field and is
  auto-registered on first observation (CLAUDE.md D2). `INGEST_TOKENS_ENABLED`
  false refuses them once every importer uses its identity.

On success `request.user` is anonymous and `request.auth` is the
`IngestToken` row or an `oidc.Principal`. Mismatched / missing payload
cluster → 400, a cluster outside the identity's binding → 403
(`require_cluster`).
"""
from __future__ import annotations

import hashlib
import logging
import re
import secrets

from django.conf import settings
from rest_framework import authentication, exceptions
from rest_framework.permissions import BasePermission

from core import oidc
from core.models import Cluster, IngestToken

log = logging.getLogger("core.api.auth")

# Names a new cluster may be registered under: DNS-style, ASCII. The name
# is rendered in URLs, HTML attributes and log lines.
CLUSTER_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", re.ASCII)


def hash_token(plain: str) -> str:
    return hashlib.sha256(plain.encode("utf-8")).hexdigest()


def generate_token() -> tuple[str, str]:
    """Returns (plain, hashed). Plain is shown once; hash is persisted."""
    plain = secrets.token_urlsafe(32)
    return plain, hash_token(plain)


class IngestBearerAuthentication(authentication.BaseAuthentication):
    keyword = "Bearer"

    def authenticate(self, request):
        header = authentication.get_authorization_header(request).decode("latin-1")
        if not header:
            return None
        parts = header.split()
        if len(parts) != 2 or parts[0] != self.keyword:
            return None
        plain = parts[1]
        if oidc.looks_like_jwt(plain):
            return None  # a workload identity token: WorkloadIdentityAuthentication's
        if not getattr(settings, "INGEST_TOKENS_ENABLED", True):
            raise exceptions.AuthenticationFailed("Ingest tokens are disabled; use the workload identity")
        token_row = (
            IngestToken.objects
            .filter(token_hash=hash_token(plain), revoked_at__isnull=True)
            .first()
        )
        if not token_row:
            raise exceptions.AuthenticationFailed("Invalid bearer token")
        # Mark used; coarse, no per-request lock contention concerns yet.
        from django.utils import timezone
        IngestToken.objects.filter(id=token_row.id).update(
            last_used_at=timezone.now(),
        )
        # request.user stays anonymous; request.auth carries the IngestToken.
        from django.contrib.auth.models import AnonymousUser
        return AnonymousUser(), token_row

    def authenticate_header(self, request):
        return self.keyword


class WorkloadIdentityAuthentication(authentication.BaseAuthentication):
    """A JWT bearer token verified against the enabled `TrustedIdentity` rows of `scope`."""

    keyword = "Bearer"
    scope = ""

    def authenticate(self, request):
        header = authentication.get_authorization_header(request).decode("latin-1")
        parts = header.split()
        if len(parts) != 2 or parts[0] != self.keyword or not oidc.looks_like_jwt(parts[1]):
            return None
        try:
            principal = oidc.authenticate(parts[1], self.scope)
        except oidc.OIDCError as exc:
            log.info("oidc.refused", extra={"scope": self.scope, "reason": str(exc)[:500]})
            raise exceptions.AuthenticationFailed("Token not accepted") from None
        from django.contrib.auth.models import AnonymousUser
        return AnonymousUser(), principal

    def authenticate_header(self, request):
        return self.keyword


class IngestIdentityAuthentication(WorkloadIdentityAuthentication):
    scope = "ingest"


class GateIdentityAuthentication(WorkloadIdentityAuthentication):
    scope = "gate"


INGEST_AUTHENTICATION = [IngestIdentityAuthentication, IngestBearerAuthentication]


def _principal(request, scope: str) -> oidc.Principal | None:
    auth = request.auth
    return auth if isinstance(auth, oidc.Principal) and auth.scope == scope else None


class IsIngestAuthenticated(BasePermission):
    """An ingest token, or a workload identity of scope ingest."""

    def has_permission(self, request, view):
        return isinstance(request.auth, IngestToken) or _principal(request, "ingest") is not None


class IsGateAuthenticated(BasePermission):
    """A workload identity of scope gate."""

    def has_permission(self, request, view):
        return _principal(request, "gate") is not None


def may_record(request) -> bool:
    p = _principal(request, "gate")
    return bool(p and p.may_record)


def check_cluster_binding(request, name: str) -> None:
    """403 when an ingest identity names a cluster other than the one it is bound to
    (an ingest identity with no cluster writes none)."""
    p = _principal(request, "ingest")
    if p is not None and p.cluster != name:
        log.warning("oidc.cluster_mismatch", extra={"identity": p.name, "bound": p.cluster, "named": name})
        raise exceptions.PermissionDenied(f"identity {p.name} may not write cluster {name!r}")


def require_cluster(request, payload_cluster_name: str) -> Cluster:
    """Resolve the cluster the request is targeting.

    The name comes from the payload. A static token may name any
    cluster; a workload identity only the one it is bound to
    (`check_cluster_binding`). Auto-registers the Cluster row if
    missing (CLAUDE.md D2 "Auto-registration"). Raises if the
    payload didn't supply a cluster name, or a new one is not
    `CLUSTER_NAME_RE`.
    """
    if not (isinstance(request.auth, IngestToken) or _principal(request, "ingest")):
        raise exceptions.NotAuthenticated()
    name = (payload_cluster_name or "").strip()
    if not name:
        raise exceptions.ValidationError(
            "payload field 'cluster' is required"
        )
    check_cluster_binding(request, name)
    cluster = Cluster.objects.filter(name=name).first()
    if cluster is not None:
        return cluster
    if not CLUSTER_NAME_RE.fullmatch(name):
        raise exceptions.ValidationError(
            "payload field 'cluster' must be letters, digits, '.', '_' or '-' "
            "(starting with a letter or digit, at most 253 characters)"
        )
    cluster, _ = Cluster.objects.get_or_create(name=name)
    return cluster

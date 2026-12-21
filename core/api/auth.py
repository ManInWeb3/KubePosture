"""Auth for the importer and the gate: an OIDC workload identity, sent as
`Authorization: Bearer <JWT>` and verified against the `TrustedIdentity` rows
(`core.oidc`). A projected service account token of a cluster for ingest, a CI
job's token for the gate, the policy repository's workflow for the policy API.
There are no static tokens.

An ingest identity writes only the cluster it is bound to; the cluster is
named by the payload's `cluster` field and auto-registered on first
observation (CLAUDE.md D2).

On success `request.user` is anonymous and `request.auth` is an
`oidc.Principal`. Mismatched / missing payload cluster → 400, a cluster
outside the identity's binding → 403 (`require_cluster`).
"""
from __future__ import annotations

import logging
import re

from rest_framework import authentication, exceptions
from rest_framework.permissions import BasePermission

from core import oidc
from core.models import Cluster

log = logging.getLogger("core.api.auth")

# Names a new cluster may be registered under: DNS-style, ASCII. The name
# is rendered in URLs, HTML attributes and log lines.
CLUSTER_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", re.ASCII)
# An ingest identity's binding that matches every cluster; not a valid cluster name.
ANY_CLUSTER = "*"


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


class PolicyIdentityAuthentication(WorkloadIdentityAuthentication):
    scope = "policy"


INGEST_AUTHENTICATION = [IngestIdentityAuthentication]


def _principal(request, scope: str) -> oidc.Principal | None:
    auth = request.auth
    return auth if isinstance(auth, oidc.Principal) and auth.scope == scope else None


class IsIngestAuthenticated(BasePermission):
    """A workload identity of scope ingest."""

    def has_permission(self, request, view):
        return _principal(request, "ingest") is not None


class IsGateAuthenticated(BasePermission):
    """A workload identity of scope gate."""

    def has_permission(self, request, view):
        return _principal(request, "gate") is not None


class IsPolicyAuthenticated(BasePermission):
    """A workload identity of scope policy: the policy repository's workflow."""

    def has_permission(self, request, view):
        return _principal(request, "policy") is not None


def may_push_policy(request) -> bool:
    p = _principal(request, "policy")
    return bool(p and p.may_record)


def may_record(request) -> bool:
    p = _principal(request, "gate")
    return bool(p and p.may_record)


def _bound_to(binding: str, name: str) -> bool:
    # ANY_CLUSTER is never accepted from configuration (sync_trusted_identities refuses it):
    # only the tests and the DEBUG-only `dev_ingest_token` command make such a row.
    return binding == name or binding == ANY_CLUSTER


def check_cluster_binding(request, name: str) -> None:
    """403 when an ingest identity names a cluster other than the one it is bound to
    (an ingest identity with no cluster writes none)."""
    p = _principal(request, "ingest")
    if p is not None and not _bound_to(p.cluster, name):
        log.warning("oidc.cluster_mismatch", extra={"identity": p.name, "bound": p.cluster, "named": name})
        raise exceptions.PermissionDenied(f"identity {p.name} may not write cluster {name!r}")


def require_cluster(request, payload_cluster_name: str) -> Cluster:
    """Resolve the cluster the request is targeting.

    The name comes from the payload; an identity may name only the
    cluster it is bound to (`check_cluster_binding`). Auto-registers the Cluster row if
    missing (CLAUDE.md D2 "Auto-registration"). Raises if the
    payload didn't supply a cluster name, or a new one is not
    `CLUSTER_NAME_RE`.
    """
    if not _principal(request, "ingest"):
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

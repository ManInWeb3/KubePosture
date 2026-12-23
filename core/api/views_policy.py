"""Policy API, push mode (KUBEPOSTURE_COMPONENT=gate or all; docs/supply-chain-policy.md).

The policy repository's workflow, a workload identity of scope policy:
- `POST gate/policy/snapshot/` {sha, ref, files: {path: text}}: the policy files of the commit
  on the repository's branch; checked and applied as a pulled commit is (core.policy). Needs
  an identity with may_record.
- `POST gate/policy/proposals/` {sha}: the pull requests to open for that commit, which must be
  the one in force (core.proposals.for_commit); the workflow opens, updates and closes them.

Refused (409) while KubePosture pulls the repository itself: one writer of the policy.

No exception's text reaches a response: the validators return what is wrong, and a refused
commit is answered with the reason recorded on the policy state.
"""
from __future__ import annotations

import logging
import re

from django.conf import settings
from rest_framework import status
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.response import Response

from core import policy, proposals
from core import policy_file as pf
from core import policy_repo as pr
from core.api.auth import IsPolicyAuthenticated, PolicyIdentityAuthentication, may_push_policy

log = logging.getLogger("core.policy")

_SHA = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


def _error(code: int, error: str, detail: str, **extra) -> Response:
    return Response({"error": error, "detail": detail, **extra}, status=code)


def _pull_mode() -> Response | None:
    if policy.pulls():
        return _error(status.HTTP_409_CONFLICT, "pull_mode",
                      "this KubePosture reads the repository itself (supplyChainPolicy.existingSecret): "
                      "it takes no pushes")
    return None


def _origin(request) -> str:
    """Why the token's repository or ref is not the configured one; '' when it is (or nothing to compare)."""
    claims = request.auth.claims
    url = getattr(settings, "POLICY_REPO_URL", "").strip()
    if url and "repository" in claims:
        owner, name = pr.parse_repo_url(url)
        if str(claims["repository"]).lower() != f"{owner}/{name}".lower():
            return f"the token's repository {claims['repository']!r} is not {owner}/{name}"
    want = f"refs/heads/{settings.POLICY_REPO_REF}"
    if "ref" in claims and claims["ref"] != want:
        return f"the token's ref {claims['ref']!r} is not {want}"
    return ""


_BAD_SHA = "sha: a full commit id (40 or 64 hex characters)"
_BAD_FILES = "files: an object {path: text}"


def _sha(value) -> str:
    """The commit id, lowercased; '' when it is not a full one."""
    sha = value.strip().lower() if isinstance(value, str) else ""
    return sha if _SHA.match(sha) else ""


def _files(value) -> tuple[dict[str, bytes], str]:
    """The pushed files and '', or {} and what is wrong."""
    if not isinstance(value, dict):
        return {}, _BAD_FILES
    if len(value) > pf.MAX_FILES + 3:
        return {}, f"files: more than {pf.MAX_FILES} components"
    out = {}
    for path, text in value.items():
        if not isinstance(path, str) or not isinstance(text, str):
            return {}, _BAD_FILES
        if not policy.is_policy_file(path):
            return {}, f"files: {path!r} is not a policy file (policy.yaml, global.yaml, components/)"
        data = text.encode("utf-8")
        problem = pr.file_problem(path, data)
        if problem:
            return {}, f"files: {problem}"
        out[path] = data
    return out, ""


def _not_in_force(sha: str) -> Response:
    state = policy.state()
    synced = state.sha if state else ""
    if not synced:
        return _error(status.HTTP_409_CONFLICT, "not_in_force", "no commit received yet: push the policy first", sha="")
    return _error(status.HTTP_409_CONFLICT, "not_in_force",
                  f"{sha[:12]} is not the commit in force ({synced[:12]}): push it first", sha=synced)


@api_view(["POST"])
@authentication_classes([PolicyIdentityAuthentication])
@permission_classes([IsPolicyAuthenticated])
def policy_snapshot(request):
    refused = _pull_mode()
    if refused:
        return refused
    if not may_push_policy(request):
        return _error(status.HTTP_403_FORBIDDEN, "forbidden", "this identity may not push the policy (may_record)")
    try:
        declared = int(request.META.get("CONTENT_LENGTH") or "")
    except ValueError:
        return _error(status.HTTP_411_LENGTH_REQUIRED, "length_required", "send Content-Length")
    if declared > settings.POLICY_PUSH_MAX_BODY_BYTES:
        return _error(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "too_large", "the policy is too large",
                      max_bytes=settings.POLICY_PUSH_MAX_BODY_BYTES)
    why = _origin(request)
    if why:
        return _error(status.HTTP_403_FORBIDDEN, "forbidden", why)
    body = request.data if isinstance(request.data, dict) else {}
    sha = _sha(body.get("sha"))
    if not sha:
        return _error(status.HTTP_400_BAD_REQUEST, "bad_request", _BAD_SHA)
    files, problem = _files(body.get("files"))
    if problem:
        return _error(status.HTTP_400_BAD_REQUEST, "bad_request", problem)
    try:
        out = policy.apply_pushed(files, sha)
    except policy.SyncError:
        reason = policy.last_error()  # recorded by apply_pushed, as the Gates page shows it
        log.warning("policy.push_refused", extra={"sha": sha, "identity": request.auth.name, "reason": reason[:500]})
        return _error(status.HTTP_422_UNPROCESSABLE_ENTITY, "invalid", reason)
    log.info("policy.pushed", extra={"sha": sha, "mode": out["mode"], "components": out["components"],
                                     "identity": request.auth.name})
    return Response(out)


@api_view(["POST"])
@authentication_classes([PolicyIdentityAuthentication])
@permission_classes([IsPolicyAuthenticated])
def policy_proposals(request):
    refused = _pull_mode()
    if refused:
        return refused
    why = _origin(request)
    if why:
        return _error(status.HTTP_403_FORBIDDEN, "forbidden", why)
    body = request.data if isinstance(request.data, dict) else {}
    sha = _sha(body.get("sha"))
    if not sha:
        return _error(status.HTTP_400_BAD_REQUEST, "bad_request", _BAD_SHA)
    try:
        out = proposals.for_commit(sha)
    except proposals.NotSynced:
        return _not_in_force(sha)
    log.info("policy.proposals", extra={"sha": sha, "proposals": len(out["proposals"]), "identity": request.auth.name})
    return Response(out)

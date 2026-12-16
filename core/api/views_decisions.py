"""CVE decisions by people (web, session auth). Members of `decisions.roles`
decide; an Immediate unit's decision needs a second member's approval
(core.gates, core.cve.decisions)."""
from __future__ import annotations

from rest_framework import status
from rest_framework.decorators import api_view
from rest_framework.response import Response

from core.cve import decisions
from core.cve.decisions import DecisionError
from core.models import UnitDecision


def _decision_json(d: UnitDecision) -> dict:
    return {"id": d.id, "unit": d.unit_key, "status": d.status, "expires": d.expires.isoformat(),
            "images": d.images, "band": d.band, "needs_approval": d.needs_approval,
            "approved_by": d.approved_by, "by": d.decided_by}


def _refused(exc: DecisionError) -> Response:
    return Response({"error": "bad_request", "detail": exc.detail}, status=status.HTTP_400_BAD_REQUEST)


_FORBIDDEN = {"error": "forbidden", "detail": "not a member of decisions.roles"}


@api_view(["POST"])
def decision_create(request):
    """{units: [keys], status, expires: YYYY-MM-DD, reason, release_id?: candidate id}"""
    if not decisions.can_decide(request.user):
        return Response(_FORBIDDEN, status=status.HTTP_403_FORBIDDEN)
    body = request.data if isinstance(request.data, dict) else {}
    try:
        done = decisions.decide(request.user, body.get("units"), body.get("status"), body.get("expires"),
                                str(body.get("reason") or ""), release_id=body.get("release_id"))
    except DecisionError as exc:
        return _refused(exc)
    return Response({"decided": [_decision_json(d) for d in done["made"]]}, status=status.HTTP_201_CREATED)


@api_view(["POST"])
def decision_approve(request, pk: int):
    if not decisions.can_decide(request.user):
        return Response(_FORBIDDEN, status=status.HTTP_403_FORBIDDEN)
    d = UnitDecision.objects.filter(pk=pk).first()
    if d is None:
        return Response({"error": "not_found"}, status=status.HTTP_404_NOT_FOUND)
    try:
        decisions.approve(d, request.user)
    except DecisionError as exc:
        return _refused(exc)
    return Response({"approved": _decision_json(d)})

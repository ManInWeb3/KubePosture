"""Gate API (KUBEPOSTURE_COMPONENT=gate or all). Bearer: a CI job's workload
identity of scope gate; recording needs one with may_record. docs/gate.md."""
from __future__ import annotations

import logging

from django.conf import settings
from rest_framework import status
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.response import Response

from core import gates
from core.api.auth import GateIdentityAuthentication, IsGateAuthenticated, may_record
from core.cve import gate
from core.models import CandidateRelease
from core.urgency import SCORER_VERSION

log = logging.getLogger("core.gate")


def _bad(detail: str) -> Response:
    return Response({"error": "bad_request", "detail": detail}, status=status.HTTP_400_BAD_REQUEST)


@api_view(["GET"])
@authentication_classes([GateIdentityAuthentication])
@permission_classes([IsGateAuthenticated])
def gate_config(request):
    cfg = gates.config()
    return Response({"config": cfg, "hash": gates.config_hash(cfg), "scorer_version": SCORER_VERSION})


@api_view(["POST"])
@authentication_classes([GateIdentityAuthentication])
@permission_classes([IsGateAuthenticated])
def gate_evaluate(request):
    # Before the body is read: the parser would take whatever is sent.
    try:
        declared = int(request.META.get("CONTENT_LENGTH") or "")
    except ValueError:
        return Response({"error": "length_required", "detail": "send Content-Length"},
                        status=status.HTTP_411_LENGTH_REQUIRED)
    if declared > settings.GATE_MAX_BODY_BYTES:
        return Response({"error": "too_large", "max_bytes": settings.GATE_MAX_BODY_BYTES},
                        status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
    try:
        req = gate.parse_request(request.data)
    except gate.GateInputError as exc:
        return _bad(exc.detail)
    recorder = may_record(request)
    if not req["dry_run"] and not recorder:
        return Response({"error": "forbidden", "detail": "this identity may only send dry runs"},
                        status=status.HTTP_403_FORBIDDEN)
    # `closes` lists the target environment's open findings: only for an identity trusted to record.
    result = gate.evaluate(req, full=recorder)
    release = None
    if not req["dry_run"]:
        release = gate.record(req, result, identity=request.auth.name)
    log.info("gate.evaluated", extra={
        "source": req["source"], "version": req["version"], "verdict": result["verdict"],
        "blocking": len(result["blocking"]), "would_block": len(result["would_block"]), "mode": result["mode"],
        "dry_run": req["dry_run"], "break_glass": req["break_glass"],
        "identity": request.auth.name,
    })
    body = gate.public(result)
    body["release"] = gate.release_dict(release) if release else None
    return Response(body)


@api_view(["POST"])
@authentication_classes([GateIdentityAuthentication])
@permission_classes([IsGateAuthenticated])
def gate_pushed(request):
    if not may_record(request):
        return Response({"error": "forbidden", "detail": "this identity may not record"},
                        status=status.HTTP_403_FORBIDDEN)
    try:
        release = gate.pushed(request.data)
    except gate.GateInputError as exc:
        return _bad(exc.detail)
    except CandidateRelease.DoesNotExist:
        return Response({"error": "not_found", "detail": "never evaluated"}, status=status.HTTP_404_NOT_FOUND)
    return Response({"release": gate.release_dict(release)})


@api_view(["POST"])
@authentication_classes([GateIdentityAuthentication])
@permission_classes([IsGateAuthenticated])
def gate_check(request):
    """Any gate identity, dry-run ones included: it records nothing (core.cve.check)."""
    from core.cve import check

    try:
        req = check.parse(request.data)
    except gate.GateInputError as exc:
        return _bad(exc.detail)
    result = check.check(req)
    log.info("gate.checked", extra={"env": req["env"], "verdict": result["verdict"], "items": len(result["items"]),
                                    "identity": request.auth.name})
    return Response(result)


@api_view(["GET"])
@authentication_classes([GateIdentityAuthentication])
@permission_classes([IsGateAuthenticated])
def gate_report(request):
    name = (request.query_params.get("name") or "").strip()
    version = (request.query_params.get("version") or "").strip()
    env = (request.query_params.get("env") or "prod").strip()
    if not name or not version or len(name) > 512 or len(version) > 128:
        return _bad("name and version are required")
    try:
        return Response(gate.report(name, version, env))
    except gate.GateInputError as exc:
        return _bad(exc.detail)

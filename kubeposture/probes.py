"""Liveness and readiness probes, served by every component."""
import logging

from django.db import connection
from django.http import JsonResponse


def healthz(request):
    """Liveness probe — process is up."""
    return JsonResponse({"status": "ok"})


def readyz(request):
    """Readiness probe — DB reachable."""
    try:
        # A real query, not ensure_connection(): with CONN_MAX_AGE the
        # connection is reused and ensure_connection() is a no-op on it.
        with connection.cursor() as cur:
            cur.execute("SELECT 1")
        return JsonResponse({"status": "ok"})
    except Exception:  # pragma: no cover — DB rarely down in dev
        # Unauthenticated endpoint: log the driver error (it carries
        # host / user / dbname) instead of returning it.
        logging.getLogger("kubeposture.readyz").exception("readyz: database unreachable")
        return JsonResponse({"status": "error", "detail": "database unreachable"}, status=503)

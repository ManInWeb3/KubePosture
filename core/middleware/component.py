"""`/metrics` on its own port (settings.METRICS_PORT).

gunicorn binds the metrics port as a second listener of the same workers, so
the split is made here, on the port the connection actually arrived at (the
socket, never the Host header): the metrics port answers `/metrics` and the
probes only, every other port answers everything but `/metrics`. Without
gunicorn (runserver, tests) the port is unknown and nothing is filtered.
"""
from __future__ import annotations

from django.conf import settings
from django.http import HttpResponseNotFound

_ON_METRICS_PORT = ("/metrics", "/healthz", "/readyz")


def local_port(request) -> int | None:
    sock = request.META.get("gunicorn.socket")
    if sock is None:
        return None
    try:
        return int(sock.getsockname()[1])
    except (OSError, IndexError, TypeError, ValueError):
        return None


class MetricsPortMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        port = getattr(settings, "METRICS_PORT", 0)
        if port:
            local = local_port(request)
            if local is not None:
                on_metrics = local == port
                if on_metrics and request.path not in _ON_METRICS_PORT:
                    return HttpResponseNotFound()
                if not on_metrics and request.path == "/metrics":
                    return HttpResponseNotFound()
        return self.get_response(request)

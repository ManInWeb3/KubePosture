"""Top-level URL routing for KUBEPOSTURE_COMPONENT=all: every route in one process."""
from django.urls import include, path

from kubeposture.url_parts import metrics, people, probes, ui

urlpatterns = [
    *people,
    path("api/v1/", include("core.api.urls")),
    *probes,
    *metrics,
    *ui,
]

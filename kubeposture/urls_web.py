"""KUBEPOSTURE_COMPONENT=web: the UI, the read API, admin and login (people)."""
from django.urls import include, path

from kubeposture.url_parts import metrics, people, probes, ui

urlpatterns = [
    *people,
    path("api/v1/", include("core.api.urls_read")),
    *probes,
    *metrics,
    *ui,
]

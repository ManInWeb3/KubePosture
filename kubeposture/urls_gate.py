"""KUBEPOSTURE_COMPONENT=gate: the gate API (CI pipelines) and the probes, nothing else."""
from django.urls import include, path

from kubeposture.url_parts import metrics_on_its_port, probes

urlpatterns = [
    path("api/v1/", include("core.api.urls_gate")),
    *probes,
    *metrics_on_its_port,
]

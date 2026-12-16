"""KUBEPOSTURE_COMPONENT=ingest: the importer API and the probes, nothing else."""
from django.urls import include, path

from kubeposture.url_parts import metrics_on_its_port, probes

urlpatterns = [
    path("api/v1/", include("core.api.urls_ingest")),
    *probes,
    *metrics_on_its_port,
]

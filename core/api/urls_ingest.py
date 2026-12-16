"""Ingest routes (bearer: a cluster's workload identity or an ingest token).
The literal `imports/pending/…` routes must precede the `imports/<import_id>/…` ones."""
from django.urls import path

from core.api import views, views_bundles

urlpatterns = [
    path("imports/pending/", views.imports_pending),
    path("imports/pending/clear/", views.imports_pending_clear),
    path("imports/<str:import_id>/bundles/<str:kind>/", views_bundles.bundle_upload),
    path("imports/<str:import_id>/commit/", views_bundles.import_commit),
    path("imports/<str:import_id>/abort/", views_bundles.import_abort),
    path("cluster-metadata/sync/", views.cluster_metadata_sync),
]

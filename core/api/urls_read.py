"""Read API and CVE decisions (session auth — IsAuthenticated default)."""
from django.urls import path

from core.api import views_decisions, views_read, views_snapshot

urlpatterns = [
    path("clusters/", views_read.ClusterListView.as_view(), name="cluster-list"),
    path("clusters/<int:pk>/", views_read.ClusterDetailView.as_view(), name="cluster-detail"),
    path("namespaces/", views_read.NamespaceListView.as_view(), name="namespace-list"),
    path("namespaces/<int:pk>/", views_read.NamespaceDetailView.as_view(), name="namespace-detail"),
    path("workloads/", views_read.WorkloadListView.as_view(), name="workload-list"),
    path("workloads/<int:pk>/", views_read.WorkloadDetailView.as_view(), name="workload-detail"),
    path("findings/", views_read.FindingListView.as_view(), name="finding-list"),
    path("findings/<int:pk>/", views_read.FindingDetailView.as_view(), name="finding-detail"),
    path("images/", views_read.ImageListView.as_view(), name="image-list"),
    path("images/<str:digest>/", views_read.ImageDetailView.as_view(), name="image-detail"),
    path("sbom/search/", views_read.SbomSearchView.as_view(), name="sbom-search"),
    # Snapshot trends
    path("snapshots/series/", views_snapshot.SnapshotSeriesView.as_view(), name="snapshot-series"),
    # CVE decisions (roles per band, docs/gate.md)
    path("cve/decisions/", views_decisions.decision_create, name="cve-decision-create"),
    path("cve/decisions/<int:pk>/approve/", views_decisions.decision_approve, name="cve-decision-approve"),
]

"""UI URL routing.

`/` redirects to `/workloads/` — the Workloads list is the primary
landing per [Architecture/dev_docs/08-ui.md §1](Architecture/dev_docs/08-ui.md#L100).
A dashboard takes the root slot in a later slice.

Workload detail lives at `/workloads/<kind>/<name>/`, multi-cluster-
aggregating with optional `?cluster=<name>` narrowing.
"""
from __future__ import annotations

from django.urls import path
from django.views.generic import RedirectView

from core.views_access import IdentityDetailView, IdentityListView, UserListView
from core.views_gates import (
    CandidateDetailView,
    CandidateListView,
    GatesView,
    ProposalsView,
    QuarantineView,
    SourcesView,
)
from core.views_ui import (
    ClusterDeleteView,
    ClusterDetailView,
    ClusterListView,
    ClusterReimportView,
    ComponentDetailPanelView,
    ComponentsListView,
    FindingDetailPanelView,
    FindingsListView,
    ImageDetailView,
    ImagesListView,
    NamespaceResetAutoView,
    NamespaceToggleView,
    PreviewFindingDetailPanelView,
    ProfileView,
    RootRedirectView,
    WorkloadDetailView,
    WorkloadsListView,
)

urlpatterns = [
    path("", RootRedirectView.as_view(), name="root"),
    path("gates/", GatesView.as_view(), name="gates"),
    path("gates/candidates/", CandidateListView.as_view(), name="gates-candidates"),
    path("gates/candidates/<int:pk>/", CandidateDetailView.as_view(), name="gates-candidate"),
    path("gates/sources/", SourcesView.as_view(), name="gates-sources"),
    path("gates/quarantine/", QuarantineView.as_view(), name="gates-quarantine"),
    path("gates/proposals/", ProposalsView.as_view(), name="gates-proposals"),
    path("workloads/", WorkloadsListView.as_view(), name="workloads-list"),
    path(
        "workloads/<str:kind>/<str:name>/",
        WorkloadDetailView.as_view(),
        name="workloads-detail",
    ),

    path("images/", ImagesListView.as_view(), name="images-list"),
    path(
        "images/<str:digest>/",
        ImageDetailView.as_view(),
        name="images-detail",
    ),

    path("findings/", FindingsListView.as_view(), name="findings-list"),
    path(
        "findings/<int:pk>/panel/",
        FindingDetailPanelView.as_view(),
        name="findings-detail-panel",
    ),
    path(
        "findings/preview/<int:workload_id>/<str:candidate_id>/<int:idx>/panel/",
        PreviewFindingDetailPanelView.as_view(),
        name="preview-finding-detail-panel",
    ),
    path("components/", ComponentsListView.as_view(), name="components-list"),
    path(
        "components/detail/",
        ComponentDetailPanelView.as_view(),
        name="components-detail-panel",
    ),
    path("clusters/", ClusterListView.as_view(), name="cluster-list"),
    path("clusters/<int:pk>/", ClusterDetailView.as_view(), name="cluster-detail"),
    path(
        "clusters/<int:pk>/re-import/",
        ClusterReimportView.as_view(),
        name="cluster-reimport",
    ),
    path(
        "clusters/<int:pk>/delete/",
        ClusterDeleteView.as_view(),
        name="cluster-delete",
    ),
    path(
        "clusters/<int:cluster_pk>/namespaces/<int:ns_pk>/toggle/",
        NamespaceToggleView.as_view(),
        name="namespace-toggle",
    ),
    path(
        "clusters/<int:cluster_pk>/namespaces/<int:ns_pk>/reset-auto/",
        NamespaceResetAutoView.as_view(),
        name="namespace-reset-auto",
    ),
    path("profile/", ProfileView.as_view(), name="profile"),

    # Access (admin-only, read-only): users and service accounts, both from configuration.
    path("access/users/", UserListView.as_view(), name="user-list"),
    path("access/service-accounts/", IdentityListView.as_view(), name="identity-list"),
    path("access/service-accounts/<int:pk>/", IdentityDetailView.as_view(), name="identity-detail"),
    path("access/tokens/", RedirectView.as_view(pattern_name="identity-list", permanent=False)),
]

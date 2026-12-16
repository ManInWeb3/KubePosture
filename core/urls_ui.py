"""UI URL routing.

`/` redirects to `/workloads/` — the Workloads list is the primary
landing per [Architecture/dev_docs/08-ui.md §1](Architecture/dev_docs/08-ui.md#L100).
A dashboard takes the root slot in a later slice.

Workload detail lives at `/workloads/<kind>/<name>/`, multi-cluster-
aggregating with optional `?cluster=<name>` narrowing.
"""
from __future__ import annotations

from django.urls import path

from core.views_gates import CandidateDetailView, CandidateListView, DecisionApproveView, GatesView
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
    TokenCreateView,
    TokenDeleteView,
    TokenListView,
    TokenRegenerateView,
    UserCreateView,
    UserEditView,
    UserListView,
    UserToggleActiveView,
    WorkloadDetailView,
    WorkloadsListView,
)

urlpatterns = [
    path("", RootRedirectView.as_view(), name="root"),
    path("gates/", GatesView.as_view(), name="gates"),
    path("gates/candidates/", CandidateListView.as_view(), name="gates-candidates"),
    path("gates/candidates/<int:pk>/", CandidateDetailView.as_view(), name="gates-candidate"),
    path("gates/decisions/<int:pk>/approve/", DecisionApproveView.as_view(), name="gates-decision-approve"),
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

    # Access (admin-only) — users + ingest tokens.
    path("access/users/", UserListView.as_view(), name="user-list"),
    path("access/users/new/", UserCreateView.as_view(), name="user-create"),
    path("access/users/<int:pk>/edit/", UserEditView.as_view(), name="user-edit"),
    path(
        "access/users/<int:pk>/toggle-active/",
        UserToggleActiveView.as_view(),
        name="user-toggle-active",
    ),
    path("access/tokens/", TokenListView.as_view(), name="token-list"),
    path("access/tokens/create/", TokenCreateView.as_view(), name="token-create"),
    path(
        "access/tokens/<int:pk>/regenerate/",
        TokenRegenerateView.as_view(),
        name="token-regenerate",
    ),
    path(
        "access/tokens/<int:pk>/delete/",
        TokenDeleteView.as_view(),
        name="token-delete",
    ),
]

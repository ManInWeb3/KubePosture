"""The cluster metadata form (admin only) must reject values the priority
tree doesn't know. The Access pages themselves are read-only: test_access.py."""
from __future__ import annotations

import pytest
from django.contrib.auth.models import Group, User
from django.urls import reverse

from core.constants import Environment
from core.models import Cluster, Snapshot


@pytest.fixture(autouse=True)
def _role_groups(db):
    for name in ("viewer", "SecEngineer", "admin"):
        Group.objects.get_or_create(name=name)


@pytest.fixture
def admin_user(db):
    u = User.objects.create_user(username="group-admin", password="x")
    u.groups.add(Group.objects.get(name="admin"))
    return u


@pytest.fixture
def superuser(db):
    return User.objects.create_superuser(username="root", password="x")


@pytest.fixture
def viewer(db):
    viewer_group, _ = Group.objects.get_or_create(name="viewer")
    u = User.objects.create_user(username="viewer-1", password="x")
    u.groups.add(viewer_group)
    return u


# ── cluster metadata form ────────────────────────────────────────


@pytest.fixture
def cluster(db):
    return Cluster.objects.create(name="c-meta", environment=Environment.DEV.value)


def test_cluster_environment_must_be_a_known_value(client, admin_user, cluster):
    client.force_login(admin_user)
    resp = client.post(reverse("cluster-detail", args=[cluster.pk]), {"environment": "foo"})
    assert resp.status_code == 302
    cluster.refresh_from_db()
    assert cluster.environment == Environment.DEV.value
    assert cluster.environment_is_manual is False


def test_cluster_environment_edit_is_snapshot_bracketed(client, admin_user, cluster):
    client.force_login(admin_user)
    resp = client.post(reverse("cluster-detail", args=[cluster.pk]), {"environment": "prod"})
    assert resp.status_code == 302
    cluster.refresh_from_db()
    assert cluster.environment == Environment.PROD.value and cluster.environment_is_manual
    assert Snapshot.objects.filter(cluster=cluster, scope_kind="cluster").count() == 2, (
        "pre + post rows, like the admin path"
    )


# ── cluster detail: rollup card + namespace active-finding counts ──


def test_cluster_detail_rollup_and_namespace_counts(client, admin_user, cluster):
    from core.constants import Severity
    from core.models import Finding, Namespace, Workload

    exposed = Namespace.objects.create(cluster=cluster, name="edge", internet_exposed=True)
    quiet = Namespace.objects.create(cluster=cluster, name="quiet")
    live = Workload.objects.create(cluster=cluster, namespace=exposed, kind="Deployment",
                                   name="api", deployed=True)
    gone = Workload.objects.create(cluster=cluster, namespace=quiet, kind="Deployment",
                                   name="old", deployed=False)
    for i, w in enumerate((live, live, gone)):
        Finding.objects.create(cluster=cluster, workload=w, source="trivy", category="vulnerability",
                               vuln_id=f"CVE-2024-{i}", title="t", severity=Severity.HIGH.value,
                               hash_code=f"h{i}")

    client.force_login(admin_user)
    resp = client.get(reverse("cluster-detail", args=[cluster.pk]))

    assert resp.status_code == 200
    assert resp.context["has_public_exposure"] is True
    assert resp.context["has_sensitive_data"] is False
    counts = {ns.name: ns.finding_count for ns in resp.context["namespaces"]}
    assert counts == {"edge": 2, "quiet": 0}, "undeployed workloads' findings are not active"

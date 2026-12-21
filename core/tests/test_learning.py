"""Learning sources from imports and gate requests (core.learning)."""
from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from core import learning
from core.constants import Environment
from core.models import Artifact, Cluster, LearnedSource
from core.parsers import inventory as inv
from core.tests.parsers.test_inventory_parser import _envelope, _ns

DIG = "sha256:" + "a" * 64


def _app(name, ns, image, labels, digest=None):
    """A Deployment, its ReplicaSet and a running Pod with a digest (one per image)."""
    import hashlib

    digest = digest or "sha256:" + hashlib.sha256(image.encode()).hexdigest()
    tmpl = {"metadata": {"labels": labels}, "spec": {"containers": [{"name": "app", "image": image}]}}
    dep = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": ns},
           "spec": {"selector": {"matchLabels": labels}, "template": tmpl}}
    rs = {"apiVersion": "apps/v1", "kind": "ReplicaSet",
          "metadata": {"name": f"{name}-rs", "namespace": ns, "labels": labels, "ownerReferences": [
              {"apiVersion": "apps/v1", "kind": "Deployment", "name": name, "controller": True}]},
          "spec": {"template": tmpl}}
    pod = {"apiVersion": "v1", "kind": "Pod",
           "metadata": {"name": f"{name}-p", "namespace": ns, "labels": labels, "ownerReferences": [
               {"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": f"{name}-rs", "controller": True}]},
           "spec": {"containers": [{"name": "app", "image": image}]},
           "status": {"phase": "Running", "containerStatuses": [
               {"name": "app", "image": image, "imageID": f"{image.split(':')[0]}@{digest}", "ready": True}]}}
    return dep, rs, pod


APPLICATION = {
    "apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
    "metadata": {"name": "cert-manager", "namespace": "argocd"},
    "spec": {"source": {"repoURL": "https://charts.example.org", "chart": "cert-manager", "targetRevision": "1.16.2",
                        "helm": {"releaseName": "cm"}},
             "destination": {"namespace": "cert-manager"}},
}
MULTI = {
    "apiVersion": "argoproj.io/v1alpha1", "kind": "Application", "metadata": {"name": "web", "namespace": "argocd"},
    "spec": {"sources": [{"repoURL": "ghcr.io/up/charts", "chart": "web", "targetRevision": "2.0.0"},
                         {"repoURL": "https://git.example.org/gitops.git", "targetRevision": "main"}],
             "destination": {"namespace": "web"}},
}
HELMREPO = {"apiVersion": "source.toolkit.fluxcd.io/v1", "kind": "HelmRepository",
            "metadata": {"name": "podinfo", "namespace": "flux-system"}, "spec": {"url": "https://stefanprodan.github.io/podinfo"}}
OCIREPO = {"apiVersion": "source.toolkit.fluxcd.io/v1beta2", "kind": "OCIRepository",
           "metadata": {"name": "redis", "namespace": "flux-system"}, "spec": {"url": "oci://registry-1.docker.io/bitnamicharts/redis"}}
HR = {"apiVersion": "helm.toolkit.fluxcd.io/v2", "kind": "HelmRelease", "metadata": {"name": "podinfo", "namespace": "apps"},
      "spec": {"chart": {"spec": {"chart": "podinfo", "version": "6.x",
                                  "sourceRef": {"kind": "HelmRepository", "name": "podinfo", "namespace": "flux-system"}}}},
      "status": {"history": [{"chartName": "podinfo", "chartVersion": "6.7.1"}]}}
HR_OCI = {"apiVersion": "helm.toolkit.fluxcd.io/v2", "kind": "HelmRelease", "metadata": {"name": "cache", "namespace": "apps"},
          "spec": {"chartRef": {"kind": "OCIRepository", "name": "redis", "namespace": "flux-system"}, "releaseName": "cache"}}
HR_ORPHAN = {"apiVersion": "helm.toolkit.fluxcd.io/v2", "kind": "HelmRelease", "metadata": {"name": "x", "namespace": "apps"},
             "spec": {"chart": {"spec": {"chart": "x", "sourceRef": {"kind": "HelmRepository", "name": "missing"}}}}}


def _import(cluster, *items):
    started = timezone.now()
    st = inv.parse_envelope(_envelope(*items), cluster)
    inv.persist(st, mark_started_at=started)
    return st, learning.learn_import(cluster, list(st.workloads.values()), st.gitops, since=started)


def test_names_and_chart_labels():
    assert learning.tool_name("Cert Manager!") == "cert-manager" and learning.tool_name("") == "unnamed"
    assert learning.tool_for({"app.kubernetes.io/instance": "cm"}, "x") == "cm"
    assert learning.tool_for({}, "Api") == "api"
    assert learning.chart_from_label("cert-manager-v1.16.2") == "cert-manager"
    assert learning.chart_from_label("kube-prometheus-stack-65.1.0") == "kube-prometheus-stack"


def test_gitops_charts_from_argo_and_flux():
    out = learning.gitops_charts([APPLICATION, MULTI, HELMREPO, OCIREPO, HR, HR_OCI, HR_ORPHAN, {"kind": "Application"}])
    assert [(c["chart"], c["version"], c["namespace"], c["release"]) for c in out] == [
        ("https://charts.example.org/cert-manager", "1.16.2", "cert-manager", "cm"),
        ("ghcr.io/up/charts/web", "2.0.0", "web", "web"),
        ("https://stefanprodan.github.io/podinfo/podinfo", "6.7.1", "apps", "podinfo"),
        ("oci://registry-1.docker.io/bitnamicharts/redis", "", "apps", "cache"),
    ]


@pytest.mark.django_db
def test_import_learns_images_by_label_and_joins_charts():
    c = Cluster.objects.create(name="prod-1", environment=Environment.PROD.value)
    st, out = _import(
        c, _ns("cert-manager"), _ns("web"), _ns("other"),
        *_app("cm-controller", "cert-manager", "quay.io/example/cert-manager-controller:v1.16.2",
              {"app.kubernetes.io/name": "cert-manager", "app.kubernetes.io/instance": "cm",
               "helm.sh/chart": "cert-manager-v1.16.2"}),
        *_app("web", "web", "ghcr.io/up/web:2", {"app.kubernetes.io/instance": "web"}),
        *_app("lonely", "other", "nginx:1.27", {"helm.sh/chart": "lonely-0.1.0"}),
        APPLICATION, MULTI,
    )
    assert st.unknown_kind_skipped == 0 and len(st.gitops) == 2
    rows = set(LearnedSource.objects.values_list("tool", "kind", "pattern", "via"))
    assert rows == {
        ("cert-manager", "image", "quay.io/example/cert-manager-controller", "import"),
        ("cert-manager", "chart", "https://charts.example.org/cert-manager", "gitops"),   # joined by namespace + instance
        ("web", "image", "ghcr.io/up/web", "import"),
        ("web", "chart", "ghcr.io/up/charts/web", "gitops"),
        ("lonely", "image", "docker.io/library/nginx", "import"),
        ("lonely", "chart", "lonely", "label"),                                            # repository unknown
    }
    assert out["new_digests"] == 3 and set(Artifact.objects.filter(kind="image").values_list("first_seen_via", flat=True)) == {"import"}
    assert Artifact.objects.filter(kind="chart", repository="https://charts.example.org/cert-manager",
                                   version="1.16.2").exists()
    # A second import keeps the first sighting and adds clusters.
    first = LearnedSource.objects.get(tool="web", kind="image").first_seen
    c2 = Cluster.objects.create(name="stg-1", environment=Environment.STAGING.value)
    _import(c2, _ns("web"), *_app("web", "web", "ghcr.io/up/web:2", {"app.kubernetes.io/instance": "web"}))
    row = LearnedSource.objects.get(tool="web", kind="image")
    assert row.first_seen == first and row.clusters == ["prod-1", "stg-1"]


@pytest.mark.django_db
def test_a_label_source_is_improved_by_a_better_one():
    now = timezone.now()
    LearnedSource.objects.create(tool="t", kind="chart", pattern="p", via="label", first_seen=now - timedelta(days=1),
                                 last_seen=now - timedelta(days=1))
    learning._upsert({("t", "chart", "p"): ("gitops", {"c"})}, now)
    assert LearnedSource.objects.get().via == "gitops"
    assert learning._upsert({}, now) == 0


@pytest.mark.django_db
def test_gate_requests_are_learned_and_listed_ones_left_out():
    from core.tests.policy_helpers import component, set_policy

    req = {"kind": "chart", "source": "https://charts.example.org/web/", "images": [{"repository": "ghcr.io/up/web"}]}
    assert learning.learn_gate(req) == 2
    req = {"kind": "image", "source": "ghcr.io/up/api", "images": [{"repository": "ghcr.io/up/api"}]}
    assert learning.learn_gate(req) == 1
    assert set(learning.learned()) == {"web", "api"}
    set_policy()
    component("web", charts=["https://charts.example.org/web"], images=["ghcr.io/up/*"])
    from core import policy

    assert set(learning.learned(listed=policy.current())) == set()


@pytest.mark.django_db
def test_ingest_never_fails_on_learning(monkeypatch):
    from core.services import ingest

    def boom(*a, **k):
        raise RuntimeError("x")

    monkeypatch.setattr(learning, "learn_import", boom)
    c = Cluster.objects.create(name="prod-1", environment=Environment.PROD.value)
    from core.models import IngestQueue

    item = IngestQueue.objects.create(cluster_name=c.name, kind="inventory", raw_json=_envelope(_ns("a")),
                                      import_id="i1")
    counters = ingest._process_inventory(item)
    assert "learned" not in counters and counters["namespaces"] == 1
    from core.models import Namespace

    assert Namespace.objects.filter(cluster=c, name="a").exists()      # the import's transaction survived

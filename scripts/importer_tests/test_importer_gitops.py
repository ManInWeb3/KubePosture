"""learn.gitops: Argo CD Applications and Flux HelmReleases /
HelmRepositories / OCIRepositories ride in the inventory envelope,
trimmed to an allow-list (Helm values never leave the cluster)."""
from __future__ import annotations

import copy
import gzip
import json
from pathlib import Path

import pytest
from kubeposture_importer import cli
from kubeposture_importer.trim import trim_gitops

from .fixtures_builders import SHA_A, deployment_chain, namespace
from .test_importer_http_upload import FakeNet, _Resp

SECRET = "s3cr3t-do-not-ship"
_NOISE_MD = {
    "uid": "0b5c7e1e-0000-4000-8000-000000000001", "resourceVersion": "123456", "generation": 4,
    "creationTimestamp": "2026-01-01T00:00:00Z", "managedFields": [{"manager": "argocd-controller"}],
}

# ── realistic captured objects ─────────────────────────────────────

APP_HELM = {
    "apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
    "metadata": {
        "name": "ingress-nginx", "namespace": "argocd", **_NOISE_MD,
        "labels": {"team": "platform"},
        "annotations": {
            "kubectl.kubernetes.io/last-applied-configuration": json.dumps({"password": SECRET}),
            "notifications.argoproj.io/subscribe.on-sync-failed.slack": "alerts",
        },
        "finalizers": ["resources-finalizer.argocd.argoproj.io"],
    },
    "spec": {
        "project": "platform",
        "source": {
            "repoURL": "https://kubernetes.github.io/ingress-nginx",
            "chart": "ingress-nginx", "targetRevision": "4.11.3",
            "helm": {
                "releaseName": "ingress-nginx",
                "values": f"controller:\n  adminPassword: {SECRET}\n",
                "valuesObject": {"controller": {"adminPassword": SECRET}},
                "parameters": [{"name": "token", "value": SECRET}],
                "valueFiles": ["values-prod.yaml"],
            },
        },
        "destination": {"server": "https://kubernetes.default.svc", "namespace": "ingress-nginx"},
        "syncPolicy": {"automated": {"prune": True, "selfHeal": True}},
    },
    "status": {
        "summary": {
            "images": [f"registry.k8s.io/ingress-nginx/controller:v1.11.3@{SHA_A}"],
            "externalURLs": ["https://ingress.example.org"],
        },
        "sync": {"status": "Synced", "revision": "4.11.3",
                 "comparedTo": {"source": {"repoURL": "x", "helm": {"values": SECRET}}}},
        "health": {"status": "Healthy"},
        "resources": [{"kind": "Deployment", "name": "ingress-nginx-controller"}],
        "history": [{"revision": "4.11.3", "source": {"helm": {"values": SECRET}}}],
        "operationState": {"phase": "Succeeded"},
    },
}

APP_MULTI = {
    "apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
    "metadata": {"name": "api", "namespace": "argocd", **_NOISE_MD},
    "spec": {
        "project": "apps",
        "sources": [
            {"repoURL": "https://charts.example.org/", "chart": "api", "targetRevision": "1.2.3",
             "helm": {"releaseName": "api", "valueFiles": ["$values/apps/api/values.yaml"],
                      "values": f"db:\n  password: {SECRET}\n"}},
            {"repoURL": "https://deploy:ghp_tokentoken@git.example.org/org/gitops.git",
             "targetRevision": "main", "ref": "values"},
        ],
        "destination": {"name": "in-cluster", "namespace": "api"},
    },
    "status": {"sync": {"status": "Synced", "revisions": ["1.2.3", "0123abcdef"]}},
}

HR_CHART_SPEC = {
    "apiVersion": "helm.toolkit.fluxcd.io/v2", "kind": "HelmRelease",
    "metadata": {"name": "podinfo", "namespace": "apps", **_NOISE_MD,
                 "labels": {"app.kubernetes.io/part-of": "demo"}},
    "spec": {
        "interval": "10m",
        "chart": {"spec": {
            "chart": "podinfo", "version": "6.7.x", "interval": "1h",
            "sourceRef": {"kind": "HelmRepository", "name": "podinfo", "namespace": "flux-system"},
            "valuesFiles": ["values-prod.yaml"],
        }},
        "releaseName": "podinfo", "targetNamespace": "apps-runtime", "storageNamespace": "apps",
        "values": {"redis": {"password": SECRET}},
        "valuesFrom": [{"kind": "Secret", "name": "podinfo-values", "valuesKey": "values.yaml"}],
        "install": {"remediation": {"retries": 3}},
    },
    "status": {
        "history": [
            {"chartName": "podinfo", "chartVersion": "6.7.1", "appVersion": "6.7.1",
             "digest": "sha256:" + "d" * 64, "configDigest": "sha256:" + "e" * 64,
             "status": "deployed", "version": 3, "name": "podinfo", "namespace": "apps-runtime"},
            {"chartName": "podinfo", "chartVersion": "6.7.0", "appVersion": "6.7.0", "status": "superseded"},
        ],
        "lastAttemptedRevision": "6.7.1",
        "lastAttemptedValuesChecksum": "sha1:" + "f" * 40,
        "conditions": [{"type": "Ready", "status": "True", "message": "Helm upgrade succeeded"}],
    },
}

HR_CHART_REF = {
    "apiVersion": "helm.toolkit.fluxcd.io/v2", "kind": "HelmRelease",
    "metadata": {"name": "cache", "namespace": "apps", **_NOISE_MD},
    "spec": {
        "interval": "10m",
        "chartRef": {"kind": "OCIRepository", "name": "redis-chart", "namespace": "flux-system",
                     "apiVersion": "source.toolkit.fluxcd.io/v1beta2"},
        "values": {"auth": {"password": SECRET}},
    },
    "status": {"lastAttemptedRevision": "20.1.0@sha256:" + "c" * 64},
}

HREPO_DEFAULT = {
    "apiVersion": "source.toolkit.fluxcd.io/v1", "kind": "HelmRepository",
    "metadata": {"name": "podinfo", "namespace": "flux-system", **_NOISE_MD},
    "spec": {"url": "https://stefanprodan.github.io/podinfo", "interval": "1h",
             "secretRef": {"name": "podinfo-auth"}},
    "status": {"artifact": {"revision": "sha256:" + "1" * 64}, "url": "http://source-controller/x"},
}

HREPO_OCI = {
    "apiVersion": "source.toolkit.fluxcd.io/v1", "kind": "HelmRepository",
    "metadata": {"name": "charts", "namespace": "flux-system", **_NOISE_MD},
    "spec": {"type": "oci", "url": "oci://ghcr.io/stefanprodan/charts", "interval": "5m", "provider": "generic"},
}

OCIREPO = {
    "apiVersion": "source.toolkit.fluxcd.io/v1beta2", "kind": "OCIRepository",
    "metadata": {"name": "redis-chart", "namespace": "flux-system", **_NOISE_MD},
    "spec": {"url": "oci://registry-1.docker.io/bitnamicharts/redis",
             "ref": {"semver": ">=20.0.0", "tag": "20.1.0", "digest": "sha256:" + "c" * 64},
             "layerSelector": {"mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip"},
             "secretRef": {"name": "dockerhub"}, "interval": "1h"},
    "status": {"artifact": {"digest": "sha256:" + "c" * 64}},
}

GITOPS_OBJECTS = [APP_HELM, APP_MULTI, HR_CHART_SPEC, HR_CHART_REF, HREPO_DEFAULT, HREPO_OCI, OCIREPO]

# What the server receives for each of the above.
EXPECTED = {
    "ingress-nginx": {
        "apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
        "metadata": {"name": "ingress-nginx", "namespace": "argocd", "labels": {"team": "platform"},
                     "annotations": {"notifications.argoproj.io/subscribe.on-sync-failed.slack": "alerts"}},
        "spec": {
            "source": {"repoURL": "https://kubernetes.github.io/ingress-nginx", "chart": "ingress-nginx",
                       "targetRevision": "4.11.3", "helm": {"releaseName": "ingress-nginx"}},
            "destination": {"server": "https://kubernetes.default.svc", "namespace": "ingress-nginx"},
        },
        "status": {"summary": {"images": [f"registry.k8s.io/ingress-nginx/controller:v1.11.3@{SHA_A}"]},
                   "sync": {"revision": "4.11.3"}},
    },
    "api": {
        "apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
        "metadata": {"name": "api", "namespace": "argocd"},
        "spec": {
            "sources": [
                {"repoURL": "https://charts.example.org/", "chart": "api", "targetRevision": "1.2.3",
                 "helm": {"releaseName": "api"}},
                {"repoURL": "https://git.example.org/org/gitops.git", "targetRevision": "main"},
            ],
            "destination": {"name": "in-cluster", "namespace": "api"},
        },
        "status": {"sync": {"revisions": ["1.2.3", "0123abcdef"]}},
    },
    "podinfo/HelmRelease": {
        "apiVersion": "helm.toolkit.fluxcd.io/v2", "kind": "HelmRelease",
        "metadata": {"name": "podinfo", "namespace": "apps", "labels": {"app.kubernetes.io/part-of": "demo"}},
        "spec": {
            "chart": {"spec": {"chart": "podinfo", "version": "6.7.x",
                               "sourceRef": {"kind": "HelmRepository", "name": "podinfo", "namespace": "flux-system"}}},
            "releaseName": "podinfo", "targetNamespace": "apps-runtime", "storageNamespace": "apps",
        },
        "status": {"history": [{"chartName": "podinfo", "chartVersion": "6.7.1", "appVersion": "6.7.1",
                                "digest": "sha256:" + "d" * 64}],
                   "lastAttemptedRevision": "6.7.1"},
    },
    "cache": {
        "apiVersion": "helm.toolkit.fluxcd.io/v2", "kind": "HelmRelease",
        "metadata": {"name": "cache", "namespace": "apps"},
        "spec": {"chartRef": {"kind": "OCIRepository", "name": "redis-chart", "namespace": "flux-system"}},
        "status": {"lastAttemptedRevision": "20.1.0@sha256:" + "c" * 64},
    },
    "podinfo/HelmRepository": {
        "apiVersion": "source.toolkit.fluxcd.io/v1", "kind": "HelmRepository",
        "metadata": {"name": "podinfo", "namespace": "flux-system"},
        "spec": {"url": "https://stefanprodan.github.io/podinfo"},
    },
    "charts": {
        "apiVersion": "source.toolkit.fluxcd.io/v1", "kind": "HelmRepository",
        "metadata": {"name": "charts", "namespace": "flux-system"},
        "spec": {"url": "oci://ghcr.io/stefanprodan/charts", "type": "oci"},
    },
    "redis-chart": {
        "apiVersion": "source.toolkit.fluxcd.io/v1beta2", "kind": "OCIRepository",
        "metadata": {"name": "redis-chart", "namespace": "flux-system"},
        "spec": {"url": "oci://registry-1.docker.io/bitnamicharts/redis",
                 "ref": {"semver": ">=20.0.0", "tag": "20.1.0", "digest": "sha256:" + "c" * 64}},
    },
}


def _key(item: dict) -> str:
    name = item["metadata"]["name"]
    return f"{name}/{item['kind']}" if name == "podinfo" else name


# ── trimming ───────────────────────────────────────────────────────


@pytest.mark.parametrize("obj", GITOPS_OBJECTS, ids=_key)
def test_trim_keeps_exactly_the_allow_listed_fields(obj):
    before = copy.deepcopy(obj)
    assert trim_gitops(obj) == EXPECTED[_key(obj)]
    assert obj == before, "input not mutated"


def test_no_helm_values_or_credentials_survive_trimming():
    text = json.dumps([trim_gitops(o) for o in GITOPS_OBJECTS])
    for needle in (SECRET, "ghp_tokentoken", "values", "valuesFrom", "parameters", "valueFiles",
                   "secretRef", "last-applied-configuration", "managedFields", "uid", "comparedTo"):
        assert needle not in text, needle


def test_helmrelease_without_history_or_optional_fields():
    hr = {"apiVersion": "helm.toolkit.fluxcd.io/v2beta1", "kind": "HelmRelease",
          "metadata": {"name": "x", "namespace": "y"},
          "spec": {"chart": {"spec": {"chart": "x", "sourceRef": {"kind": "HelmRepository", "name": "r"}}}},
          "status": {"history": []}}
    assert trim_gitops(hr) == {
        "apiVersion": "helm.toolkit.fluxcd.io/v2beta1", "kind": "HelmRelease",
        "metadata": {"name": "x", "namespace": "y"},
        "spec": {"chart": {"spec": {"chart": "x", "sourceRef": {"kind": "HelmRepository", "name": "r"}}}},
    }


# ── kube-api source ────────────────────────────────────────────────

_GROUP_OF = {"applications": "argoproj.io", "helmreleases": "helm.toolkit.fluxcd.io",
             "helmrepositories": "source.toolkit.fluxcd.io", "ocirepositories": "source.toolkit.fluxcd.io"}


def _mock_with_gitops(served: dict):
    """`served` maps (plural, version) → items | ApiException. GitOps
    plurals not in it 404 on every version; scan CRDs list empty."""
    pytest.importorskip("kubernetes")
    from kubernetes.client.exceptions import ApiException

    from .test_importer_sources import _build_mock_module
    mod = _build_mock_module()
    calls: list[tuple[str, str, str]] = []

    def _list_custom(*, group, version, plural, _request_timeout=None):
        calls.append((group, version, plural))
        if plural not in _GROUP_OF:
            return {"items": []}
        assert group == _GROUP_OF[plural]
        value = served.get((plural, version), ApiException(status=404, reason="Not Found"))
        if isinstance(value, BaseException):
            raise value
        return {"items": copy.deepcopy(value)}

    mod.CustomObjectsApi.return_value.list_cluster_custom_object.side_effect = _list_custom
    return mod, calls


def _strip_stamp(items):
    return [{k: v for k, v in it.items() if k not in ("apiVersion", "kind")} for it in items]


def test_kube_lists_gitops_kinds_with_version_fallback_and_stamps_them(capsys):
    mod, calls = _mock_with_gitops({
        ("applications", "v1alpha1"): _strip_stamp([APP_HELM, APP_MULTI]),
        ("helmreleases", "v2beta2"): _strip_stamp([HR_CHART_REF]),   # older Flux: no v2
        ("helmrepositories", "v1"): [HREPO_DEFAULT, HREPO_OCI],
        ("ocirepositories", "v1beta2"): [OCIREPO],
    })
    from kubeposture_importer.sources.kube import collect_from_kube_api
    out = collect_from_kube_api(mod)

    assert [a["metadata"]["name"] for a in out["Application"]] == ["ingress-nginx", "api"]
    assert out["Application"][0]["apiVersion"] == "argoproj.io/v1alpha1"
    assert out["Application"][0]["kind"] == "Application"
    assert out["HelmRelease"][0]["apiVersion"] == "helm.toolkit.fluxcd.io/v2beta2"
    assert out["HelmRelease"][0]["kind"] == "HelmRelease"
    assert len(out["HelmRepository"]) == 2 and out["OCIRepository"][0]["kind"] == "OCIRepository"
    hr_versions = [v for g, v, p in calls if p == "helmreleases"]
    assert hr_versions == ["v2", "v2beta2"], "stops at the first served version"
    captured = capsys.readouterr()
    assert "gitops" not in captured.out and captured.err == ""


@pytest.mark.parametrize(("status", "reason", "word"), [(404, "Not Found", "not installed"),
                                                         (403, "Forbidden", "forbidden")])
def test_kube_missing_crd_or_rbac_leaves_the_kind_out_with_one_info_line(capsys, status, reason, word):
    pytest.importorskip("kubernetes")
    from kubernetes.client.exceptions import ApiException
    err = ApiException(status=status, reason=reason)
    served = {(p, v): err for p, versions in (("applications", ("v1alpha1",)),
                                              ("helmreleases", ("v2", "v2beta2", "v2beta1")),
                                              ("helmrepositories", ("v1", "v1beta2")),
                                              ("ocirepositories", ("v1", "v1beta2"))) for v in versions}
    mod, calls = _mock_with_gitops(served)
    from kubeposture_importer.sources.kube import collect_from_kube_api
    out = collect_from_kube_api(mod)

    for kind in ("Application", "HelmRelease", "HelmRepository", "OCIRepository"):
        assert kind not in out
    captured = capsys.readouterr()
    info = [ln for ln in captured.out.splitlines() if "gitops" in ln]
    assert len(info) == 4 and all(ln.strip().startswith("INFO:") and word in ln for ln in info)
    assert captured.err == "", "no WARN for a missing optional CRD"
    if status == 403:
        assert [v for g, v, p in calls if p == "helmreleases"] == ["v2"], "403 is not retried on older versions"


def test_kube_other_gitops_errors_behave_like_other_optional_crds(capsys):
    pytest.importorskip("kubernetes")
    from kubernetes.client.exceptions import ApiException
    mod, _ = _mock_with_gitops({("applications", "v1alpha1"): ApiException(status=500, reason="Boom")})
    from kubeposture_importer.sources.kube import collect_from_kube_api
    out = collect_from_kube_api(mod)
    assert out["Application"] == []
    assert "WARN: list applications: Boom" in capsys.readouterr().err


def test_kube_learn_gitops_off_never_calls_the_api():
    mod, calls = _mock_with_gitops({("applications", "v1alpha1"): [APP_HELM]})
    from kubeposture_importer.sources.kube import collect_from_kube_api
    out = collect_from_kube_api(mod, learn_gitops=False)
    assert not [c for c in calls if c[2] in _GROUP_OF]
    assert not {"Application", "HelmRelease", "HelmRepository", "OCIRepository"} & set(out)


# ── CLI flag / env ─────────────────────────────────────────────────


def test_parse_args_learn_gitops_flag_and_env():
    base = ["c", "tok"]
    assert cli.parse_args(base, env={}).learn_gitops is True
    assert cli.parse_args(base, env={"KUBEPOSTURE_LEARN_GITOPS": "false"}).learn_gitops is False
    assert cli.parse_args(base, env={"KUBEPOSTURE_LEARN_GITOPS": "true"}).learn_gitops is True
    assert cli.parse_args(base + ["--no-learn-gitops"], env={"KUBEPOSTURE_LEARN_GITOPS": "true"}).learn_gitops is False


@pytest.mark.parametrize(("argv", "env"), [(["--no-learn-gitops"], {}), ([], {"KUBEPOSTURE_LEARN_GITOPS": "false"})])
def test_in_cluster_run_with_learn_gitops_off_does_not_list(monkeypatch, argv, env):
    from kubeposture_importer.sources import kube as kube_source
    seen: dict = {}

    def fake_collect(client_module, *, learn_gitops=True):
        seen["learn_gitops"] = learn_gitops
        return {"Namespace": [namespace("ns")]}

    monkeypatch.setattr(kube_source, "load_kube_config", lambda kubeconfig, in_cluster: object())
    monkeypatch.setattr(kube_source, "collect_from_kube_api", fake_collect)
    monkeypatch.setenv("KUBEPOSTURE_TOKEN", "tok")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    net = FakeNet([_Resp(201), _Resp(200, {"status": "committed"})])
    monkeypatch.setattr(cli, "HttpClient", lambda *a, **k: net.client())
    assert cli.main(["c", "--in-cluster", *argv]) == 0
    assert seen == {"learn_gitops": False}


# ── folder mode, end to end ────────────────────────────────────────


def _capture(tmp_path: Path) -> Path:
    root = tmp_path / "capture"
    (root / "kubeapi").mkdir(parents=True)
    (root / "gitops").mkdir()
    chain = deployment_chain("api", digest=SHA_A)
    (root / "kubeapi/namespaces.json").write_text(json.dumps({"items": [namespace("ns")]}))
    (root / "kubeapi/deployments.json").write_text(json.dumps({"items": [chain[0]]}))
    (root / "kubeapi/replicasets.json").write_text(json.dumps({"items": [chain[1]]}))
    (root / "kubeapi/pods.json").write_text(json.dumps({"items": [chain[2]]}))
    # kubectl output: a *List wrapper whose items carry kind/apiVersion.
    (root / "gitops/applications.json").write_text(json.dumps({"kind": "List", "items": [APP_HELM, APP_MULTI]}))
    (root / "gitops/helmreleases.json").write_text(json.dumps({"items": [HR_CHART_SPEC, HR_CHART_REF]}))
    (root / "gitops/helmrepositories.json").write_text(json.dumps({"items": [HREPO_DEFAULT, HREPO_OCI]}))
    (root / "gitops/ocirepositories.json").write_text(json.dumps({"items": [OCIREPO]}))
    return root


def _inventory_items(net: FakeNet) -> list[dict]:
    body = next(c[3] for c in net.calls if c[1].endswith("/bundles/inventory/"))
    lines = gzip.decompress(body).decode().splitlines()
    assert json.loads(lines[0])["manifest"]["kind"] == "inventory"
    return json.loads(lines[1])["items"]


def test_folder_mode_ships_trimmed_gitops_items_in_the_inventory(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KUBEPOSTURE_TOKEN", "tok")
    net = FakeNet([_Resp(201), _Resp(200, {"status": "committed"})])
    monkeypatch.setattr(cli, "HttpClient", lambda *a, **k: net.client())

    assert cli.main(["c", "--from-folder", str(_capture(tmp_path))]) == 0

    items = _inventory_items(net)
    gitops = [i for i in items if i["kind"] in ("Application", "HelmRelease", "HelmRepository", "OCIRepository")]
    assert {_key(i): i for i in gitops} == EXPECTED
    assert {i["kind"] for i in items} - {i["kind"] for i in gitops} == {"Namespace", "Deployment", "ReplicaSet", "Pod"}
    assert SECRET not in json.dumps(items)

    out = capsys.readouterr().out
    assert "gitops kind=Application count=2" in out and "gitops kind=OCIRepository count=1" in out
    summary = json.loads(next(ln for ln in out.splitlines() if ln.startswith("SUMMARY "))[8:])
    assert summary["learn_gitops"] is True
    assert summary["gitops"] == {"Application": 2, "HelmRelease": 2, "HelmRepository": 2, "OCIRepository": 1}


def test_folder_mode_with_learn_gitops_off_ships_none(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("KUBEPOSTURE_TOKEN", "tok")
    net = FakeNet([_Resp(201), _Resp(200, {"status": "committed"})])
    monkeypatch.setattr(cli, "HttpClient", lambda *a, **k: net.client())

    assert cli.main(["c", "--from-folder", str(_capture(tmp_path)), "--no-learn-gitops"]) == 0

    assert {i["kind"] for i in _inventory_items(net)} == {"Namespace", "Deployment", "ReplicaSet", "Pod"}
    summary = json.loads(next(ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("SUMMARY "))[8:])
    assert summary["learn_gitops"] is False and "gitops" not in summary


def test_folder_reader_reads_the_four_files_and_stamps_kind(tmp_path):
    from kubeposture_importer.sources.folder import collect_from_folder
    root = tmp_path / "f"
    (root / "gitops").mkdir(parents=True)
    for fname, obj in (("applications.json", APP_HELM), ("helmreleases.json", HR_CHART_REF),
                       ("helmrepositories.json", HREPO_OCI), ("ocirepositories.json", OCIREPO)):
        bare = {k: v for k, v in obj.items() if k != "kind"}
        (root / "gitops" / fname).write_text(json.dumps({"items": [bare]}))
    out = collect_from_folder(root)
    assert {k: [i["kind"] for i in v] for k, v in out.items()} == {
        "Application": ["Application"], "HelmRelease": ["HelmRelease"],
        "HelmRepository": ["HelmRepository"], "OCIRepository": ["OCIRepository"],
    }
    assert collect_from_folder(root, learn_gitops=False) == {}

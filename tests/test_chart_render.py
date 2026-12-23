"""Renders the central chart with `helm template` and checks what only a
render can show. Skipped where helm is not installed (CI's unit job installs it)."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

CHART = Path(__file__).resolve().parents[1] / "deploy/charts/kubeposture"

pytestmark = pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")


def _setup_job(*sets: str) -> dict:
    cmd = ["helm", "template", "ci", str(CHART), "--show-only", "templates/job-setup.yaml"]
    for value in sets:
        cmd += ["--set-string", value]
    return yaml.safe_load(subprocess.run(cmd, check=True, capture_output=True, text=True).stdout)


def _name(*sets: str) -> str:
    return _setup_job(*sets)["metadata"]["name"]


def test_setup_job_name_is_stable_for_unchanged_values():
    assert _name() == _name()


@pytest.mark.parametrize("change", [
    "image.tag=9.9.9",
    "setupJob.resources.limits.memory=3Gi",
    "adminUser.email=ops@example.test",
])
def test_setup_job_name_changes_with_anything_that_changes_the_job(change):
    """A Job's pod template is immutable, so a changed Job must be a new
    object: Helm then creates it and deletes the old one, ArgoCD prunes
    the old one. No `--force`, `Replace=true` or hook is needed."""
    assert _name(change) != _name()


def test_setup_job_name_can_be_pinned():
    pinned = _name("setupJob.nameSuffixOverride=pinned")
    assert pinned.endswith("-setup-pinned")
    assert _name("setupJob.nameSuffixOverride=pinned", "image.tag=9.9.9") == pinned


def test_setup_job_name_fits_a_kubernetes_name_even_with_a_long_release_name():
    name = _name("fullnameOverride=" + "a" * 63)
    assert len(name) <= 63
    assert re.search(r"-setup-[0-9a-f]{7}$", name), name


def test_setup_job_carries_no_deploy_tool_annotations_by_default():
    annotations = _setup_job()["metadata"].get("annotations") or {}
    assert not [k for k in annotations if "argocd" in k or k.startswith("helm.sh/")], annotations


# ── Serving components (docs/components.md) ──────────────────────


def _render(*sets: str) -> dict[tuple[str, str], dict]:
    """(kind, name) → object, with the Prometheus operator's API present."""
    cmd = ["helm", "template", "ci", str(CHART), "--api-versions", "monitoring.coreos.com/v1"]
    for value in sets:
        cmd += ["--set", value]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    return {(d["kind"], d["metadata"]["name"]): d for d in yaml.safe_load_all(out) if d}


def _serving(objs: dict) -> dict[str, dict]:
    """component → {replicas, env, ports} of each serving Deployment."""
    found = {}
    for (kind, _), d in objs.items():
        component = d["metadata"]["labels"].get("app.kubernetes.io/component")
        if kind != "Deployment" or component not in ("web", "ingest", "gate"):
            continue
        c = d["spec"]["template"]["spec"]["containers"][0]
        found[component] = {"replicas": d["spec"]["replicas"], "cpu": c["resources"]["requests"]["cpu"],
                            "env": {e["name"]: e.get("value") for e in c.get("env", [])},
                            "ports": [p["name"] for p in c["ports"]]}
    return found


def test_one_serving_deployment_unless_split():
    objs = _render()
    serving = _serving(objs)
    assert list(serving) == ["web"] and "KUBEPOSTURE_COMPONENT" not in serving["web"]["env"]  # serves everything
    assert ("Service", "ci-kubeposture") in objs
    assert not [k for k in objs if k[0] == "Service" and k[1].endswith(("-ingest", "-gate"))]


def test_split_runs_each_component_with_its_own_values():
    objs = _render("components.split=true", "web.replicaCount=1", "components.ingest.replicaCount=3",
                   "components.gate.resources.requests.cpu=111m")
    serving = _serving(objs)
    assert {c: s["env"]["KUBEPOSTURE_COMPONENT"] for c, s in serving.items()} == {
        "web": "web", "ingest": "ingest", "gate": "gate"}
    # web keeps the `web` block, ingest and gate take theirs under `components`.
    assert {c: s["replicas"] for c, s in serving.items()} == {"web": 1, "ingest": 3, "gate": 2}
    assert serving["gate"]["cpu"] == "111m" and serving["web"]["cpu"] != "111m"
    for component, name in (("web", "ci-kubeposture"), ("ingest", "ci-kubeposture-ingest"),
                            ("gate", "ci-kubeposture-gate")):
        selector = objs[("Service", name)]["spec"]["selector"]
        assert selector["app.kubernetes.io/component"] == component  # a Service reaches its own pods only
        assert selector == objs[("Deployment", f"ci-kubeposture-{component}")]["spec"]["selector"]["matchLabels"]


def test_metrics_are_scraped_where_they_are_served():
    """Without a metrics port ingest and gate serve no /metrics (their app port faces
    outside the cluster): the ServiceMonitor then selects web alone."""
    def monitor(*sets):
        spec = _render("monitoring.enabled=true", *sets)[("ServiceMonitor", "ci-kubeposture")]["spec"]
        return spec["selector"]["matchLabels"].get("app.kubernetes.io/component"), spec["endpoints"][0]["port"]

    assert monitor() == (None, "http")
    assert monitor("components.split=true") == ("web", "http")
    assert monitor("components.split=true", "monitoring.metricsPort=9100") == (None, "metrics")
    objs = _render("components.split=true", "monitoring.metricsPort=9100")
    for component, s in _serving(objs).items():
        assert s["env"]["METRICS_PORT"] == "9100" and s["ports"] == ["http", "metrics"], component


def test_policies_and_budgets_follow_the_components():
    objs = _render("components.split=true", "networkPolicy.enabled=true", "podDisruptionBudget.enabled=true")
    for kind in ("NetworkPolicy", "PodDisruptionBudget"):
        got = {d["spec"]["podSelector" if kind == "NetworkPolicy" else "selector"]["matchLabels"]
               ["app.kubernetes.io/component"] for k, d in objs.items() if k[0] == kind}
        assert got == {"web", "ingest", "gate"}, kind
    # No peer listed: nothing may connect, never everything.
    assert all(d["spec"]["ingress"] == [] and d["spec"]["policyTypes"] == ["Ingress"]
               for k, d in objs.items() if k[0] == "NetworkPolicy")


def test_trusted_identities_reach_the_setup_job_and_rerun_it():
    identity = ("trustedIdentities[0].name=ci,trustedIdentities[0].scope=gate,"
                "trustedIdentities[0].issuer=https://token.actions.githubusercontent.com,"
                "trustedIdentities[0].audience=kubeposture-gate,trustedIdentities[0].subject=repo:o/r:pull_request")
    objs = _render(identity)
    data = yaml.safe_load(objs[("ConfigMap", "ci-kubeposture-trusted-identities")]["data"]["identities.yaml"])
    entries = data["identities"] if isinstance(data, dict) else data
    assert [(e["name"], e["scope"], e["subject"]) for e in entries] == [("ci", "gate", "repo:o/r:pull_request")]
    # A changed list is a changed Job, so the sync runs again.
    job = lambda o: next(k[1] for k in o if k[0] == "Job" and "-setup-" in k[1])  # noqa: E731
    assert job(objs) != job(_render()) and job(objs) != job(_render(identity.replace("pull_request", "ref:refs/heads/main")))


def test_access_reaches_every_pod_and_the_setup_job_and_reruns_it():
    objs = _render("access.defaultRole=none", "access.roles.admin[0]=a@example.com")
    data = yaml.safe_load(objs[("ConfigMap", "ci-kubeposture-access")]["data"]["access.yaml"])
    assert data == {"defaultRole": "none", "roles": {"admin": ["a@example.com"]}}
    pods = [d["spec"]["template"]["spec"] if d["kind"] != "CronJob" else d["spec"]["jobTemplate"]["spec"]["template"]["spec"]
            for (kind, _), d in objs.items() if kind in ("Deployment", "Job", "CronJob")]
    assert len(pods) > 3
    for spec in pods:
        assert any(v.get("configMap", {}).get("name") == "ci-kubeposture-access" for v in spec["volumes"])
        for c in spec["containers"] + spec.get("initContainers", []):
            assert {"name": "ACCESS_CONFIG_FILE", "value": "/etc/kubeposture/access/access.yaml"} in c["env"], c["name"]
            assert any(m["mountPath"] == "/etc/kubeposture/access" and m["readOnly"] for m in c["volumeMounts"]), c["name"]
    job = lambda o: next(k[1] for k in o if k[0] == "Job" and "-setup-" in k[1])  # noqa: E731
    assert "manage.py sync_access" in objs[("Job", job(objs))]["spec"]["template"]["spec"]["containers"][0]["command"][-1]
    # A changed role is a changed Job, so it applies to the users that exist without waiting for their next login.
    assert job(objs) != job(_render()) != job(_render("access.defaultRole=none", "access.roles.admin[0]=b@example.com"))


def test_no_access_value_means_no_access_file():
    objs = _render()
    assert ("ConfigMap", "ci-kubeposture-access") not in objs
    for (kind, _), d in objs.items():
        if kind == "Deployment":
            env = [e["name"] for c in d["spec"]["template"]["spec"]["containers"] for e in c["env"]]
            assert "ACCESS_CONFIG_FILE" not in env and "INGEST_TOKENS_ENABLED" not in env


@pytest.mark.parametrize("bad", ["access.defaultRole=owner", "access.roles.owner[0]=a@example.com", "access.role.admin[0]=a@example.com"])
def test_the_schema_refuses_an_unknown_role_or_key(bad):
    with pytest.raises(subprocess.CalledProcessError):
        _render(bad)


# ── Supply-chain policy repository (docs/supply-chain-policy.md) ──


REPO = "supplyChainPolicy.repo=https://github.com/example/supply-chain-policy"


def _pods(objs):
    return [(name, d["spec"]["template"]["spec"] if kind != "CronJob" else d["spec"]["jobTemplate"]["spec"]["template"]["spec"])
            for (kind, name), d in objs.items() if kind in ("Deployment", "Job", "CronJob")]


def test_no_policy_repository_renders_no_policy_jobs_or_env():
    objs = _render()
    names = {name for kind, name in objs if kind == "CronJob"}
    assert not {"ci-kubeposture-sync-policy", "ci-kubeposture-propose-policy"} & names
    for _, spec in _pods(objs):
        for c in spec["containers"]:
            assert not [e for e in c["env"] if e["name"].startswith("POLICY_REPO")]


def test_policy_repository_reaches_every_pod_with_its_secret():
    objs = _render(REPO, "supplyChainPolicy.existingSecret=kp-policy", "supplyChainPolicy.ref=release",
                   "cronJobs.proposePolicy.enabled=true")
    sync = objs[("CronJob", "ci-kubeposture-sync-policy")]
    assert sync["spec"]["schedule"] == "*/5 * * * *"
    assert sync["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["command"][-1] == "sync_policy"
    assert ("CronJob", "ci-kubeposture-propose-policy") in objs
    for name, spec in _pods(objs):
        vol = next(v for v in spec["volumes"] if v["name"] == "policy-repo")
        assert vol["secret"] == {"secretName": "kp-policy", "defaultMode": 0o440, "optional": True}, name  # never blocks a pod
        for c in spec["containers"]:
            env = {e["name"]: e.get("value") for e in c["env"]}
            assert env["POLICY_REPO_URL"] == "https://github.com/example/supply-chain-policy", name
            assert (env["POLICY_REPO_REF"], env["POLICY_REPO_API_URL"]) == ("release", "https://api.github.com")
            assert env["POLICY_REPO_CREDENTIALS_DIR"] == "/etc/kubeposture/policy-repo"
            assert {"name": "policy-repo", "mountPath": "/etc/kubeposture/policy-repo", "readOnly": True} in c["volumeMounts"]


def test_policy_repository_without_a_secret_is_push_mode():
    objs = _render(REPO, "cronJobs.proposePolicy.enabled=true")
    # The repository's workflow pushes and opens the proposals: no CronJob, no credential.
    assert not {("CronJob", "ci-kubeposture-sync-policy"), ("CronJob", "ci-kubeposture-propose-policy")} & set(objs)
    for _, spec in _pods(objs):
        assert not [v for v in spec["volumes"] if v["name"] == "policy-repo"]
        for c in spec["containers"]:
            env = {e["name"]: e.get("value") for e in c["env"]}
            assert "POLICY_REPO_CREDENTIALS_DIR" not in env
            assert env["POLICY_REPO_URL"] == "https://github.com/example/supply-chain-policy"


def test_a_policy_identity_renders_and_a_bad_scope_is_refused():
    identity = ("trustedIdentities[0].name=policy-repo,trustedIdentities[0].scope={},"
                "trustedIdentities[0].issuer=https://token.actions.githubusercontent.com,"
                "trustedIdentities[0].audience=kubeposture-gate,"
                "trustedIdentities[0].subject=repo:o/supply-chain-policy:ref:refs/heads/main,"
                "trustedIdentities[0].may_record=true")
    objs = _render(identity.format("policy"))
    assert "scope: policy" in objs[("ConfigMap", "ci-kubeposture-trusted-identities")]["data"]["identities.yaml"]
    with pytest.raises(subprocess.CalledProcessError):
        _render(identity.format("admin"))


@pytest.mark.parametrize("bad", ["supplyChainPolicy.repo=git@github.com:o/r.git", "supplyChainPolicy.repo=https://u:p@github.com/o/r",
                                 "supplyChainPolicy.apiUrl=http://api", "supplyChainPolicy.branch=x",
                                 "cronJobs.syncPolicy.needsPolicyRepo=yes"])
def test_the_schema_refuses_a_bad_policy_value(bad):
    with pytest.raises(subprocess.CalledProcessError):
        _render(bad)

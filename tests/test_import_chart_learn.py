"""Renders the import chart with `helm template` and checks `learn.gitops`:
read-only RBAC on the GitOps CRDs when on, none and `--no-learn-gitops`
when off. Skipped where helm is not installed."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

CHART = Path(__file__).resolve().parents[1] / "deploy/charts/kubeposture-import"

pytestmark = pytest.mark.skipif(shutil.which("helm") is None, reason="helm is not installed")

GITOPS_RULES = [
    {"apiGroups": ["argoproj.io"], "resources": ["applications"], "verbs": ["get", "list"]},
    {"apiGroups": ["helm.toolkit.fluxcd.io"], "resources": ["helmreleases"], "verbs": ["get", "list"]},
    {"apiGroups": ["source.toolkit.fluxcd.io"], "resources": ["helmrepositories", "ocirepositories"],
     "verbs": ["get", "list"]},
]
GITOPS_GROUPS = {"argoproj.io", "helm.toolkit.fluxcd.io", "source.toolkit.fluxcd.io"}


def _helm(*args: str) -> subprocess.CompletedProcess:
    cmd = ["helm", "template", "ci", str(CHART), "--set", "clusterName=ci", *args]
    return subprocess.run(cmd, capture_output=True, text=True)


def _render(*sets: str) -> list[dict]:
    args = [a for s in sets for a in ("--set", s)]
    res = _helm(*args)
    assert res.returncode == 0, res.stderr
    return [d for d in yaml.safe_load_all(res.stdout) if d]


def _rules(docs: list[dict]) -> list[dict]:
    return [r for d in docs if d["kind"] in ("ClusterRole", "Role") for r in d.get("rules") or []]


def _importer_containers(docs: list[dict]) -> list[dict]:
    out = []
    for d in docs:
        if d["kind"] == "CronJob":
            pod = d["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        elif d["kind"] == "Job":
            pod = d["spec"]["template"]["spec"]
        else:
            continue
        out += pod["containers"]
    return out


def _env(container: dict) -> dict:
    return {e["name"]: e.get("value") for e in container.get("env") or []}


def test_default_grants_read_only_gitops_rules_and_runs_without_the_flag():
    docs = _render()
    rules = _rules(docs)
    for rule in GITOPS_RULES:
        assert rule in rules
    gitops = [r for r in rules if GITOPS_GROUPS & set(r["apiGroups"])]
    assert gitops == GITOPS_RULES, "only get/list, nothing else on these groups"
    containers = _importer_containers(docs)
    assert len(containers) == 3, "scheduled CronJob, trigger CronJob, initial Job"
    for c in containers:
        assert "--no-learn-gitops" not in c["command"], c["name"]
        assert _env(c)["KUBEPOSTURE_LEARN_GITOPS"] == "true", c["name"]


def test_learn_gitops_false_drops_the_rules_and_passes_the_flag():
    docs = _render("learn.gitops=false")
    assert not [r for r in _rules(docs) if GITOPS_GROUPS & set(r["apiGroups"])]
    containers = _importer_containers(docs)
    assert len(containers) == 3
    for c in containers:
        assert "--no-learn-gitops" in c["command"], c["name"]
        assert _env(c)["KUBEPOSTURE_LEARN_GITOPS"] == "false", c["name"]


@pytest.mark.parametrize("bad", ["learn.gitops=yes", "learn.unknown=true"])
def test_the_schema_refuses_a_non_boolean_or_unknown_key(bad):
    res = _helm("--set-string" if bad.startswith("learn.gitops") else "--set", bad)
    assert res.returncode != 0
    assert "learn" in res.stderr, res.stderr

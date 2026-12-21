"""The supply-chain policy cycle through the real endpoints (docs/supply-chain-policy.md).

Import a prod cluster -> sources learned -> learning answers allow with what would block ->
init_policy_repo --out -> check_policy -> enforce, sync -> a new finding blocks -> the
paste-ready decision lets it through -> quarantine: cooldown, `release`, `hold`.
"""
from __future__ import annotations

import hashlib
import json
from datetime import timedelta

import pytest
from django.core.management import call_command
from django.utils import timezone

from core import gates, oidc, proposals
from core.constants import Environment
from core.cve import candidates
from core.models import CandidateRelease, Cluster, LearnedSource, TrustedIdentity
from core.services.bundle_ingest import build_ndjson
from core.services.worker import drain_until_empty
from core.tests.test_gate import GH, MIRROR_SUB, _jwks, _token
from core.tests.test_gate import key as _key  # noqa: F401  (module-scoped fixture)

pytestmark = pytest.mark.e2e

key = _key
API = "ghcr.io/org/api"
CM = "quay.io/jetstack/cert-manager-controller"
NEW = "sha256:" + "d" * 64
CRIT = {"id": "CVE-2026-1111", "package": "openssl", "installed": "1.0.0", "fixed": "1.0.1", "severity": "CRITICAL",
        "purl": "pkg:deb/debian/openssl@1.0.0"}


def _dig(s: str) -> str:
    return "sha256:" + hashlib.sha256(s.encode()).hexdigest()


def _app(name, ns, image, labels):
    tmpl = {"metadata": {"labels": labels}, "spec": {"containers": [{"name": "app", "image": image}]}}
    owner = lambda kind, n: [{"apiVersion": "apps/v1", "kind": kind, "name": n, "controller": True}]  # noqa: E731
    return [
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": ns},
         "spec": {"selector": {"matchLabels": labels}, "template": tmpl}},
        {"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": {
            "name": f"{name}-rs", "namespace": ns, "labels": labels, "ownerReferences": owner("Deployment", name)},
         "spec": {"template": tmpl}},
        {"apiVersion": "v1", "kind": "Pod", "metadata": {
            "name": f"{name}-p", "namespace": ns, "labels": labels, "ownerReferences": owner("ReplicaSet", f"{name}-rs")},
         "spec": {"containers": [{"name": "app", "image": image}]},
         "status": {"phase": "Running", "containerStatuses": [
             {"name": "app", "image": image, "imageID": f"{image.split(':')[0]}@{_dig(image)}", "ready": True}]}},
    ]


APPLICATION = {
    "apiVersion": "argoproj.io/v1alpha1", "kind": "Application", "metadata": {"name": "cert-manager", "namespace": "argocd"},
    "spec": {"source": {"repoURL": "https://charts.jetstack.io", "chart": "cert-manager", "targetRevision": "1.16.2",
                        "helm": {"releaseName": "cert-manager"}},
             "destination": {"namespace": "cert-manager"}},
}


def _import(client, token, cluster, items):
    raw = build_ndjson([{"cluster_meta": {"name": cluster}, "items": items}], cluster=cluster, import_id="i1",
                       kind="inventory")
    import gzip

    r = client.post("/api/v1/imports/i1/bundles/inventory/", data=gzip.compress(raw), content_type="application/x-ndjson",
                    HTTP_CONTENT_ENCODING="gzip", HTTP_AUTHORIZATION=f"Bearer {token}")
    assert r.status_code == 201, r.content
    r = client.post("/api/v1/imports/i1/commit/", data=json.dumps({"cluster": cluster, "kinds": [{"kind": "inventory", "count": 1}]}),
                    content_type="application/json", HTTP_AUTHORIZATION=f"Bearer {token}")
    assert r.status_code == 200, r.content
    drain_until_empty(limit=100)


@pytest.fixture
def ci(db, key):
    oidc.clear_cache()
    gates.reset()
    TrustedIdentity.objects.create(name="release-ci", scope="gate", issuer=GH, audience="kubeposture-gate",
                                   subject=MIRROR_SUB, may_record=True, jwks=_jwks(key))
    return {"HTTP_AUTHORIZATION": f"Bearer {_token(key)}"}


def _evaluate(client, ci, repo, digest, version, findings, dry_run=False):
    body = {"source": repo, "kind": "image", "version": version, "dry_run": dry_run, "run_url": "https://ci/run/1",
            "images": [{"repository": repo, "tag": version, "digest": digest, "findings": findings,
                        "packages": [{"name": "openssl", "version": "1.0.0", "purl": "pkg:deb/debian/openssl@1.0.0"}]}]}
    r = client.post("/api/v1/gate/evaluate/", body, content_type="application/json", **ci)
    assert r.status_code == 200, r.content
    return r.json()


def _check(client, ci, repo, digest, tag="1.1", env="prod"):
    r = client.post("/api/v1/gate/check/", {"env": env, "images": [{"repository": repo, "tag": tag, "digest": digest}]},
                    content_type="application/json", **ci)
    assert r.status_code == 200, r.content
    return r.json()


def _sync(root):
    call_command("sync_policy", dir=str(root))


def test_policy_cycle(db, client, ci, ingest_token, tmp_path):
    Cluster.objects.create(name="e2e-prod", environment=Environment.PROD.value, environment_is_manual=True)
    _import(client, ingest_token, "e2e-prod", [
        *_app("api", "api", f"{API}:1.0", {"app.kubernetes.io/name": "api"}),
        *_app("cert-manager", "cert-manager", f"{CM}:v1.16.2",
              {"app.kubernetes.io/name": "cert-manager", "app.kubernetes.io/instance": "cert-manager"}),
        APPLICATION,
    ])
    learned = {(s.tool, s.kind, s.pattern) for s in LearnedSource.objects.all()}
    assert ("api", "image", API) in learned and ("cert-manager", "image", CM) in learned
    assert ("cert-manager", "chart", "https://charts.jetstack.io/cert-manager") in learned

    # No policy yet: learning. A critical finding new to prod and an unlisted source would block; nothing does.
    r = _evaluate(client, ci, API, NEW, "1.1", [CRIT])
    assert r["verdict"] == "allow" and r["mode"] == "learning" and not r["blocking"]
    assert [f["id"] for f in r["would_block"]] == [CRIT["id"]] and r["not_allowed"]
    assert r["quarantine"]["state"] == "quarantined"  # third-party default: 3 days from this first sighting

    # The initial commit, as files.
    root = tmp_path / "policy"
    call_command("init_policy_repo", out=str(root))
    assert (root / "components/api.yaml").exists() and (root / "components/cert-manager.yaml").exists()
    call_command("check_policy", str(root))

    # Security fills the TODOs, makes api internal (no cooldown), and switches to enforce.
    for f in (root / "components").glob("*.yaml"):
        f.write_text(f.read_text().replace("TODO", "filled by security"))
    api = root / "components/api.yaml"
    api.write_text(api.read_text() + "profile: internal\n")
    pol = root / "policy.yaml"
    pol.write_text(pol.read_text().replace("mode: learning", "mode: enforce"))
    call_command("check_policy", str(root))
    _sync(root)

    # Enforce: the same release now blocks on the finding; the source is listed.
    r = _evaluate(client, ci, API, NEW, "1.1", [CRIT])
    assert r["verdict"] == "block" and r["mode"] == "enforce" and not r["not_allowed"]
    assert [f["id"] for f in r["blocking"]] == [CRIT["id"]]
    assert r["quarantine"]["state"] == "released"  # internal: cooldown 0
    c = _check(client, ci, API, NEW)
    assert c["verdict"] == "block" and c["items"][0]["state"] == "blocked"

    # The paste-ready entry, with a reason, by "pull request": the release passes.
    release = CandidateRelease.objects.get(source=API, version="1.1")
    entries = candidates.draft(release.id, reason="not reachable: TLS is terminated at the edge")["yaml"]
    body = entries.split("decisions:\n", 1)[1]
    api.write_text(proposals.add_entries(api.read_text(), body).replace("owner: TODO", "owner: security"))
    call_command("check_policy", str(root), approvals=2)
    _sync(root)
    assert _evaluate(client, ci, API, NEW, "1.1", [CRIT])["verdict"] == "allow"
    c = _check(client, ci, API, NEW)
    assert c["verdict"] == "allow" and c["items"][0]["state"] == "released"

    # Third-party: a new cert-manager digest waits its cooldown, unless released early; a hold wins.
    cm_new = "sha256:" + "e" * 64
    r = _evaluate(client, ci, CM, cm_new, "v1.16.3", [])
    assert r["verdict"] == "allow" and r["quarantine"]["state"] == "quarantined"
    from datetime import datetime

    until = datetime.fromisoformat(r["quarantine"]["until"])
    assert abs(until - (timezone.now() + timedelta(days=3))) < timedelta(minutes=1)  # 3 days from the first sighting
    c = _check(client, ci, CM, cm_new, "v1.16.3")
    assert c["verdict"] == "block" and c["items"][0]["state"] == "quarantined"
    assert _check(client, ci, CM, "sha256:" + "f" * 64, "v9")["items"][0]["state"] == "unknown"

    cm = root / "components/cert-manager.yaml"
    base = cm.read_text()
    cm.write_text(base + proposals.quarantine_yaml("release", cm_new).replace("reason: TODO", "reason: upstream security fix, verified by Security")
                .replace("TODO", "security"))
    call_command("check_policy", str(root))
    _sync(root)
    assert _check(client, ci, CM, cm_new, "v1.16.3")["items"][0]["state"] == "released"

    hold_until = (timezone.now() + timedelta(days=5)).date()
    cm.write_text(cm.read_text() + proposals.quarantine_yaml("hold", cm_new, until=hold_until)
             .replace("reason: TODO", "reason: upstream maintainer account compromised").replace("TODO", "security"))
    call_command("check_policy", str(root))
    _sync(root)
    c = _check(client, ci, CM, cm_new, "v1.16.3")
    assert c["verdict"] == "block" and c["items"][0]["state"] == "held"
    assert c["items"][0]["until"].startswith(str(hold_until + timedelta(days=1)))  # held through that day

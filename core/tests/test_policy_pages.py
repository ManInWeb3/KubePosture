"""The Gates pages of the policy (core.policy_pages), its metrics, and the MCP's paste-ready YAML."""
from __future__ import annotations

from datetime import timedelta

import pytest
from django.contrib.auth.models import User
from django.utils import timezone

from core import policy_pages
from core.cve import candidates, quarantine
from core.metrics import registry
from core.metrics.collectors import KubePostureCollector
from core.models import (
    CandidateFinding,
    CandidateImage,
    CandidateRelease,
    Image,
    LearnedSource,
    PolicyState,
    UnitDecision,
    WorkloadImageObservation,
)
from core.tests.policy_helpers import component, set_policy
from core.tests.test_gate import _world

DIG = "sha256:" + "a" * 64      # the digest _world's prod workload runs


def _candidate(purl="pkg:deb/debian/openssl"):
    now = timezone.now()
    rel = CandidateRelease.objects.create(source="ghcr.io/up/api", kind="image", name="ghcr.io/up/api", version="1",
                                          state="blocked", verdict="block", evaluated_at=now)
    img = CandidateImage.objects.create(release=rel, repository="ghcr.io/up/api", tag="1")
    CandidateFinding.objects.create(image=img, vuln_id="CVE-2026-0001", unit_key="CVE-2026-0001|openssl",
                                    pkg_name="openssl", purl=purl, installed_version="1.0", fixed_version="1.2",
                                    severity="critical", band="immediate", blocking=True, first_seen=now, last_seen=now)
    return rel


@pytest.mark.django_db
def test_sources_page():
    set_policy()
    component("api", images=["ghcr.io/up/api"])
    _world()
    now = timezone.now()
    LearnedSource.objects.create(tool="vector", kind="image", pattern="docker.io/timberio/vector", via="import",
                                 clusters=["prod-1"], first_seen=now, last_seen=now)
    page = policy_pages.sources_page()
    (api,) = page["components"]
    assert api["clusters"] == ["prod-1"] and api["images"] == ["ghcr.io/up/api"] and api["decisions"] == 0
    assert [t["tool"] for t in page["learned"]] == ["vector"] and "docker.io/timberio/vector" in page["learned"][0]["yaml"]
    assert page["unlisted"] == []
    component("other", images=["quay.io/x/*"])
    from core.models import AllowedSource

    AllowedSource.objects.filter(pattern="ghcr.io/up/api").delete()
    page = policy_pages.sources_page()
    assert page["unlisted"] == [{"repository": "ghcr.io/up/api", "clusters": ["prod-1"]}]


@pytest.mark.django_db
def test_quarantine_page_and_its_metrics():
    set_policy(profiles={"third-party": {"cooldown_days": 3, "allowed_in": ["dev"]}})
    component("api", images=["ghcr.io/up/api"])
    c, w, img = _world()
    quarantine.sight("image", "ghcr.io/up/api", digest=DIG, version="1.0", via="gate")
    # A second workload runs a tag-only reference.
    tagged = Image.objects.create(digest="sha256:" + "b" * 64, ref="ghcr.io/up/web:2", registry="ghcr.io",
                                  repository="up/web")
    WorkloadImageObservation.objects.create(workload=w, image=tagged, container_name="side", currently_deployed=True)
    Image.objects.filter(pk=img.pk).update(ref=f"ghcr.io/up/api:1.0@{DIG}")
    page = policy_pages.quarantine_page()
    (q,) = page["quarantined"]
    assert (q["state"], q["component"], q["running"][0]["cluster"]) == ("quarantined", "api", "prod-1")
    assert "release:" in q["release_yaml"] and "hold:" in q["hold_yaml"]
    assert [(r["cluster"], r["state"]) for r in page["unreleased"]] == [("prod-1", "quarantined")]
    assert [r["ref"] for r in page["by_tag"]] == ["ghcr.io/up/web:2"] and page["by_tag_total"] == 1

    registry.reset()
    fams = {f.name: f for f in KubePostureCollector().collect()}
    assert [(s.labels, s.value) for s in fams["kubeposture_quarantine_running_unreleased"].samples] == [
        ({"cluster": "prod-1"}, 1.0)]
    assert fams["kubeposture_quarantine_running_by_tag"].samples[0].value == 1.0
    assert fams["kubeposture_gate_learning"].samples[0].value == 0.0
    assert fams["kubeposture_policy_sync_age_seconds"].samples[0].value == -1.0
    assert fams["kubeposture_policy_sync_failing"].samples[0].value == 0.0
    PolicyState.objects.update(mode="learning", synced_at=timezone.now() - timedelta(minutes=3), error="boom")
    registry.reset()
    fams = {f.name: f for f in KubePostureCollector().collect()}
    assert fams["kubeposture_gate_learning"].samples[0].value == 1.0
    assert 170 < fams["kubeposture_policy_sync_age_seconds"].samples[0].value < 400
    assert fams["kubeposture_policy_sync_failing"].samples[0].value == 1.0
    registry.reset()
    # Released: off the page.
    from core.models import Artifact

    Artifact.objects.update(first_seen=timezone.now() - timedelta(days=4))
    assert policy_pages.quarantine_page()["quarantined"] == []


@pytest.mark.django_db
def test_candidate_yaml_and_proposals_page(settings):
    settings.POLICY_REPO_URL = "https://github.com/example/policy"
    set_policy(sha="abc")
    component("api", images=["ghcr.io/up/api"])
    rel = _candidate()
    paste = policy_pages.candidate_yaml(rel.id)
    assert paste["path"] == "components/api.yaml" and paste["findings"] == 1 and "reason: TODO" in paste["yaml"]
    assert "fixed in 1.2" in paste["yaml"] and paste["repo_url"].endswith("/policy")
    assert policy_pages.candidate_yaml(999) == {"yaml": "", "path": "", "findings": 0}
    page = policy_pages.proposals_page()
    assert [b["component"] for b in page["blocking"]] == ["api"] and page["expiring"] == []
    UnitDecision.objects.create(unit_key="CVE-2026-0001|openssl", status="accepted", reason="r" * 20, band="immediate",
                                expires=timezone.localdate() + timedelta(days=2), decided_by="s", source="git",
                                purl="pkg:deb/debian/openssl", images=["ghcr.io/up/api"],
                                source_path="components/api.yaml: decisions[0]")
    page = policy_pages.proposals_page()
    assert page["blocking"] == [] and [d.unit_key for d in page["expiring"]] == ["CVE-2026-0001|openssl"]
    assert policy_pages.candidate_yaml(rel.id)["yaml"] == ""          # decided now


@pytest.mark.django_db
def test_mcp_decide_release_gives_yaml_and_records_nothing():
    rel = _candidate()
    out = candidates.draft(rel.id)
    assert out["units"] == 1 and "package: pkg:deb/debian/openssl" in out["yaml"] and not UnitDecision.objects.exists()
    out = candidates.draft(rel.id, ["CVE-2026-0001|openssl"], status="not_affected", expires="2027-01-01",
                           reason="the code path is never loaded by this image")
    assert "justification: TODO" in out["yaml"] and "never loaded" in out["yaml"]
    for kw in ({"status": "upgrade"}, {"expires": "x"}):
        with pytest.raises(ValueError):
            candidates.draft(rel.id, **kw)
    with pytest.raises(ValueError, match="not in candidate"):
        candidates.draft(rel.id, ["CVE-1|x"])


@pytest.mark.django_db
def test_pages_render(client):
    set_policy()
    component("api", images=["ghcr.io/up/api"])
    _world()
    quarantine.sight("image", "ghcr.io/up/api", digest=DIG, version="1.0", via="gate")
    client.force_login(User.objects.create_user("viewer", password="x"))
    for url, text in (("/gates/sources/", "Running, not listed"), ("/gates/quarantine/", "Quarantined and held"),
                      ("/gates/proposals/", "Decisions expiring"), ("/gates/", "Policy repository")):
        r = client.get(url)
        assert r.status_code == 200 and text in r.content.decode(), url
    assert "Learning mode" not in client.get("/gates/").content.decode()

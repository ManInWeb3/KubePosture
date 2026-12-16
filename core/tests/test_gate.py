"""Workload identity (OIDC), the gate API, scoped decisions with approval,
fix locations, and the gates configuration."""
from __future__ import annotations

import json
import time
from datetime import timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.auth.models import Group, User
from django.utils import timezone

from core import gates, oidc
from core.constants import Category, Environment, PriorityBand, Severity, Source
from core.cve import assess, candidates, decisions, export, fixes
from core.cve.decisions import DecisionError, Target
from core.cve.repos import bare_purl, canonical_repo
from core.cve.units import build_units
from core.models import (
    CandidateRelease,
    Cluster,
    Finding,
    Image,
    Namespace,
    TrustedIdentity,
    UnitDecision,
    Workload,
    WorkloadImageObservation,
)

GH = "https://token.actions.githubusercontent.com"
EKS = "https://oidc.eks.example/id/ABC"
SA = "system:serviceaccount:kubeposture-import:kubeposture-import"
MIRROR_SUB = "repo:org/infra:environment:registry-mirror"


# ── Keys and tokens ──────────────────────────────────────────────


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwks(key) -> dict:
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    return {"keys": [jwk | {"kid": "k1", "use": "sig", "alg": "RS256"}]}


def _token(key, *, iss=GH, aud="kubeposture-gate", sub=MIRROR_SUB, lifetime=300, age=0, **claims) -> str:
    now = int(time.time()) - age
    body = {"iss": iss, "aud": aud, "sub": sub, "iat": now, "exp": now + lifetime, **claims}
    return jwt.encode(body, key, algorithm="RS256", headers={"kid": "k1"})


@pytest.fixture(autouse=True)
def _fresh():
    oidc.clear_cache()
    gates.reset()
    yield
    gates.reset()


@pytest.fixture
def identities(db, key):
    jwks = _jwks(key)
    mirror = TrustedIdentity.objects.create(
        name="mirror", scope="gate", issuer=GH, audience="kubeposture-gate", subject=MIRROR_SUB,
        claims={"repository": "org/infra", "ref": "refs/heads/main"}, may_record=True, jwks=jwks)
    pr = TrustedIdentity.objects.create(
        name="mirror-pr", scope="gate", issuer=GH, audience="kubeposture-gate", subject="repo:org/infra:pull_request",
        claims={"repository": "org/infra"}, jwks=jwks)
    importer = TrustedIdentity.objects.create(
        name="prod-importer", scope="ingest", issuer=EKS, audience="kubeposture", subject=SA,
        cluster="prod-1", jwks=jwks, max_lifetime_seconds=3600)
    return mirror, pr, importer


def _bearer(token: str) -> dict:
    return {"HTTP_AUTHORIZATION": f"Bearer {token}"}


MAIN = {"repository": "org/infra", "ref": "refs/heads/main"}
WHY = "no upstream release carries the fix yet"


# ── OIDC ─────────────────────────────────────────────────────────


@pytest.mark.django_db
def test_verify_accepts_only_a_matching_identity(identities, key):
    p = oidc.authenticate(_token(key, **MAIN), "gate")
    assert (p.name, p.may_record) == ("mirror", True)
    p = oidc.authenticate(_token(key, sub="repo:org/infra:pull_request", repository="org/infra"), "gate")
    assert (p.name, p.may_record) == ("mirror-pr", False)

    bad = {
        "wrong audience": _token(key, aud="sts.amazonaws.com", **MAIN),
        "expired": _token(key, age=1000, **MAIN),
        "other repository": _token(key, repository="org/other", ref="refs/heads/main"),
        "other branch": _token(key, repository="org/infra", ref="refs/heads/feature"),
        "unknown issuer": _token(key, iss="https://evil.example", **MAIN),
        "other subject": _token(key, sub="repo:org/infra:environment:other", **MAIN),
    }
    for why, tok in bad.items():
        with pytest.raises(oidc.OIDCError):
            oidc.authenticate(tok, "gate")
        assert why
    # A gate identity is not an ingest one.
    with pytest.raises(oidc.OIDCError):
        oidc.authenticate(_token(key, **MAIN), "ingest")
    # Signed by another key.
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(oidc.OIDCError):
        oidc.authenticate(_token(other, **MAIN), "gate")


@pytest.mark.django_db
def test_an_issuer_that_is_down_is_asked_once_per_window(key, monkeypatch):
    """A failed fetch must not be repeated (and a worker held for its timeout) on every request."""
    TrustedIdentity.objects.create(name="ci", scope="gate", issuer=GH, audience="kubeposture-gate",
                                   subject=MIRROR_SUB)
    calls, clock, up = [], [1000.0], [False]

    def fetch(url):
        calls.append(url)
        if not up[0]:
            raise OSError("connection refused")
        return {"issuer": GH, "jwks_uri": GH + "/jwks"} if url.endswith("openid-configuration") else _jwks(key)

    monkeypatch.setattr(oidc, "_fetch_json", fetch)
    monkeypatch.setattr(oidc.time, "monotonic", lambda: clock[0])
    tok = _token(key, **MAIN)
    for _ in range(5):
        with pytest.raises(oidc.OIDCError, match="discovery failed"):
            oidc.authenticate(tok, "gate")
    assert len(calls) == 1
    clock[0] += oidc._FAIL_FOR + 1
    up[0] = True
    assert oidc.authenticate(tok, "gate").name == "ci"
    assert len(calls) == 3  # discovery and the keys

    # The keys go stale while the issuer is down: the cached ones serve, one retry a minute.
    up[0] = False
    clock[0] += 3600 + 1
    for _ in range(5):
        assert oidc.authenticate(tok, "gate").name == "ci"
    assert len(calls) == 5
    clock[0] += oidc._KID_REFRESH_EVERY + 1
    assert oidc.authenticate(tok, "gate").name == "ci"
    assert len(calls) == 7


@pytest.mark.django_db
def test_lifetime_cap_and_disabled_identity(identities, key):
    mirror = identities[0]
    with pytest.raises(oidc.OIDCError, match="lifetime"):
        oidc.authenticate(_token(key, lifetime=7200, **MAIN), "gate")
    mirror.enabled = False
    mirror.save()
    with pytest.raises(oidc.OIDCError):
        oidc.authenticate(_token(key, **MAIN), "gate")


@pytest.mark.django_db
def test_ingest_identity_is_bound_to_its_cluster(client, identities, key):
    tok = _token(key, iss=EKS, aud="kubeposture", sub=SA)
    assert client.get("/api/v1/imports/pending/?cluster=prod-1", **_bearer(tok)).status_code == 200
    assert client.get("/api/v1/imports/pending/?cluster=prod-2", **_bearer(tok)).status_code == 403
    r = client.post("/api/v1/cluster-metadata/sync/", {"cluster": "prod-2"}, content_type="application/json",
                    **_bearer(tok))
    assert r.status_code == 403
    # A gate token is no ingest credential.
    assert client.get("/api/v1/imports/pending/?cluster=prod-1", **_bearer(_token(key, **MAIN))).status_code in (401, 403)


@pytest.mark.django_db
def test_static_tokens_can_be_switched_off(client, settings):
    from core.api.auth import generate_token
    from core.models import IngestToken

    plain, hashed = generate_token()
    IngestToken.objects.create(name="t", token_hash=hashed)
    assert client.get("/api/v1/imports/pending/?cluster=x", **_bearer(plain)).status_code == 200
    settings.INGEST_TOKENS_ENABLED = False
    assert client.get("/api/v1/imports/pending/?cluster=x", **_bearer(plain)).status_code in (401, 403)


# ── Gates configuration ──────────────────────────────────────────


def test_gates_config_is_strict_and_hashed(tmp_path, settings):
    base = gates.config_hash()
    f = tmp_path / "gates.yaml"
    f.write_text("mirror:\n  block_bands: [immediate]\n")
    settings.GATES_CONFIG_FILE = str(f)
    gates.reset()
    assert gates.config()["mirror"]["block_bands"] == ["immediate"]
    assert gates.config()["sla"]["immediate"]  # defaults kept
    assert gates.config_hash() != base
    assert not gates.blocks("out_of_band", "critical") and gates.blocks("immediate", "low")

    f.write_text("mirror:\n  block_band: [immediate]\n")
    gates.reset()
    with pytest.raises(gates.GatesConfigError):
        gates.config()


def test_oob_min_severity(tmp_path, settings):
    f = tmp_path / "gates.yaml"
    f.write_text("mirror:\n  oob_min_severity: high\n")
    settings.GATES_CONFIG_FILE = str(f)
    gates.reset()
    assert gates.blocks("out_of_band", "high") and not gates.blocks("out_of_band", "medium")
    assert gates.blocks("immediate", "medium")


# ── World ────────────────────────────────────────────────────────


def _world():
    c = Cluster.objects.create(name="prod-1", environment=Environment.PROD.value)
    ns = Namespace.objects.create(cluster=c, name="edge", internet_exposed=True)
    w = Workload.objects.create(cluster=c, namespace=ns, kind="Deployment", name="api", deployed=True,
                                publicly_exposed=True)
    img = Image.objects.create(digest="sha256:" + "a" * 64, ref="ghcr.io/up/api:1.0", registry="ghcr.io",
                               repository="up/api")
    WorkloadImageObservation.objects.create(workload=w, image=img, container_name="main", currently_deployed=True)
    return c, w, img


def _finding(c, w, img, vuln_id, pkg, *, band=PriorityBand.IMMEDIATE.value, severity=Severity.CRITICAL.value,
             fixed="1.2.3", n=[0]):
    n[0] += 1
    return Finding.objects.create(
        cluster=c, workload=w, image=img, source=Source.TRIVY.value, category=Category.VULNERABILITY.value,
        vuln_id=vuln_id, pkg_name=pkg, installed_version="1.0.0", fixed_version=fixed, title=vuln_id,
        severity=severity, effective_priority=band, hash_code=f"g{n[0]}", details={"target": "app"},
    )


def _body(findings, *, version="1.1", dry_run=False, repo="ghcr.io/up/api"):
    return {
        "source": repo, "kind": "image", "version": version, "dry_run": dry_run, "run_url": "https://ci/run/1",
        "images": [{"repository": repo, "tag": version, "digest": "sha256:" + "c" * 64,
                    "findings": findings, "packages": [{"name": "openssl", "version": "1.0.0"}]}],
    }


CRIT = {"id": "CVE-2026-0001", "package": "openssl", "installed": "1.0.0", "fixed": "1.2.3", "severity": "CRITICAL"}
LOW = {"id": "CVE-2026-0002", "package": "zlib", "installed": "1.0", "fixed": "", "severity": "LOW"}


# ── Gate API ─────────────────────────────────────────────────────


@pytest.mark.django_db
def test_gate_blocks_records_and_a_decision_lets_it_through(client, identities, key):
    c, w, img = _world()
    _finding(c, w, img, "CVE-2026-0001", "openssl")  # deployed now; the candidate still has it
    _finding(c, w, img, "CVE-2026-0009", "libxml2")  # deployed now; the candidate fixes it
    main, pr = _token(key, **MAIN), _token(key, sub="repo:org/infra:pull_request", repository="org/infra")

    # A pull request may dry-run, never record.
    r = client.post("/api/v1/gate/evaluate/", _body([CRIT, LOW], dry_run=True), content_type="application/json",
                    **_bearer(pr))
    assert r.status_code == 200, r.content
    body = r.json()
    assert body["verdict"] == "block" and body["release"] is None
    assert body["images"][0]["context"].startswith("prod workloads")
    assert [b["id"] for b in body["blocking"]] == ["CVE-2026-0001"]
    # What prod has open is not for an identity that may only dry-run (pull-request code).
    assert "closes" not in body
    r = client.post("/api/v1/gate/evaluate/", _body([CRIT, LOW], dry_run=True), content_type="application/json",
                    **_bearer(main))
    assert [x["unit"] for x in r.json()["closes"]] == ["CVE-2026-0009|libxml2"]
    assert body["config_hash"].startswith("sha256:") and body["scorer_version"]
    assert client.post("/api/v1/gate/evaluate/", _body([CRIT]), content_type="application/json",
                       **_bearer(pr)).status_code == 403
    assert CandidateRelease.objects.count() == 0

    r = client.post("/api/v1/gate/evaluate/", _body([CRIT, LOW]), content_type="application/json", **_bearer(main))
    rel = CandidateRelease.objects.get()
    assert (rel.state, rel.verdict, rel.identity) == ("blocked", "block", "mirror")
    assert r.json()["release"]["id"] == rel.id

    # Decide in KubePosture, scoped to the release's repository.
    targets = candidates.targets_from_release(rel.id, candidates.blocking_keys(rel.id))
    assert [t.images for t in targets] == [("ghcr.io/up/api",)]
    decisions.record(targets, "accepted", timezone.localdate() + timedelta(days=10), WHY, actor="a@x")

    r = client.post("/api/v1/gate/evaluate/", _body([CRIT, LOW]), content_type="application/json", **_bearer(main))
    assert r.json()["verdict"] == "allow"
    rel.refresh_from_db()
    assert rel.state == "allowed"
    # The decision does not cover another repository.
    r = client.post("/api/v1/gate/evaluate/", _body([CRIT], repo="ghcr.io/up/other", dry_run=True),
                    content_type="application/json", **_bearer(main))
    assert r.json()["images"][0]["findings"][0]["decision"] is None

    # Pushed into quarantine, then tagged.
    due = (timezone.now() + timedelta(days=3)).isoformat()
    r = client.post("/api/v1/gate/pushed/", {"source": "ghcr.io/up/api", "version": "1.1", "state": "quarantine",
                                              "due_at": due}, content_type="application/json", **_bearer(main))
    assert r.status_code == 200, r.content
    rel.refresh_from_db()
    assert rel.state == "quarantine" and rel.due_at
    assert client.post("/api/v1/gate/pushed/", {"source": "ghcr.io/up/api", "version": "9", "state": "tagged"},
                       content_type="application/json", **_bearer(main)).status_code == 404
    assert client.post("/api/v1/gate/pushed/", {"source": "ghcr.io/up/api", "version": "1.1", "state": "tagged"},
                       content_type="application/json", **_bearer(pr)).status_code == 403

    r = client.get("/api/v1/gate/report/?name=ghcr.io/up/api&version=1.1&env=prod", **_bearer(pr))
    md = r.json()["markdown"]
    assert "Closes in prod:** 1" in md and "CVE-2026-0009|libxml2" in md


@pytest.mark.django_db
def test_gate_needs_an_identity_and_valid_input(client, identities, key):
    assert client.post("/api/v1/gate/evaluate/", _body([CRIT]), content_type="application/json").status_code in (401, 403)
    importer = _token(key, iss=EKS, aud="kubeposture", sub=SA)
    assert client.post("/api/v1/gate/evaluate/", _body([CRIT]), content_type="application/json",
                       **_bearer(importer)).status_code in (401, 403)
    main = _token(key, **MAIN)
    bad = _body([CRIT]) | {"kind": "helm"}
    assert client.post("/api/v1/gate/evaluate/", bad, content_type="application/json", **_bearer(main)).status_code == 400
    r = client.get("/api/v1/gate/config", **_bearer(main))
    assert r.status_code == 200 and r.json()["hash"] == gates.config_hash()


@pytest.mark.django_db
def test_default_context_and_rendered_pod_spec(client, identities, key):
    main = _token(key, **MAIN)
    body = _body([{**CRIT, "severity": "HIGH"}], repo="ghcr.io/new/thing", dry_run=True)
    r = client.post("/api/v1/gate/evaluate/", body, content_type="application/json", **_bearer(main)).json()
    assert r["images"][0]["context"] == "default prod context"
    calm = r["images"][0]["findings"][0]["band"]
    body["workloads"] = [{"kind": "Deployment", "name": "thing", "images": ["ghcr.io/new/thing:1.1"],
                          "pod_spec": {"hostNetwork": True, "containers": [{"securityContext": {"privileged": True}}]}}]
    r = client.post("/api/v1/gate/evaluate/", body, content_type="application/json", **_bearer(main)).json()
    assert r["images"][0]["context"].startswith("rendered pod spec")
    from core.cve.units import BAND_RANK

    assert BAND_RANK[r["images"][0]["findings"][0]["band"]] >= BAND_RANK[calm]


# ── Decisions ────────────────────────────────────────────────────


def _decider(name: str, email: str = "") -> User:
    u = User.objects.create_user(name, email=email)
    u.groups.add(Group.objects.get_or_create(name="SecEngineer")[0])
    return u


def _target(**kw) -> Target:
    base = dict(unit_key="CVE-2026-0001|openssl", aliases=("GHSA-aaaa-bbbb-cccc",), purl="",
                images=("ghcr.io/up/*",), band="out_of_band", kev=False, has_fixed_version=True)
    return Target(**(base | kw))


@pytest.mark.django_db
def test_scoped_decision_matches_by_alias_and_repository_glob():
    decisions.record([_target()], "accepted", timezone.localdate() + timedelta(days=5), WHY, actor="a@x")
    m = decisions.Matcher()
    assert m.match({"GHSA-aaaa-bbbb-cccc"}, "openssl", "", "ghcr.io/up/api")
    assert m.match({"CVE-2026-0001"}, "openssl", "", "docker.io/up/api") is None
    assert m.match({"CVE-2026-0001"}, "zlib", "", "ghcr.io/up/api") is None


@pytest.mark.django_db
def test_immediate_needs_a_second_person(tmp_path, settings):
    f = tmp_path / "gates.yaml"
    f.write_text("decisions:\n  approvers: {immediate: 2}\n  max_days: {immediate: 7}\n")
    settings.GATES_CONFIG_FILE = str(f)
    gates.reset()
    t = _target(band="immediate")
    with pytest.raises(DecisionError):
        decisions.record([t], "accepted", timezone.localdate() + timedelta(days=30), WHY, actor="a@x")
    (d,) = decisions.record([t], "accepted", timezone.localdate() + timedelta(days=7), WHY, actor="a@x")
    assert d.needs_approval and not d.approved
    assert decisions.Matcher().match({"CVE-2026-0001"}, "openssl", "", "ghcr.io/up/api") is None
    assert [(p["unit"], p["id"]) for p in candidates.pending_approvals()] == [(t.unit_key, d.id)]
    a, b = _decider("a", "A@x"), _decider("b", "b@x")
    with pytest.raises(DecisionError, match="another person"):
        decisions.approve(d, a)  # the same person, whatever the spelling of the address
    d.decided_by = " A@X "  # as an older row may have stored it
    with pytest.raises(DecisionError, match="another person"):
        decisions.approve(d, a)
    d.decided_by = "a@x"
    with pytest.raises(DecisionError, match="decisions.roles"):
        decisions.approve(d, User.objects.create_user("viewer"))
    decisions.approve(d, b)
    with pytest.raises(DecisionError, match="already approved"):
        decisions.approve(d, _decider("c", "c@x"))
    assert UnitDecision.objects.get(pk=d.pk).approved_by == "b@x"
    assert candidates.pending_approvals() == []
    assert decisions.Matcher().match({"CVE-2026-0001"}, "openssl", "", "ghcr.io/up/api")


@pytest.mark.django_db
def test_decide_roles(client):
    u = User.objects.create_user("viewer", password="x")
    client.force_login(u)
    body = {"units": ["CVE-1|x"], "status": "accepted", "expires": "2099-01-01", "reason": "r"}
    assert client.post("/api/v1/cve/decisions/", body, content_type="application/json").status_code == 403
    u.groups.add(Group.objects.get_or_create(name="SecEngineer")[0])
    assert decisions.can_decide(u)


# ── Fix location and ETA ─────────────────────────────────────────


@pytest.mark.django_db
def test_fix_location_follows_the_release(client, identities, key):
    c, w, img = _world()
    _finding(c, w, img, "CVE-2026-0009", "libxml2")
    (unit,) = build_units({"band": ["immediate"]})
    loc = fixes.fix_locations([unit])[unit.key]
    assert loc["where"] == "upstream" and loc["deadline"]

    main = _token(key, **MAIN)
    client.post("/api/v1/gate/evaluate/", _body([CRIT]), content_type="application/json", **_bearer(main))
    loc = fixes.fix_locations([unit])[unit.key]
    assert (loc["where"], loc["version"]) == ("blocked", "1.1")

    decisions.record(candidates.targets_from_release(CandidateRelease.objects.get().id, ["CVE-2026-0001|openssl"]),
                     "accepted", timezone.localdate() + timedelta(days=5), WHY, actor="a@x")
    client.post("/api/v1/gate/evaluate/", _body([CRIT]), content_type="application/json", **_bearer(main))
    due = timezone.now() + timedelta(days=3)
    client.post("/api/v1/gate/pushed/", {"source": "ghcr.io/up/api", "version": "1.1", "state": "quarantine",
                                         "due_at": due.isoformat()}, content_type="application/json", **_bearer(main))
    loc = fixes.fix_locations([unit])[unit.key]
    assert loc["where"] == "in_mirror"
    soaks = sum((s["soak"] for s in gates.promotion_path("ghcr.io/up/api") if s.get("soak")),
                timedelta(0))
    assert abs((loc["eta"] - (due + soaks)).total_seconds()) < 5

    # A newer tag running on dev without the finding: in the pipeline.
    dev = Cluster.objects.create(name="dev-1", environment=Environment.DEV.value)
    dns = Namespace.objects.create(cluster=dev, name="edge")
    dw = Workload.objects.create(cluster=dev, namespace=dns, kind="Deployment", name="api", deployed=True)
    new = Image.objects.create(digest="sha256:" + "d" * 64, ref="ghcr.io/up/api:1.1", registry="ghcr.io",
                               repository="up/api")
    WorkloadImageObservation.objects.create(workload=dw, image=new, container_name="main", currently_deployed=True)
    _finding(dev, dw, new, "CVE-2026-0001", "openssl", band=PriorityBand.SCHEDULED.value)
    (unit,) = build_units({"band": ["immediate"], "environment": "prod"})
    loc = fixes.fix_locations([unit])[unit.key]
    assert (loc["where"], loc["version"], loc["env"]) == ("in_pipeline", "1.1", "dev")


# ── Decisions: band, package, approval ───────────────────────────

EVALUATE = "/api/v1/gate/evaluate/"


def _evaluate(client, token, body):
    return client.post(EVALUATE, body, content_type="application/json", **_bearer(token))


@pytest.mark.django_db
def test_a_decision_does_not_cover_a_finding_that_scores_higher_now(client, identities, key):
    """Accepted at Out-of-band; in prod's exposed context the finding is Immediate: decide again."""
    c, w, img = _world()
    _finding(c, w, img, "CVE-2026-0001", "openssl")
    main = _token(key, **MAIN)
    (d,) = decisions.record([_target(images=("ghcr.io/up/api",))], "accepted",
                            timezone.localdate() + timedelta(days=10), WHY, actor="a@x")
    m = decisions.Matcher()
    assert m.match({"CVE-2026-0001"}, "openssl", "", "ghcr.io/up/api", "out_of_band")
    assert m.match({"CVE-2026-0001"}, "openssl", "", "ghcr.io/up/api", "scheduled")
    assert m.lookup({"CVE-2026-0001"}, "openssl", "", "ghcr.io/up/api", "immediate") == (None, d)

    body = _evaluate(client, main, _body([CRIT], dry_run=True)).json()
    f = body["images"][0]["findings"][0]
    assert (f["band"], f["blocking"], f["decision"]) == ("immediate", True, None)
    assert f["needs_renewal"]["id"] == d.id and body["blocking"][0]["needs_renewal"]["band"] == "out_of_band"
    # The triage view and the alert's gauge say the same.
    (row,) = assess.assess_units(build_units({"band": ["immediate"]}))
    assert row["decision"]["needs_renewal"] and not row["decision"]["in_force"]
    from core.metrics.collectors import _cve_units

    assert [r[2] for r in _cve_units()] == ["none"]

    # An imported decision was reviewed as a pull request and carries no band: no such limit.
    UnitDecision.objects.all().delete()
    decisions.record([_target(images=("ghcr.io/up/api",), band="")], "accepted",
                     timezone.localdate() + timedelta(days=10), WHY, actor="import", source="import",
                     check_limits=False)
    assert _evaluate(client, main, _body([CRIT], dry_run=True)).json()["verdict"] == "allow"


@pytest.mark.django_db
def test_a_decision_without_a_package_covers_only_findings_without_one():
    decisions.record([_target(unit_key="CVE-2026-0001|", aliases=())], "accepted",
                     timezone.localdate() + timedelta(days=5), WHY, actor="a@x")
    m = decisions.Matcher()
    assert m.match({"CVE-2026-0001"}, "openssl", "", "ghcr.io/up/api") is None
    assert m.match({"CVE-2026-0001"}, "", "", "ghcr.io/up/api")
    # No purl, no entry in an exceptions file; the export says so and does not fail.
    out = export.export()
    assert out["entries"] == 0 and out["skipped"] == ["CVE-2026-0001|"]


@pytest.mark.django_db
def test_a_renewal_waiting_for_approval_does_not_end_the_decision_before_it(tmp_path, settings):
    f = tmp_path / "gates.yaml"
    f.write_text("decisions:\n  approvers: {immediate: 2}\n  max_days: {immediate: 7}\n")
    settings.GATES_CONFIG_FILE = str(f)
    gates.reset()
    t, day = _target(band="immediate"), timezone.localdate()
    (first,) = decisions.record([t], "accepted", day + timedelta(days=3), WHY, actor="a@x")
    decisions.approve(first, _decider("b", "b@x"))
    (renewal,) = decisions.record([t], "accepted", day + timedelta(days=7), WHY, actor="a@x")

    assert decisions.in_force() == [first] and decisions.pending() == [renewal]
    assert decisions.Matcher().match({"CVE-2026-0001"}, "openssl", "", "ghcr.io/up/api", "immediate") == first
    assert assess.latest_decisions([t.unit_key])[t.unit_key] == first  # the MCP server reads the same

    decisions.approve(renewal, _decider("c", "c@x"))
    assert decisions.in_force() == [renewal] and decisions.pending() == []


@pytest.mark.django_db
def test_not_affected_on_a_deployed_unit_needs_evidence_on_every_path(client):
    c, w, img = _world()
    _finding(c, w, img, "CVE-2026-0001", "openssl")
    client.force_login(_decider("a", "a@x"))
    body = {"units": ["CVE-2026-0001|openssl"], "status": "not_affected", "reason": WHY,
            "expires": (timezone.localdate() + timedelta(days=5)).isoformat()}
    r = client.post("/api/v1/cve/decisions/", body, content_type="application/json")
    assert r.status_code == 400 and "not_affected needs" in r.content.decode()
    r = client.post("/api/v1/cve/decisions/", body | {"release_id": [1]}, content_type="application/json")
    assert r.status_code == 400  # not a 500


# ── Gate input and recording ─────────────────────────────────────


@pytest.mark.django_db
def test_gate_input_is_strict(client, identities, key, settings):
    main = _token(key, **MAIN)

    def post(change=None, finding=None, **extra):
        body = _body([{**CRIT, **(finding or {})}], dry_run=True) | (change or {})
        return client.post(EVALUATE, body, content_type="application/json", **_bearer(main), **extra)

    # A severity the scorer does not know would score as the lowest and pass.
    r = post(finding={"severity": "important"})
    assert r.status_code == 400 and r.json()["detail"].startswith("images[0].findings[0].severity: one of")
    r = post(finding={"severity": " Critical "})
    assert r.status_code == 200 and r.json()["images"][0]["findings"][0]["severity"] == "critical"
    assert post(finding={"severity": None}).json()["images"][0]["findings"][0]["severity"] == "unknown"
    for change in ({"dry_run": "false"}, {"break_glass": 1}, {"run_url": "javascript:alert(1)"}, {"source": "  "},
                   {"source": "ghcr.io/" + "a" * 260}):
        assert post(change).status_code == 400, change
    odd = {"workloads": [{"kind": "Deployment", "name": "x", "images": ["ghcr.io/up/api:1.1"],
                          "pod_spec": {"volumes": 5, "containers": [{"securityContext": "no"}, "x"],
                                       "initContainers": {"a": 1}}}]}
    assert post(odd).status_code == 200
    settings.GATE_MAX_BODY_BYTES = 10
    assert post().status_code == 413


@pytest.mark.django_db
def test_a_pushed_release_keeps_its_place_and_blocked_time_is_kept(client, identities, key):
    _world()
    main = _token(key, **MAIN)
    _evaluate(client, main, _body([LOW]))
    rel = CandidateRelease.objects.get()
    assert (rel.state, rel.blocked_since) == ("allowed", None)
    client.post("/api/v1/gate/pushed/", {"source": "ghcr.io/up/api", "version": "1.1", "state": "quarantine",
                                         "run_url": "https://ci/run/2"}, content_type="application/json",
                **_bearer(main))
    r = client.post("/api/v1/gate/pushed/", {"source": "ghcr.io/up/api", "version": "1.1", "state": "quarantine",
                                             "run_url": "javascript:alert(1)"}, content_type="application/json",
                    **_bearer(main))
    assert r.status_code == 400 and r.json()["detail"] == "run_url: an https:// address"
    _evaluate(client, main, _body([LOW]))
    rel.refresh_from_db()
    assert rel.state == "quarantine"  # judged again: still in the mirror

    _evaluate(client, main, _body([CRIT, LOW]))
    rel.refresh_from_db()
    since, seen = rel.blocked_since, rel.images.get().findings.get(vuln_id="CVE-2026-0002").first_seen
    assert rel.state == "blocked" and since
    _evaluate(client, main, _body([CRIT, LOW]))
    rel.refresh_from_db()
    assert rel.blocked_since == since
    assert rel.images.get().findings.get(vuln_id="CVE-2026-0002").first_seen == seen

    targets = candidates.targets_from_release(rel.id, candidates.blocking_keys(rel.id))
    decisions.record(targets, "accepted", timezone.localdate() + timedelta(days=5), WHY, actor="a@x")
    _evaluate(client, main, _body([CRIT, LOW]))
    rel.refresh_from_db()
    assert (rel.state, rel.blocked_since) == ("quarantine", None)


# ── Fix location: what counts as a fix ───────────────────────────


@pytest.mark.django_db
def test_the_version_a_unit_runs_or_an_older_one_is_not_its_fix(client, identities, key):
    """Releases judged before a vulnerability was known have no row for it, affected or not."""
    c, w, img = _world()  # prod runs ghcr.io/up/api:1.0
    main = _token(key, **MAIN)

    def mirrored(version, openssl):
        body = _body([LOW], version=version)
        body["images"][0]["packages"] = [{"name": "openssl", "version": openssl}] if openssl else []
        body["images"][0]["digest"] = ""
        assert _evaluate(client, main, body).json()["verdict"] == "allow"

    mirrored("1.0", "1.0.0")   # what prod runs
    mirrored("0.9", "0.9.0")   # older, as affected
    mirrored("0.8", None)      # sent no package list: proves nothing
    _finding(c, w, img, "CVE-2026-0001", "openssl")  # published now: installed 1.0.0, fixed in 1.2.3
    (unit,) = build_units({"band": ["immediate"]})
    loc = fixes.fix_locations([unit])[unit.key]
    assert (loc["where"], loc["eta"], loc["late"]) == ("upstream", None, False)
    # Past the deadline with no fix on its way is late.
    later = timezone.now() + gates.sla("immediate") + timedelta(hours=1)
    assert fixes.fix_locations([unit], now=later)[unit.key]["late"]
    # Judged again after the finding was known, by a scanner that does not report it yet:
    # the version prod runs is still not its own fix.
    mirrored("1.0", "1.0.0")
    assert CandidateRelease.objects.get(version="1.0").evaluated_at > unit.first_seen
    assert fixes.fix_locations([unit])[unit.key]["where"] == "upstream"

    mirrored("1.1", "1.2.3")   # judged before the finding was known here too, but holds the fixed version
    CandidateRelease.objects.filter(version="1.1").update(evaluated_at=unit.first_seen - timedelta(days=1))
    loc = fixes.fix_locations([unit])[unit.key]
    assert (loc["where"], loc["version"]) == ("in_mirror", "1.1")


@pytest.mark.django_db
def test_only_a_newer_image_earlier_on_the_path_is_on_its_way():
    c, w, img = _world()
    _finding(c, w, img, "CVE-2026-0001", "openssl")
    dev = Cluster.objects.create(name="dev-1", environment=Environment.DEV.value)
    dw = Workload.objects.create(cluster=dev, namespace=Namespace.objects.create(cluster=dev, name="edge"),
                                 kind="Deployment", name="api", deployed=True)
    old = Image.objects.create(digest="sha256:" + "b" * 64, ref="ghcr.io/up/api:0.9", registry="ghcr.io",
                               repository="up/api")
    obs = WorkloadImageObservation.objects.create(workload=dw, image=old, container_name="main",
                                                  currently_deployed=True)
    _finding(dev, dw, old, "CVE-2026-0002", "zlib", band=PriorityBand.SCHEDULED.value)  # scanned, without the unit
    started = WorkloadImageObservation.objects.get(workload=w).first_seen_at
    WorkloadImageObservation.objects.filter(pk=obs.pk).update(first_seen_at=started - timedelta(days=30))
    (unit,) = build_units({"band": ["immediate"]})
    assert fixes.fix_locations([unit])[unit.key]["where"] == "upstream"  # dev has run it since before prod's
    WorkloadImageObservation.objects.filter(pk=obs.pk).update(first_seen_at=started + timedelta(days=1))
    loc = fixes.fix_locations([unit])[unit.key]
    assert (loc["where"], loc["version"], loc["env"]) == ("in_pipeline", "0.9", "dev")
    # The same image in prod itself is not on its way anywhere.
    dev.environment = Environment.PROD.value
    dev.save()
    assert fixes.fix_locations([unit])[unit.key]["where"] == "upstream"


# ── Configuration and purls ──────────────────────────────────────


@pytest.mark.parametrize("text", [
    "mirror:\n",                                                     # a null block
    "sla: {immediate: 2}\n",                                         # not a duration string
    "promotion:\n  groups:\n    default: [{env: dev, soak: 24h}, {env: prod, soak: soon}]\n",  # last soak is parsed too
])
def test_gates_config_refuses_what_it_would_trip_on_later(tmp_path, settings, text):
    f = tmp_path / "gates.yaml"
    f.write_text(text)
    settings.GATES_CONFIG_FILE = str(f)
    gates.reset()
    with pytest.raises(gates.GatesConfigError):
        gates.config()


def test_bare_purl_keeps_an_npm_scope():
    assert bare_purl("pkg:npm/@types/node") == "pkg:npm/@types/node"
    assert bare_purl("pkg:npm/%40types/node@20.1.0?arch=x#sub") == "pkg:npm/@types/node"
    assert bare_purl("pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12") == "pkg:deb/debian/openssl"
    assert bare_purl("") == ""


# ── Cases around the rules above ─────────────────────────────────


@pytest.mark.django_db
def test_evaluate_needs_a_declared_length(client, identities, key):
    """Without Content-Length the size cap could not be checked before the body is parsed."""
    r = client.post(EVALUATE, _body([CRIT], dry_run=True), content_type="application/json",
                    **_bearer(_token(key, **MAIN)), CONTENT_LENGTH="")
    assert r.status_code == 411


@pytest.mark.django_db
def test_an_ingest_identity_without_a_cluster_writes_nothing(client, identities, key):
    importer = identities[2]
    importer.cluster = ""
    importer.save()
    tok = _token(key, iss=EKS, aud="kubeposture", sub=SA)
    assert client.get("/api/v1/imports/pending/?cluster=prod-1", **_bearer(tok)).status_code == 403
    r = client.post("/api/v1/cluster-metadata/sync/", {"cluster": "prod-1"}, content_type="application/json",
                    **_bearer(tok))
    assert r.status_code == 403


@pytest.mark.parametrize("spelled, canonical", [
    ("nginx", "docker.io/library/nginx"),
    ("nginx:1.27@sha256:abc", "docker.io/library/nginx"),
    ("timberio/vector", "docker.io/timberio/vector"),
    ("docker.io/nginx", "docker.io/library/nginx"),
    ("index.docker.io/nginx", "docker.io/library/nginx"),
    ("registry-1.docker.io/library/nginx", "docker.io/library/nginx"),
    ("docker.io/timberio/vector:0.50.0", "docker.io/timberio/vector"),
    ("ghcr.io/up/api", "ghcr.io/up/api"),
    ("localhost:5000/api:1", "localhost:5000/api"),
    ("localhost/api", "localhost/api"),
    # Docker Hub's name elsewhere in the reference is a path, not the registry.
    ("ghcr.io/docker.io/nginx", "ghcr.io/docker.io/nginx"),
    ("evil.example/docker.io/library/nginx", "evil.example/docker.io/library/nginx"),
    ("docker.io.evil.example/nginx", "docker.io.evil.example/nginx"),
    ("ghcr.io/", "ghcr.io/"),
])
def test_a_repository_has_one_spelling(spelled, canonical):
    assert canonical_repo(spelled) == canonical


@pytest.mark.django_db
def test_closes_finds_a_docker_hub_image_however_it_is_spelled(client, identities, key):
    """Prod runs `nginx`; the pipeline names it docker.io/library/nginx."""
    c, w, _ = _world()
    hub = Image.objects.create(digest="sha256:" + "d" * 64, ref="nginx:1.0", registry="", repository="nginx")
    WorkloadImageObservation.objects.create(workload=w, image=hub, container_name="proxy", currently_deployed=True)
    _finding(c, w, hub, "CVE-2026-0009", "libxml2")
    main = _token(key, **MAIN)
    for spelled in ("docker.io/library/nginx", "nginx", "index.docker.io/library/nginx"):
        body = _evaluate(client, main, _body([LOW], repo=spelled, dry_run=True)).json()
        assert [(x["unit"], x["repository"]) for x in body["closes"]] == [
            ("CVE-2026-0009|libxml2", "docker.io/library/nginx")], spelled
    # Another repository with the same last segment is not it.
    body = _evaluate(client, main, _body([LOW], repo="ghcr.io/other/nginx", dry_run=True)).json()
    assert body["closes"] == []


@pytest.mark.django_db
def test_workloads_that_score_the_same_are_scored_once():
    from core.cve import gate as release_gate

    c, w, _ = _world()
    same = [Workload.objects.create(cluster=c, namespace=w.namespace, kind="Deployment", name=f"api-{i}",
                                    deployed=True, publicly_exposed=True) for i in range(3)]
    inner = Workload.objects.create(cluster=c, namespace=Namespace.objects.create(cluster=c, name="inner"),
                                    kind="Deployment", name="job", deployed=True)
    dev = Cluster.objects.create(name="dev-1", environment=Environment.DEV.value)
    elsewhere = Workload.objects.create(cluster=dev, namespace=Namespace.objects.create(cluster=dev, name="edge"),
                                        kind="Deployment", name="api", deployed=True)
    assert release_gate._distinct([w, *same, inner, elsewhere]) == [w, inner, elsewhere]


@pytest.mark.django_db
def test_pending_approvals_are_listed_per_scope_and_only_while_they_can_be_approved(tmp_path, settings):
    f = tmp_path / "gates.yaml"
    f.write_text("decisions:\n  approvers: {immediate: 2}\n  max_days: {immediate: 7}\n")
    settings.GATES_CONFIG_FILE = str(f)
    gates.reset()
    day = timezone.localdate()

    def ask(repo):
        (d,) = decisions.record([_target(band="immediate", images=(repo,))], "accepted", day + timedelta(days=7), WHY,
                                actor="a@x")
        return d

    def waiting(keys=None):
        return {p["id"] for p in candidates.pending_approvals(keys)}

    api, web = ask("ghcr.io/up/api"), ask("ghcr.io/up/web")
    assert waiting() == {api.id, web.id}  # one unit, two scopes: both are there to approve
    assert waiting(["CVE-2026-0001|openssl"]) == {api.id, web.id} and waiting(["CVE-2026-0002|zlib"]) == set()
    again = ask("ghcr.io/up/api")
    assert waiting() == {again.id, web.id}  # replaced by a newer row of its scope
    UnitDecision.objects.filter(pk=web.pk).update(expires=day - timedelta(days=1))
    assert waiting() == {again.id}  # expired while it waited
    # What is no longer listed cannot be approved into force behind the newer request's back.
    b = _decider("b", "b@x")
    for gone in (api, web):
        with pytest.raises(DecisionError, match="no longer waits"):
            decisions.approve(UnitDecision.objects.get(pk=gone.pk), b)
    decisions.approve(again, b)
    assert decisions.in_force() == [again] and waiting() == set()


@pytest.mark.django_db
def test_a_candidate_shows_only_the_pending_approval_that_covers_it(client, identities, key, tmp_path, settings):
    f = tmp_path / "gates.yaml"
    f.write_text("decisions:\n  approvers: {immediate: 2}\n  max_days: {immediate: 7}\n")
    settings.GATES_CONFIG_FILE = str(f)
    gates.reset()
    c, w, img = _world()
    _finding(c, w, img, "CVE-2026-0001", "openssl")
    _evaluate(client, _token(key, **MAIN), _body([CRIT]))
    rel = CandidateRelease.objects.get()
    day = timezone.localdate() + timedelta(days=7)
    decisions.record([_target(band="immediate", images=("ghcr.io/up/web",))], "accepted", day, WHY, actor="a@x")
    (row,) = [u for u in candidates.detail(rel.id)["units"] if u["blocking"]]
    assert row["pending_approval"] is None  # waits for approval, but for another repository
    (mine,) = decisions.record(candidates.targets_from_release(rel.id, [row["unit"]]), "accepted", day, WHY, actor="a@x")
    (row,) = [u for u in candidates.detail(rel.id)["units"] if u["blocking"]]
    assert row["pending_approval"]["id"] == mine.id


@pytest.mark.django_db
def test_a_release_decision_also_covers_the_id_the_scanner_reported(client, identities, key):
    """The unit is keyed by its CVE; the scanner reported the GHSA, which the advisory ties to it."""
    from core.models import OsvAdvisory

    _world()
    OsvAdvisory.objects.create(osv_id="GHSA-aaaa-bbbb-cccc", ecosystem="Go", aliases=["CVE-2026-0001"])
    main = _token(key, **MAIN)
    ghsa = {**CRIT, "id": "GHSA-aaaa-bbbb-cccc"}
    assert _evaluate(client, main, _body([ghsa])).json()["verdict"] == "block"
    rel = CandidateRelease.objects.get()
    (target,) = candidates.targets_from_release(rel.id, candidates.blocking_keys(rel.id))
    assert {target.unit_key.partition("|")[0], *target.aliases} == {"CVE-2026-0001", "GHSA-aaaa-bbbb-cccc"}
    decisions.record([target], "accepted", timezone.localdate() + timedelta(days=5), WHY, actor="a@x")
    # Reported under either id from now on, the decision covers it.
    assert _evaluate(client, main, _body([ghsa])).json()["verdict"] == "allow"
    assert _evaluate(client, main, _body([CRIT], dry_run=True)).json()["verdict"] == "allow"


@pytest.mark.django_db
def test_a_decision_holds_through_its_last_utc_day(settings):
    """Expiry is a date; the server's day is UTC, not the framework's default zone."""
    from datetime import datetime
    from datetime import timezone as tz

    assert settings.TIME_ZONE == "UTC" and timezone.localdate() == datetime.now(tz.utc).date()
    last = timezone.localdate() + timedelta(days=1)
    (d,) = decisions.record([_target()], "accepted", last, WHY, actor="a@x")
    assert decisions.in_force(today=last) == [d]
    assert decisions.in_force(today=last + timedelta(days=1)) == []


@pytest.mark.django_db
def test_a_candidate_names_the_decision_to_renew(client, identities, key):
    """Blocked only because the finding outgrew its decision: the page points at that decision."""
    c, w, img = _world()
    _finding(c, w, img, "CVE-2026-0001", "openssl")
    (d,) = decisions.record([_target(images=("ghcr.io/up/api",))], "accepted",
                            timezone.localdate() + timedelta(days=10), WHY, actor="a@x")
    assert _evaluate(client, _token(key, **MAIN), _body([CRIT])).json()["verdict"] == "block"
    (row,) = candidates.detail(CandidateRelease.objects.get().id)["units"]
    assert (row["blocking"], row["decision"]) == (True, None)
    assert row["needs_renewal"] == {"id": d.id, "band": "out_of_band", "status": "accepted"}

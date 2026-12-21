"""The gate rule with the policy repository: learning / enforce, the ratchet, allowed sources,
onboarding, quarantine, `gate/check` and the promotion verdict of `report`."""
from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from core import gates
from core.cve import check, gate, quarantine
from core.models import Artifact, CandidateRelease, UnitDecision
from core.tests import test_gate as _tg
from core.tests.policy_helpers import component, set_policy
from core.tests.test_gate import CRIT, LOW, MAIN, _bearer, _body, _finding, _token, _world

key = _tg.key                 # fixtures shared with test_gate
identities = _tg.identities

DIG = "sha256:" + "c" * 64
OTHER = "sha256:" + "d" * 64
REASON = "no upstream release carries the fix yet"


@pytest.fixture(autouse=True)
def _fresh():
    gates.reset()
    yield
    gates.reset()


def _eval(findings, **kw):
    return gate.evaluate(gate.parse_request(_body(findings, **kw)))


def _allow_api(**kw):
    return component("api", images=["ghcr.io/up/api"], **kw)


# ── Mode ─────────────────────────────────────────────────────────


@pytest.mark.django_db
def test_no_policy_is_learning_allow_with_what_would_block():
    r = _eval([CRIT, LOW])
    assert (r["verdict"], r["mode"], r["blocking"]) == ("allow", "learning", [])
    assert [b["id"] for b in r["would_block"]] == ["CVE-2026-0001"]
    assert r["not_allowed"] == [{"kind": "image", "source": "ghcr.io/up/api"}]
    assert r["component"] is None and r["policy_sha"] == ""


@pytest.mark.django_db
def test_enforce_blocks_a_new_finding_and_an_unlisted_source():
    set_policy()
    r = _eval([CRIT])
    assert r["verdict"] == "block" and r["blocking"] == r["would_block"] and r["not_allowed"]
    _allow_api()
    r = _eval([LOW])
    assert (r["verdict"], r["not_allowed"], r["component"]) == ("allow", [], "api")
    assert _eval([CRIT])["verdict"] == "block"


@pytest.mark.django_db
def test_a_listed_chart_with_an_unlisted_image_blocks_in_enforce():
    set_policy()
    component("web", charts=["https://charts.example.org/web"])
    body = _body([LOW]) | {"source": "https://charts.example.org/web", "kind": "chart"}
    r = gate.evaluate(gate.parse_request(body))
    assert r["component"] == "web" and r["not_allowed"] == [{"kind": "image", "source": "ghcr.io/up/api"}]
    assert r["verdict"] == "block"
    body["source"] = "https://charts.example.org/other"
    r = gate.evaluate(gate.parse_request(body))
    assert {"kind": "chart", "source": "https://charts.example.org/other"} in r["not_allowed"]


@pytest.mark.django_db
def test_onboarding_passes_until_its_date():
    set_policy()
    _allow_api(onboarding_until=timezone.localdate() + timedelta(days=3))
    r = _eval([CRIT])
    assert r["verdict"] == "allow" and r["would_block"] and r["onboarding_until"]
    from core.models import PolicyComponent

    PolicyComponent.objects.filter(name="api").update(onboarding_until=timezone.localdate() - timedelta(days=1))
    assert _eval([CRIT])["verdict"] == "block"


# ── Ratchet ──────────────────────────────────────────────────────


@pytest.mark.django_db
def test_ratchet_a_finding_running_in_the_target_does_not_block():
    set_policy()
    _allow_api()
    c, w, img = _world()
    assert _eval([CRIT])["verdict"] == "block"           # nothing deployed has it: new
    _finding(c, w, img, "CVE-2026-0001", "openssl")       # now prod runs it on the same repository
    r = _eval([CRIT])
    row = r["images"][0]["findings"][0]
    assert r["verdict"] == "allow" and row["known_in_target"] and not row["blocking"]
    set_policy(gate={"ratchet": False})
    assert _eval([CRIT])["verdict"] == "block"


@pytest.mark.django_db
def test_ratchet_same_unit_on_another_repository_still_blocks():
    set_policy()
    component("all", images=["*"])
    c, w, img = _world()
    _finding(c, w, img, "CVE-2026-0001", "openssl")
    assert _eval([CRIT], repo="ghcr.io/up/other")["verdict"] == "block"


@pytest.mark.django_db
def test_an_expired_git_decision_on_a_new_finding_blocks_a_valid_one_passes(settings):
    settings.POLICY_REPO_URL = "https://github.com/example/policy"
    set_policy()
    _allow_api()
    d = UnitDecision.objects.create(unit_key="CVE-2026-0001|openssl", status="accepted", reason=REASON,
                                    expires=timezone.localdate() - timedelta(days=1), decided_by="security",
                                    band="immediate", source="git", images=["ghcr.io/up/api"])
    assert _eval([CRIT])["verdict"] == "block"
    UnitDecision.objects.filter(pk=d.pk).update(expires=timezone.localdate() + timedelta(days=3))
    r = _eval([CRIT])
    assert r["verdict"] == "allow" and r["images"][0]["findings"][0]["decision"]["id"] == d.pk
    # A decision made in KubePosture does not count once a repository is configured.
    UnitDecision.objects.filter(pk=d.pk).update(source="kubeposture")
    assert _eval([CRIT])["verdict"] == "block"


@pytest.mark.django_db
def test_a_profile_gate_override_relaxes_its_components():
    set_policy(profiles={"third-party": {"cooldown_days": 0, "gate": {}},
                         "internal": {"cooldown_days": 0, "gate": {"block_bands": ["immediate"]}}})
    _allow_api(profile="internal")
    r = _eval([CRIT])
    assert r["images"][0]["findings"][0]["band"] == "out_of_band"   # the default context: not exposed
    assert r["verdict"] == "allow"
    component("web", images=["ghcr.io/up/web"])                  # third-party: out_of_band blocks
    assert _eval([CRIT], repo="ghcr.io/up/web")["verdict"] == "block"


# ── Quarantine ───────────────────────────────────────────────────


@pytest.mark.django_db
def test_quarantine_counts_from_the_first_sighting(client, identities, key):
    set_policy(mode="learning", profiles={"third-party": {"cooldown_days": 3, "allowed_in": ["dev"]}})
    main = _token(key, **MAIN)
    r = client.post("/api/v1/gate/evaluate/", _body([LOW]), content_type="application/json", **_bearer(main)).json()
    q = r["quarantine"]
    assert q["state"] == "quarantined" and q["profile"] == "third-party"
    art = Artifact.objects.get(digest=DIG)
    assert (art.first_seen_via, art.first_seen_where) == ("gate", "ghcr.io/up/api")
    release = CandidateRelease.objects.get()
    assert release.due_at.isoformat() == q["until"] and abs(release.due_at - art.first_seen - timedelta(days=3)) < timedelta(seconds=1)
    # A later call does not move the first sighting.
    first = art.first_seen
    client.post("/api/v1/gate/evaluate/", _body([LOW]), content_type="application/json", **_bearer(main))
    art.refresh_from_db()
    assert art.first_seen == first and art.last_seen > first
    # The clock moves: released.
    Artifact.objects.filter(pk=art.pk).update(first_seen=first - timedelta(days=3, seconds=1))
    r = client.post("/api/v1/gate/evaluate/", _body([LOW]), content_type="application/json", **_bearer(main)).json()
    assert r["quarantine"]["state"] == "released" and r["quarantine"]["until"] is None
    assert CandidateRelease.objects.get().due_at is None


@pytest.mark.django_db
def test_a_dry_run_records_no_sighting(client, identities, key):
    pr_token = _token(key, sub="repo:org/infra:pull_request", repository="org/infra")
    r = client.post("/api/v1/gate/evaluate/", _body([LOW], dry_run=True), content_type="application/json",
                    **_bearer(pr_token))
    assert r.status_code == 200 and r.json()["quarantine"]["state"] == "quarantined"
    assert not Artifact.objects.exists()



@pytest.mark.django_db
def test_a_recorded_chart_release_sights_the_chart_by_version(client, identities, key):
    main = _token(key, **MAIN)
    body = _body([LOW]) | {"source": "oci://ghcr.io/up/charts/web/", "kind": "chart"}
    assert client.post("/api/v1/gate/evaluate/", body, content_type="application/json", **_bearer(main)).status_code == 200
    a = Artifact.objects.get(kind="chart")
    assert (a.repository, a.version, a.digest, a.first_seen_via) == ("ghcr.io/up/charts/web", "1.1", "", "gate")

def test_state_rules():
    now = timezone.now()
    prof = ("third-party", {"cooldown_days": 3})
    seen = now - timedelta(days=1)

    def e(kind, until=None):
        from types import SimpleNamespace

        return SimpleNamespace(kind=kind, until=until, reason="r", path="components/x.yaml: x[0]")

    assert quarantine.state_for(first_seen=seen, digest=DIG, profile=prof, now=now).state == "quarantined"
    assert quarantine.state_for(first_seen=None, digest=DIG, profile=prof, now=now).until == now + timedelta(days=3)
    assert quarantine.state_for(first_seen=seen, digest=DIG, profile=("internal", {"cooldown_days": 0}), now=now).state == "released"
    assert quarantine.state_for(first_seen=seen, digest=DIG, profile=prof, entries=[e("release")], now=now).state == "released"
    held = quarantine.state_for(first_seen=now - timedelta(days=30), digest=DIG, profile=prof,
                                entries=[e("release"), e("hold", now.date() + timedelta(days=2))], now=now)
    assert held.state == "held" and held.until.date() == now.date() + timedelta(days=3)
    expired = quarantine.state_for(first_seen=now - timedelta(days=30), digest=DIG, profile=prof,
                                   entries=[e("hold", now.date() - timedelta(days=1))], now=now)
    assert expired.state == "released"
    # Entries apply to digests only.
    assert quarantine.state_for(first_seen=seen, digest="", profile=prof, entries=[e("release")], now=now).state == "quarantined"
    assert held.public()["state"] == "held" and held.public()["first_seen"]


@pytest.mark.django_db
def test_imports_of_a_known_digest_keep_its_first_sighting():
    t0 = timezone.now() - timedelta(days=5)
    quarantine.sight("image", "ghcr.io/up/api", digest=DIG, version="1", via="gate", where="mirror", now=t0)
    n = quarantine.sight_images([("ghcr.io/up/api", DIG, "1"), ("ghcr.io/up/web", OTHER, "2"), ("x", "", "3")],
                                via="import", where="prod-1")
    assert n == 1
    a = Artifact.objects.get(digest=DIG)
    assert a.first_seen == t0 and a.first_seen_via == "gate" and a.last_seen > t0
    assert Artifact.objects.get(digest=OTHER).first_seen_where == "prod-1"
    assert quarantine.sight_images([], via="import", where="x") == 0
    # A classic chart is keyed by version.
    quarantine.sight("chart", "charts.example.org/web", version="1.0", via="gate")
    quarantine.sight("chart", "charts.example.org/web", version="1.0", via="gate")
    assert Artifact.objects.filter(kind="chart").count() == 1
    assert quarantine.first_seen("chart", "charts.example.org/web", version="1.0")


# ── gate/check ───────────────────────────────────────────────────


def _check_body(env="prod", **kw):
    return {"env": env, "images": [{"repository": "ghcr.io/up/api", "tag": "1.1", "digest": DIG}], **kw}


@pytest.mark.django_db
def test_check_states(client, identities, key):
    set_policy(profiles={"third-party": {"cooldown_days": 1, "allowed_in": ["dev"], "require_digest": True}})
    _allow_api()
    pr_token = _token(key, sub="repo:org/infra:pull_request", repository="org/infra")   # dry-run identity may check

    def ask(body):
        r = client.post("/api/v1/gate/check/", body, content_type="application/json", **_bearer(pr_token))
        assert r.status_code == 200, r.content
        return r.json()

    r = ask(_check_body())
    assert (r["verdict"], r["items"][0]["state"]) == ("block", "unknown")
    quarantine.sight("image", "ghcr.io/up/api", digest=DIG, version="1.1", via="gate")
    r = ask(_check_body())
    item = r["items"][0]
    assert (r["verdict"], item["state"], item["component"]) == ("block", "quarantined", "api") and item["until"]
    assert ask(_check_body("dev"))["verdict"] == "allow"                     # allowed_in
    Artifact.objects.update(first_seen=timezone.now() - timedelta(days=2))
    r = ask(_check_body())
    assert (r["verdict"], r["items"][0]["state"]) == ("allow", "released")
    assert "released" in r["markdown"] and r["mode"] == "enforce"
    r = ask({"env": "prod", "images": [{"repository": "ghcr.io/up/api", "tag": "1.1"}]})
    assert (r["verdict"], r["items"][0]["state"]) == ("block", "unpinned")
    r = ask({"env": "prod", "images": [{"repository": "docker.io/library/nginx", "tag": "1", "digest": OTHER}]})
    assert r["items"][0]["not_allowed"] and r["verdict"] == "block"
    assert client.post("/api/v1/gate/check/", {"env": "moon"}, content_type="application/json",
                       **_bearer(pr_token)).status_code == 400
    assert client.post("/api/v1/gate/check/", _check_body(), content_type="application/json").status_code in (401, 403)


@pytest.mark.django_db
def test_check_hold_and_release_entries():
    set_policy(profiles={"third-party": {"cooldown_days": 3}})
    _allow_api(hold=[(DIG, timezone.localdate() + timedelta(days=1))])
    quarantine.sight("image", "ghcr.io/up/api", digest=DIG, version="1.1", via="gate",
                     now=timezone.now() - timedelta(days=10))
    r = check.check(check.parse(_check_body()))
    assert (r["verdict"], r["items"][0]["state"]) == ("block", "held")
    from core.models import PolicyComponent

    PolicyComponent.objects.all().delete()
    _allow_api(release=[DIG])
    quarantine.sight("image", "ghcr.io/up/api", digest=OTHER, version="1.2", via="gate")
    r = check.check(check.parse({"env": "prod", "images": [{"repository": "ghcr.io/up/api", "tag": "1.1", "digest": DIG},
                                                            {"repository": "ghcr.io/up/api", "tag": "1.2", "digest": OTHER}]}))
    assert [i["state"] for i in r["items"]] == ["released", "quarantined"]


@pytest.mark.django_db
def test_check_blocked_by_a_candidate_finding_and_learning_answers_allow(client, identities, key):
    set_policy()
    _allow_api()
    client.post("/api/v1/gate/evaluate/", _body([CRIT]), content_type="application/json", **_bearer(_token(key, **MAIN)))
    r = check.check(check.parse(_check_body()))
    item = r["items"][0]
    assert (r["verdict"], item["state"]) == ("block", "blocked") and item["blocking"][0]["id"] == "CVE-2026-0001"
    set_policy(mode="learning")
    r = check.check(check.parse(_check_body()))
    assert r["verdict"] == "allow" and r["items"][0]["would_block"] and "learning" in r["markdown"]


@pytest.mark.django_db
def test_check_runtime_finding_of_the_digest_counts_and_the_ratchet_applies():
    set_policy()
    _allow_api()
    c, w, img = _world()                                      # prod runs digest a…a
    quarantine.sight("image", "ghcr.io/up/api", digest=img.digest, version="1.0", via="import")
    _finding(c, w, img, "CVE-2026-0001", "openssl")
    # Running in prod already: the ratchet lets it through to prod, not to a fresh environment.
    body = {"images": [{"repository": "ghcr.io/up/api", "tag": "1.0", "digest": img.digest}]}
    assert check.check(check.parse({"env": "prod", **body}))["verdict"] == "allow"
    r = check.check(check.parse({"env": "staging", **body}))
    assert r["verdict"] == "block" and r["items"][0]["blocking"][0]["origin"] == "runtime"


@pytest.mark.django_db
def test_check_charts_by_oci_digest_and_by_version():
    set_policy()
    component("web", charts=["oci://ghcr.io/up/charts/web", "https://charts.example.org/web"])
    quarantine.sight("chart", "ghcr.io/up/charts/web", digest=DIG, version="1.0", via="gate")
    quarantine.sight("chart", "https://charts.example.org/web", version="2.0", via="gate")
    r = check.check(check.parse({"env": "prod", "charts": [
        {"repo": "oci://ghcr.io/up/charts", "name": "web", "version": "1.0", "digest": DIG},
        {"repo": "https://charts.example.org", "name": "web", "version": "2.0"},
        {"repo": "https://charts.example.org", "name": "web", "version": "3.0"},
    ]}))
    assert [i["state"] for i in r["items"]] == ["released", "released", "unknown"]
    assert r["verdict"] == "block"


def test_check_parse_refusals():
    for body, msg in [([], "object"), ({"env": "prod"}, "at least one"), ({"env": "prod", "images": "x"}, "lists"),
                      ({"env": "prod", "images": ["x"]}, "object"), ({"env": "prod", "charts": [1]}, "object"),
                      ({"env": "prod", "images": [{"repository": "r", "digest": "md5:1"}]}, "sha256"),
                      ({"env": "prod", "images": [{"repository": "r"}] * 501}, "at most")]:
        with pytest.raises(gate.GateInputError, match=msg):
            check.parse(body)


# ── report: the promotion verdict ────────────────────────────────


@pytest.mark.django_db
def test_report_verdict_by_the_same_rule(client, identities, key):
    set_policy(mode="learning")
    _allow_api()
    client.post("/api/v1/gate/evaluate/", _body([CRIT]), content_type="application/json", **_bearer(_token(key, **MAIN)))
    r = gate.report("ghcr.io/up/api", "1.1", "prod")
    assert (r["verdict"], r["blocking"], len(r["would_block"])) == ("allow", [], 1)
    assert "Would block promotion to prod (learning mode)" in r["markdown"]
    set_policy()
    r = gate.report("ghcr.io/up/api", "1.1", "prod")
    assert r["verdict"] == "block" and r["blocking"][0]["id"] == "CVE-2026-0001"
    assert "Blocks promotion to prod" in r["markdown"]
    # Already running in staging: the ratchet passes it there.
    c, w, img = _world()
    from core.models import Cluster

    Cluster.objects.filter(pk=c.pk).update(environment="staging")
    _finding(c, w, img, "CVE-2026-0001", "openssl")
    assert gate.report("ghcr.io/up/api", "1.1", "staging")["verdict"] == "allow"
    r = gate.report("ghcr.io/up/api", "9.9", "prod")
    assert (r["found"], r["verdict"]) == (False, "unknown")

"""CVE triage slice: classification table, unit grouping (aliases), answers,
decisions, export, govulncheck output parsing."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest
import yaml
from django.contrib.auth.models import User
from django.test import override_settings
from django.utils import timezone

from core.constants import Category, Environment, PriorityBand, Severity, Source
from core.cve import assess, export
from core.cve.classify import Answer, Facts, classify
from core.cve.govulncheck import parse_output, unit_state
from core.cve.units import ScopeError, build_units, check_scope
from core.models import (
    AdvisoryRecord,
    Cluster,
    Finding,
    GovulncheckScan,
    Image,
    Namespace,
    OsvAdvisory,
    SbomComponent,
    UnitDecision,
    Workload,
    WorkloadImageObservation,
)

# ── Classification table ─────────────────────────────────────────

PERSON_NO = Answer("no", by_agent=False, has_evidence=True)
AGENT_NO = Answer("no", by_agent=True, has_evidence=True)
NO_UPSTREAM = Answer("none", by_agent=False, has_evidence=True)


@pytest.mark.parametrize("facts, cls, rule, days", [
    (Facts(band="scheduled", kev=True, has_fixed_version=True), "fix_now", "fix_now_kev", 7),
    (Facts(band="scheduled", exploitation="active"), "fix_now", "fix_now_exploited", 7),
    # KEV wins over a person's "not met"
    (Facts(band="immediate", kev=True, condition_met=PERSON_NO), "fix_now", "fix_now_kev", 7),
    (Facts(band="immediate", is_go=True, govulncheck="absent", has_fixed_version=True),
     "not_affected", "not_affected_govulncheck", 30),
    (Facts(band="out_of_band", condition_met=PERSON_NO, has_fixed_version=True),
     "not_affected", "not_affected_confirmed", 90),
    (Facts(band="out_of_band", condition_met=AGENT_NO), "review", "review_agent_not_met", 0),
    # a person's "no" without evidence is not enough
    (Facts(band="out_of_band", condition_met=Answer("no", False, False), has_fixed_version=True),
     "upgrade", "upgrade_fixed_version", 30),
    (Facts(band="immediate", has_fixed_version=True, fix_path=NO_UPSTREAM),
     "accept", "accept_no_upstream_fix", 30),
    (Facts(band="immediate", has_fixed_version=True), "upgrade", "upgrade_fixed_version", 30),
    (Facts(band="immediate"), "accept", "accept_no_fix", 30),
    (Facts(band="scheduled"), "accept", "accept_no_fix", 90),
    (Facts(band="scheduled", exploitation="poc", has_fixed_version=True),
     "upgrade", "upgrade_fixed_version", 30),
])
def test_classify_table(facts, cls, rule, days):
    c = classify(facts)
    assert (c.vuln_class, c.rule, c.max_days) == (cls, rule, days)


def test_data_gaps():
    c = classify(Facts(band="immediate", has_fixed_version=True, is_go=True, govulncheck="not_run"))
    assert "advisory text: not fetched (run cve_fetch)" in c.data_gaps
    assert "govulncheck: not run on every affected image" in c.data_gaps
    assert any(g.startswith("fix_path") for g in c.data_gaps)
    own = classify(Facts(band="immediate", has_fixed_version=True, own_images_only=True))
    assert not any(g.startswith("fix_path") for g in own.data_gaps)


# ── Fixtures ─────────────────────────────────────────────────────


def _world():
    c = Cluster.objects.create(name="prod-1", environment=Environment.PROD.value)
    ns = Namespace.objects.create(cluster=c, name="payments", internet_exposed=True)
    w1 = Workload.objects.create(cluster=c, namespace=ns, kind="Deployment", name="api", deployed=True)
    w2 = Workload.objects.create(cluster=c, namespace=ns, kind="Deployment", name="worker", deployed=True)
    own = Image.objects.create(digest="sha256:" + "a" * 64, ref="reg.example/own/api:1",
                               registry="reg.example", repository="own/api")
    up = Image.objects.create(digest="sha256:" + "b" * 64, ref="ghcr.io/up/worker:2",
                              registry="ghcr.io", repository="up/worker")
    for w, i in ((w1, own), (w2, up)):
        WorkloadImageObservation.objects.create(workload=w, image=i, container_name="main",
                                                currently_deployed=True)
    return c, w1, w2, own, up


_n = 0


def _finding(c, w, img, vuln_id, pkg, *, fixed="1.2.3", severity=Severity.HIGH.value,
             band=PriorityBand.IMMEDIATE.value, kev=False):
    global _n
    _n += 1
    return Finding.objects.create(
        cluster=c, workload=w, image=img, source=Source.TRIVY.value,
        category=Category.VULNERABILITY.value, vuln_id=vuln_id, pkg_name=pkg,
        installed_version="1.0.0", fixed_version=fixed, title=vuln_id, severity=severity,
        effective_priority=band, kev_listed=kev, hash_code=f"h{_n}",
        details={"description": "d", "target": "usr/bin/app"},
    )


# ── Units ────────────────────────────────────────────────────────


@pytest.mark.django_db
@override_settings(CVE_OWN_IMAGE_PREFIXES=["reg.example/"])
def test_units_merge_aliases_and_pick_cve():
    c, w1, w2, own, up = _world()
    OsvAdvisory.objects.create(osv_id="GHSA-xxxx-yyyy-zzzz", ecosystem="Go", aliases=["CVE-2026-1000"])
    _finding(c, w1, own, "CVE-2026-1000", "golang.org/x/net", severity=Severity.CRITICAL.value)
    _finding(c, w2, up, "GHSA-xxxx-yyyy-zzzz", "golang.org/x/net", band=PriorityBand.SCHEDULED.value)
    _finding(c, w2, up, "CVE-2026-2000", "openssl", fixed="")
    SbomComponent.objects.create(image=own, purl="pkg:golang/golang.org/x/net@1.0.0",
                                 name="golang.org/x/net", version="1.0.0", ecosystem="golang")

    units = {u.key: u for u in build_units()}
    assert set(units) == {"CVE-2026-1000|golang.org/x/net", "CVE-2026-2000|openssl"}
    u = units["CVE-2026-1000|golang.org/x/net"]
    assert u.aliases == ["GHSA-xxxx-yyyy-zzzz"]
    assert (u.severity, u.band, u.findings) == ("critical", "immediate", 2)
    assert u.purl == "pkg:golang/golang.org/x/net" and u.purl_type == "golang"
    assert {i["own"] for i in u.images} == {True, False}
    assert u.exposed

    # vuln_id scope matches through aliases
    assert [x.key for x in build_units({"vuln_id": "GHSA-xxxx-yyyy-zzzz"})] == [u.key]
    assert [x.key for x in build_units({"image": "ghcr.io/up/*", "fixable": False})] == ["CVE-2026-2000|openssl"]
    assert build_units({"workload": "Deployment/api"})[0].key == u.key


def test_scope_is_strict():
    with pytest.raises(ScopeError):
        check_scope({"namspace": "x"})
    with pytest.raises(ScopeError):
        check_scope({"band": "urgent"})
    assert check_scope({"kev": "true", "cluster": None}) == {"kev": True}


@pytest.mark.django_db
def test_undeployed_image_is_not_a_unit():
    c, w1, w2, own, up = _world()
    WorkloadImageObservation.objects.filter(image=up).update(currently_deployed=False)
    _finding(c, w2, up, "CVE-2026-3000", "zlib")
    assert build_units() == []


# ── Answers, decisions, export ───────────────────────────────────


@pytest.mark.django_db
@override_settings(CVE_ACTOR="alice")
def test_answers_need_evidence_and_person_outranks_agent():
    c, w1, w2, own, up = _world()
    _finding(c, w1, own, "CVE-2026-1000", "golang.org/x/net")
    key = "CVE-2026-1000|golang.org/x/net"
    with pytest.raises(assess.InputError):
        assess.record_answer(key, "condition_met_here", "no")
    with pytest.raises(assess.InputError):
        assess.record_answer(key, "condition_met_here", "no", evidence=[{"ref": "file:///etc/passwd"}])

    ev = [{"ref": "org/gitops@0123abc:apps/api/values.yaml#L12", "quote": "http2: false"}]
    r = assess.record_answer(key, "condition_met_here", "no", evidence=ev)
    assert r["recorded"]["author"] == "agent for alice"
    assert r["now"]["class"] == "review"

    r = assess.record_answer(key, "condition_met_here", "no", evidence=ev, by_agent=False)
    assert r["now"]["class"] == "not_affected"
    # a newer agent answer does not override the person's
    assess.record_answer(key, "condition_met_here", "yes", evidence=ev)
    assert assess.assess_units(build_units())[0]["class"] == "not_affected"

    with pytest.raises(assess.InputError):
        assess.record_answer("CVE-2026-9999|nothing", "condition_met_here", "unknown")


@pytest.mark.django_db
@override_settings(CVE_ACTOR="alice", CVE_EXCEPTION_OWNER="devops")
def test_decide_limits_and_export_round_trip(tmp_path):
    c, w1, w2, own, up = _world()
    _finding(c, w2, up, "CVE-2026-1000", "golang.org/x/net")
    _finding(c, w2, up, "CVE-2026-2000", "openssl", fixed="", band=PriorityBand.SCHEDULED.value)
    _finding(c, w2, up, "CVE-2026-4000", "busybox", kev=True)
    _finding(c, w2, up, "CVE-2026-5000", "nopurl", fixed="", band=PriorityBand.SCHEDULED.value)
    # The SBOM gives a unit its purl; an exceptions file matches by it.
    for name, purl in (("golang.org/x/net", "pkg:golang/golang.org/x/net@1.0.0"),
                       ("openssl", "pkg:deb/debian/openssl@1.0.0?distro=debian-12")):
        SbomComponent.objects.create(image=up, purl=purl, name=name, version="1.0.0")
    today = timezone.localdate()

    # The MCP server's actor has to be a KubePosture user who may decide.
    with pytest.raises(assess.InputError, match="no KubePosture user"):
        assess.decide(["CVE-2026-1000|golang.org/x/net"], "upgrade", str(today + timedelta(days=20)),
                      "Upgrade worker chart to 2.1 next sprint", dry_run=True)
    alice = User.objects.create_user("alice")
    with pytest.raises(assess.InputError, match="decisions.roles"):
        assess.decide(["CVE-2026-1000|golang.org/x/net"], "upgrade", str(today + timedelta(days=20)),
                      "Upgrade worker chart to 2.1 next sprint", dry_run=True)
    alice.is_superuser = True
    alice.save()

    with pytest.raises(assess.InputError, match="30-day limit"):
        assess.decide(["CVE-2026-1000|golang.org/x/net"], "upgrade", str(today + timedelta(days=45)),
                      "Upgrade worker chart to 2.1 next sprint", dry_run=True)
    with pytest.raises(assess.InputError, match="not_affected needs"):
        assess.decide(["CVE-2026-1000|golang.org/x/net"], "not_affected", str(today + timedelta(days=10)),
                      "We do not use HTTP/2 anywhere in it", dry_run=True)
    with pytest.raises(assess.InputError, match="7-day limit"):
        assess.decide(["CVE-2026-4000|busybox"], "accepted", str(today + timedelta(days=10)),
                      "Bridge until the rebuilt base image rolls out", dry_run=True)

    dry = assess.decide(["CVE-2026-1000|golang.org/x/net"], "upgrade", str(today + timedelta(days=20)),
                        "Upgrade worker chart to 2.1 next sprint")
    assert dry["dry_run"] and not UnitDecision.objects.exists()

    assess.decide(["CVE-2026-1000|golang.org/x/net"], "upgrade", str(today + timedelta(days=20)),
                  "Upgrade worker chart to 2.1 next sprint", dry_run=False)
    assess.decide(["CVE-2026-2000|openssl"], "accepted", str(today + timedelta(days=80)),
                  'No fixed openssl yet; "worker" only talks to internal services', dry_run=False)
    assess.decide(["CVE-2026-5000|nopurl"], "accepted", str(today + timedelta(days=80)),
                  "Nothing fixes it yet and nothing reaches it", dry_run=False)
    UnitDecision.objects.create(unit_key="CVE-2026-0001|old", status="accepted", purl="pkg:generic/old",
                                expires=today - timedelta(days=1), reason="expired", decided_by="x")

    out = export.export(str(tmp_path / "exceptions.yaml"), write=True)
    data = yaml.safe_load((tmp_path / "exceptions.yaml").read_text())
    entries = {e["id"]: e for e in data["vulnerabilities"]}
    assert set(entries) == {"CVE-2026-1000", "CVE-2026-2000"}
    assert entries["CVE-2026-1000"]["status"] == "accepted"
    assert entries["CVE-2026-1000"]["reason"].startswith("Fix by upgrade.")
    assert entries["CVE-2026-2000"]["images"] == ["ghcr.io/up/worker"]
    assert entries["CVE-2026-2000"]["owner"] == "devops"
    assert entries["CVE-2026-2000"]["reason"].endswith("internal services")
    assert entries["CVE-2026-2000"]["expires"] == today + timedelta(days=80)
    assert entries["CVE-2026-2000"]["purl"] == "pkg:deb/debian/openssl"
    assert out["entries"] == 2 and out["diff"]
    assert out["skipped"] == ["CVE-2026-5000|nopurl"]  # no purl: said, not written


@pytest.mark.django_db
def test_export_empty_is_valid_yaml():
    assert yaml.safe_load(export.render([])) == {"vulnerabilities": []}


# ── Advisories and govulncheck ───────────────────────────────────


@pytest.mark.django_db
def test_ssvc_and_text_from_cve_record():
    c, w1, w2, own, up = _world()
    _finding(c, w1, own, "CVE-2026-1000", "golang.org/x/net")
    AdvisoryRecord.objects.create(source="cve", record_id="CVE-2026-1000", status="ok", data={
        "containers": {
            "cna": {"descriptions": [{"lang": "en", "value": "HTTP/2 servers can be made to loop."}],
                    "problemTypes": [{"descriptions": [{"cweId": "CWE-835"}]}]},
            "adp": [{"metrics": [{"other": {"type": "ssvc", "content": {"options": [
                {"Exploitation": "active"}, {"Automatable": "yes"}, {"Technical Impact": "partial"}]}}}]}],
        },
    })
    row = assess.assess_units(build_units())[0]
    assert row["exploitation"] == "active" and row["class"] == "fix_now"
    detail = assess.assess_unit("CVE-2026-1000|golang.org/x/net")
    assert detail["advisory"]["description"].startswith("HTTP/2")
    assert detail["advisory"]["cwe"] == ["CWE-835"]
    assert detail["advisory"]["ssvc"]["technical_impact"] == "partial"


GOVULNCHECK_OUT = "\n".join(json.dumps(m) for m in [
    {"config": {"scanner_version": "v1.1.4"}},
    {"osv": {"id": "GO-2026-1", "aliases": ["CVE-2026-1000"]}},
    {"osv": {"id": "GO-2026-2", "aliases": ["CVE-2026-2000"]}},
    {"osv": {"id": "GO-2026-3", "aliases": []}},
    {"finding": {"osv": "GO-2026-1", "trace": [{"module": "golang.org/x/net", "package": "golang.org/x/net/http2",
                                                "receiver": "*Framer", "function": "ReadFrame"}]}},
    {"finding": {"osv": "GO-2026-2", "trace": [{"module": "golang.org/x/net"}]}},
])


def test_parse_govulncheck_output():
    version, results = parse_output([GOVULNCHECK_OUT])
    assert version == "v1.1.4"
    assert results["GO-2026-1"] == {"aliases": ["CVE-2026-1000"], "level": "symbol",
                                    "symbols": ["golang.org/x/net/http2.*Framer.ReadFrame"]}
    assert results["GO-2026-2"]["level"] == "module"
    assert results["GO-2026-3"]["level"] == "none"


@pytest.mark.django_db
def test_govulncheck_state_per_unit():
    c, w1, w2, own, up = _world()
    _finding(c, w1, own, "CVE-2026-2000", "golang.org/x/net")
    _finding(c, w2, up, "CVE-2026-2000", "golang.org/x/net")
    SbomComponent.objects.create(image=own, purl="pkg:golang/golang.org/x/net@1.0.0",
                                 name="golang.org/x/net", version="1.0.0", ecosystem="golang")
    _, results = parse_output([GOVULNCHECK_OUT])
    GovulncheckScan.objects.create(image_digest=own.digest, binary_path="/app", results=results)
    u = build_units()[0]
    assert unit_state(u)[0] == "not_run"           # the second image was never scanned
    GovulncheckScan.objects.create(image_digest=up.digest, binary_path="/app", results=results)
    assert unit_state(u)[0] == "absent"
    row = assess.assess_units([u])[0]
    assert row["class"] == "not_affected" and row["rule"] == "not_affected_govulncheck"

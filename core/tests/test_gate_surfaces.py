"""Surfaces around the gate: per-component URLconfs, the metrics port, password
login, the management commands, the OSV re-match of candidates, the gauges,
the Gates pages and the importer's token file."""
from __future__ import annotations

import io
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from django.contrib.auth.models import Group, User
from django.core.management import CommandError, call_command
from django.test import RequestFactory, override_settings
from django.utils import timezone

from core import gates
from core.cve import candidates_osv
from core.middleware.component import MetricsPortMiddleware
from core.models import (
    CandidateFinding,
    CandidateImage,
    CandidateRelease,
    TrustedIdentity,
    UnitAnswer,
    UnitDecision,
)
from core.views_auth import password_login_allowed


@pytest.fixture(autouse=True)
def _fresh():
    gates.reset()
    yield
    gates.reset()


# ── Components ───────────────────────────────────────────────────


@pytest.mark.django_db
@pytest.mark.parametrize("urlconf, path, found", [
    ("kubeposture.urls_ingest", "/api/v1/imports/pending/", True),
    ("kubeposture.urls_ingest", "/api/v1/findings/", False),
    ("kubeposture.urls_ingest", "/accounts/login/", False),
    ("kubeposture.urls_ingest", "/admin/", False),
    ("kubeposture.urls_ingest", "/api/v1/gate/config", False),
    ("kubeposture.urls_gate", "/api/v1/gate/config", True),
    ("kubeposture.urls_gate", "/api/v1/imports/pending/", False),
    ("kubeposture.urls_gate", "/accounts/login/", False),
    ("kubeposture.urls_web", "/accounts/login/", True),
    ("kubeposture.urls_web", "/api/v1/imports/pending/", False),
    ("kubeposture.urls_web", "/api/v1/gate/config", False),
    ("kubeposture.urls", "/api/v1/gate/config", True),
    ("kubeposture.urls", "/api/v1/imports/pending/", True),
    # No metrics port: ingest and gate, reachable from outside the cluster, serve no /metrics.
    ("kubeposture.urls_ingest", "/metrics", False),
    ("kubeposture.urls_gate", "/metrics", False),
    ("kubeposture.urls_web", "/metrics", True),
])
def test_each_component_serves_only_its_routes(client, urlconf, path, found):
    with override_settings(ROOT_URLCONF=urlconf):
        status = client.get(path).status_code
    assert (status != 404) is found, (urlconf, path, status)
    with override_settings(ROOT_URLCONF=urlconf):
        assert client.get("/healthz").status_code == 200


class _Sock:
    def __init__(self, port):
        self.port = port

    def getsockname(self):
        return ("10.0.0.1", self.port)


@override_settings(METRICS_PORT=9100)
@pytest.mark.parametrize("port, path, blocked", [
    (9100, "/metrics", False), (9100, "/healthz", False), (9100, "/api/v1/findings/", True),
    (8000, "/metrics", True), (8000, "/api/v1/findings/", False), (None, "/metrics", False),
])
def test_metrics_port_split(port, path, blocked):
    req = RequestFactory().get(path)
    if port:
        req.META["gunicorn.socket"] = _Sock(port)
    resp = MetricsPortMiddleware(lambda r: SimpleNamespace(status_code=200))(req)
    assert (resp.status_code == 404) is blocked


@pytest.mark.parametrize("mode, addr, xff, allowed", [
    ("on", "10.0.0.1", "", True), ("off", "127.0.0.1", "", False),
    ("loopback", "127.0.0.1", "", True), ("loopback", "10.0.0.1", "", False),
    ("loopback", "127.0.0.1", "1.2.3.4", False),
])
def test_password_login_modes(settings, mode, addr, xff, allowed):
    settings.PASSWORD_LOGIN = mode
    req = RequestFactory().get("/accounts/login/", REMOTE_ADDR=addr, **({"HTTP_X_FORWARDED_FOR": xff} if xff else {}))
    assert password_login_allowed(req) is allowed


@pytest.mark.django_db
def test_password_login_off_refuses_the_form(client, settings):
    User.objects.create_user("u", password="pw-123456")
    settings.PASSWORD_LOGIN = "off"
    assert client.post("/accounts/login/", {"username": "u", "password": "pw-123456"}).status_code == 403
    assert "_auth_user_id" not in client.session


# ── sync_trusted_identities ──────────────────────────────────────

IDS = """
- name: prod-importer
  scope: ingest
  issuer: https://oidc.eks.example/id/A
  audience: kubeposture
  subject: system:serviceaccount:kubeposture-import:kubeposture-import
  cluster: prod-1
- name: mirror
  scope: gate
  issuer: https://token.actions.githubusercontent.com
  audience: kubeposture-gate
  subject: repo:org/infra:environment:registry-mirror
  claims: {repository: org/infra}
  may_record: true
"""


@pytest.mark.django_db
def test_sync_trusted_identities_owns_every_row(tmp_path):
    f = tmp_path / "ids.yaml"
    f.write_text(IDS)
    call_command("sync_trusted_identities", str(f), stdout=io.StringIO())
    assert set(TrustedIdentity.objects.values_list("name", flat=True)) == {"prod-importer", "mirror"}
    assert not TrustedIdentity.objects.filter(managed=False).exists()

    f.write_text(IDS.split("- name: mirror")[0])
    out = io.StringIO()
    call_command("sync_trusted_identities", str(f), stdout=out)
    assert set(TrustedIdentity.objects.values_list("name", flat=True)) == {"prod-importer"}
    assert "deleted (not listed): gate:mirror" in out.getvalue()


@pytest.mark.django_db
def test_sync_trusted_identities_names_rows_made_by_hand_before_deleting_them(tmp_path):
    """Rows made in /admin/ before 0.7.0: the upgrade must not drop an importer's access silently."""
    f = tmp_path / "ids.yaml"
    f.write_text(IDS)
    TrustedIdentity.objects.create(name="by-hand", scope="gate", issuer="https://x", audience="a", subject="s")
    TrustedIdentity.objects.create(name="old-importer", scope="ingest", issuer="https://x", audience="a",
                                   subject="s", cluster="c1")
    with pytest.raises(CommandError, match="by-hand, old-importer"):
        call_command("sync_trusted_identities", str(f), stdout=io.StringIO())
    assert TrustedIdentity.objects.count() == 2, "refused before writing anything"

    adopted = IDS + "- {name: old-importer, scope: ingest, issuer: https://y, audience: a, subject: s, cluster: c1}\n"
    f.write_text(adopted)
    with pytest.raises(CommandError, match="made by hand and not listed: by-hand\\."):
        call_command("sync_trusted_identities", str(f), stdout=io.StringIO())

    out = io.StringIO()
    call_command("sync_trusted_identities", str(f), "--prune", stdout=out)
    assert set(TrustedIdentity.objects.values_list("name", flat=True)) == {"prod-importer", "mirror", "old-importer"}
    assert TrustedIdentity.objects.get(name="old-importer").managed, "listed: adopted"
    assert "deleted (not listed): gate:by-hand" in out.getvalue()


@pytest.mark.django_db
@pytest.mark.parametrize("bad", [
    IDS.replace("  cluster: prod-1\n", ""),
    IDS.replace("cluster: prod-1", 'cluster: "*"'),
    IDS.replace("cluster: prod-1", 'cluster: "prod-*"'),
    IDS.replace("subject: repo:org/infra:environment:registry-mirror", 'subject: "*"'),
    IDS.replace("  may_record: true", "  may_record: true\n  managed: true"),
], ids=["ingest without a cluster", "any cluster", "cluster glob", "any subject", "unknown key"])
def test_sync_trusted_identities_refuses(tmp_path, bad):
    f = tmp_path / "ids.yaml"
    f.write_text(IDS)
    call_command("sync_trusted_identities", str(f), stdout=io.StringIO())
    f.write_text(bad)
    with pytest.raises(CommandError):
        call_command("sync_trusted_identities", str(f), stdout=io.StringIO())
    assert TrustedIdentity.objects.count() == 2, "a refused file changes nothing"


# ── load_exceptions ──────────────────────────────────────────────


def _exceptions(expires: str) -> str:
    return f"""
vulnerabilities:
  - id: CVE-2026-0001
    aliases: [GHSA-aaaa-bbbb-cccc]
    purl: pkg:deb/debian/openssl
    images: ["ghcr.io/up/*"]
    status: accepted
    reason: no upstream release carries the fix yet
    owner: someone
    expires: {expires}
  - id: CVE-2020-0001
    purl: pkg:golang/golang.org/x/net
    status: accepted
    reason: expired long ago and is skipped
    owner: someone
    expires: 2020-01-01
"""


@pytest.mark.django_db
def test_load_exceptions_is_idempotent_and_marks_break_glass(tmp_path):
    f = tmp_path / "exceptions.yaml"
    exp = (timezone.localdate() + timedelta(days=30)).isoformat()
    f.write_text(_exceptions(exp))
    call_command("load_exceptions", str(f), "--dry-run", stdout=io.StringIO())
    assert UnitDecision.objects.count() == 0
    call_command("load_exceptions", str(f), stdout=io.StringIO())
    call_command("load_exceptions", str(f), stdout=io.StringIO())
    (d,) = UnitDecision.objects.all()
    assert (d.unit_key, d.source, d.images, d.expires.isoformat()) == (
        "CVE-2026-0001|openssl", "import", ["ghcr.io/up/*"], exp)

    f.write_text(_exceptions((timezone.localdate() + timedelta(days=40)).isoformat()))
    call_command("load_exceptions", str(f), "--since", timezone.localdate().isoformat(), stdout=io.StringIO())
    newest = UnitDecision.objects.order_by("-id").first()
    assert newest.source == "break_glass" and "break-glass" in newest.reason


@pytest.mark.django_db
def test_load_exceptions_takes_nothing_new_from_kubeposture_own_export(tmp_path):
    from core.cve import export

    day = timezone.localdate() + timedelta(days=10)
    UnitDecision.objects.create(unit_key="CVE-2026-0001|@types/node", status="upgrade", expires=day, band="scheduled",
                                reason="Upgrade to the fixed release", images=["ghcr.io/up/api"],
                                purl="pkg:npm/@types/node", decided_by="a@x")
    # The scanner's name for the package is not the purl's.
    UnitDecision.objects.create(unit_key="CVE-2026-0002|libssl3", status="accepted", expires=day, band="scheduled",
                                reason="No fixed package yet", images=["ghcr.io/up/api"],
                                purl="pkg:deb/debian/openssl", decided_by="a@x")
    f = tmp_path / "exceptions.yaml"
    assert export.export(str(f), write=True)["entries"] == 2
    out = io.StringIO()
    call_command("load_exceptions", str(f), stdout=out)
    assert "imported 0, already held 2" in out.getvalue() and UnitDecision.objects.count() == 2


# ── OSV re-match of candidates ───────────────────────────────────


@pytest.mark.django_db
def test_osv_rematch_finds_a_cve_published_after_the_scan():
    from core.tests.test_osv_vuln_lane import _fetch_from_fixtures

    now = timezone.now()
    rel = CandidateRelease.objects.create(source="ghcr.io/up/web", kind="image", name="ghcr.io/up/web", version="2",
                                          state="quarantine", verdict="allow", evaluated_at=now)
    img = CandidateImage.objects.create(release=rel, repository="ghcr.io/up/web", tag="2", digest="sha256:" + "e" * 64,
                                        packages=[{"name": "lodash", "version": "4.17.20",
                                                   "purl": "pkg:npm/lodash@4.17.20"},
                                                  {"name": "lodash-es", "version": "4.17.21",
                                                   "purl": "pkg:npm/lodash-es@4.17.21"}])
    # Nothing deployed uses npm: the candidate's packages alone make the feed fetch it.
    assert candidates_osv.candidate_ecosystems() == {"npm"}
    _fetch_from_fixtures()
    assert candidates_osv.rematch() >= 1
    rows = list(CandidateFinding.objects.filter(image=img, origin="osv"))
    assert rows and {r.pkg_name for r in rows} == {"lodash"}
    assert any("CVE-2021-23337" in {r.vuln_id, *r.aliases} for r in rows)
    n = len(rows)
    candidates_osv.rematch()
    assert CandidateFinding.objects.filter(image=img, origin="osv").count() == n


# ── Gauges ───────────────────────────────────────────────────────


@pytest.mark.django_db
def test_gate_and_cve_gauges():
    from core.metrics import registry
    from core.metrics.collectors import KubePostureCollector
    from core.tests.test_gate import _finding, _world

    registry.reset()
    c, w, img = _world()
    _finding(c, w, img, "CVE-2026-0009", "libxml2")
    now = timezone.now()
    # Blocked for four days and judged again an hour ago: the age is the blocked time, not the last look.
    CandidateRelease.objects.create(source="s", kind="image", name="s", version="1", state="blocked",
                                    verdict="block", blocked_since=now - timedelta(days=4),
                                    evaluated_at=now - timedelta(days=2), break_glass=True)
    CandidateRelease.objects.create(source="s", kind="image", name="s", version="2", state="tagged",
                                    verdict="allow", evaluated_at=now)
    fams = {f.name: f for f in KubePostureCollector().collect()}
    units = [(s.labels, s.value) for s in fams["kubeposture_cve_units"].samples]
    assert units == [({"band": "immediate", "cluster": "prod-1", "decision": "none", "fix": "upstream",
                       "late": "false"}, 1.0)]
    states = {s.labels["state"]: s.value for s in fams["kubeposture_gate_candidates"].samples}
    assert states == {"blocked": 1.0, "tagged": 1.0}
    assert fams["kubeposture_gate_candidates_blocked_oldest_seconds"].samples[0].value > 3 * 86400
    assert fams["kubeposture_gate_break_glass"].samples[0].value == 0.0  # older than 26 h
    registry.reset()


# ── Pages ────────────────────────────────────────────────────────


@pytest.mark.django_db
def test_gates_pages_and_decide_from_a_candidate(client):
    rel = CandidateRelease.objects.create(source="ghcr.io/up/api", kind="image", name="ghcr.io/up/api", version="1",
                                          state="blocked", verdict="block", evaluated_at=timezone.now())
    img = CandidateImage.objects.create(release=rel, repository="ghcr.io/up/api", tag="1")
    now = timezone.now()
    CandidateFinding.objects.create(image=img, vuln_id="CVE-2026-0001", unit_key="CVE-2026-0001|openssl",
                                    pkg_name="openssl", severity="critical", band="out_of_band", blocking=True,
                                    first_seen=now, last_seen=now)
    viewer = User.objects.create_user("viewer", password="x")
    client.force_login(viewer)
    assert client.get("/gates/").status_code == 200
    assert b"ghcr.io/up/api" in client.get("/gates/candidates/?state=blocked").content
    page = client.get(f"/gates/candidates/{rel.id}/")
    assert page.status_code == 200 and b"CVE-2026-0001|openssl" in page.content
    form = {"units": ["CVE-2026-0001|openssl"], "status": "accepted",
            "expires": (timezone.localdate() + timedelta(days=10)).isoformat(),
            "reason": "no upstream release carries the fix yet"}
    client.post(f"/gates/candidates/{rel.id}/", form)
    assert UnitDecision.objects.count() == 0  # a viewer may not decide

    viewer.groups.add(Group.objects.get_or_create(name="SecEngineer")[0])
    client.post(f"/gates/candidates/{rel.id}/", form)
    (d,) = UnitDecision.objects.all()
    assert d.images == ["ghcr.io/up/api"] and d.decided_by == "viewer"


@pytest.mark.django_db
@pytest.mark.parametrize("target, lands_on", [
    ("/gates/candidates/7/", "/gates/candidates/7/"),
    ("", "/gates/"),
    ("//evil.example/x", "/gates/"),
    ("/\\evil.example/x", "/gates/"),  # browsers read "/\" as "//"
    ("https://evil.example/x", "/gates/"),
    ("javascript:alert(1)", "/gates/"),
])
def test_approving_returns_only_to_a_page_of_this_site(client, target, lands_on):
    d = UnitDecision.objects.create(unit_key="CVE-2026-0001|openssl", status="accepted", band="immediate",
                                    expires=timezone.localdate() + timedelta(days=5), decided_by="a@x",
                                    reason="No fixed package yet")
    client.force_login(User.objects.create_user("viewer", password="x"))
    r = client.post(f"/gates/decisions/{d.id}/approve/", {"next": target})
    assert (r.status_code, r["Location"]) == (302, lands_on)


# ── MCP ──────────────────────────────────────────────────────────


@pytest.mark.django_db
def test_draft_stats():
    from core.cve.candidates import draft_stats

    for by_agent, value in ((True, "no"), (False, "no"), (True, "yes"), (False, "no")):
        UnitAnswer.objects.create(unit_key="CVE-1|x", kind="condition_met_here", value=value, author="a",
                                  by_agent=by_agent)
    assert draft_stats() == {"kept": 1, "changed": 1, "undrafted": 0, "open_drafts": 0, "kept_ratio": 0.5}


# ── Importer token file ──────────────────────────────────────────


def test_importer_reads_the_token_file_per_request(tmp_path):
    from kubeposture_importer.http import HttpClient

    f = tmp_path / "token"
    f.write_text("first\n")
    client = HttpClient("http://kp", "static", token_file=str(f))
    assert client._auth() == {"Authorization": "Bearer first"}
    f.write_text("rotated")
    assert client._auth() == {"Authorization": "Bearer rotated"}
    assert HttpClient("http://kp", "static")._auth() == {"Authorization": "Bearer static"}


def test_importer_accepts_a_token_file_alone(tmp_path):
    from kubeposture_importer import cli

    args = cli.parse_args(["c1"], env={"KUBEPOSTURE_TOKEN_FILE": str(tmp_path / "t")})
    assert args.token == "" and args.token_file.endswith("/t")
    with patch.object(cli, "_run", return_value=(1, None)) as run:
        with patch.object(cli, "parse_args", return_value=args):
            assert cli.main([]) == 1
        run.assert_called_once()


# ── Housekeeping around the gate ─────────────────────────────────


def _release(version, state, days_ago):
    return CandidateRelease.objects.create(source="ghcr.io/up/api", kind="image", name="ghcr.io/up/api",
                                           version=version, state=state, verdict="allow",
                                           evaluated_at=timezone.now() - timedelta(days=days_ago))


@pytest.mark.django_db
def test_old_candidates_outside_the_mirror_are_pruned():
    from core.services.pruning import prune_candidate_releases

    old_blocked, old_allowed = _release("1", "blocked", 130), _release("2", "allowed", 130)
    kept = [_release("3", "quarantine", 130), _release("4", "tagged", 400), _release("5", "blocked", 10)]
    img = CandidateImage.objects.create(release=old_blocked, repository="ghcr.io/up/api", tag="1")
    now = timezone.now()
    CandidateFinding.objects.create(image=img, vuln_id="CVE-1", unit_key="CVE-1|x", pkg_name="x", severity="high",
                                    band="scheduled", first_seen=now, last_seen=now)

    res = prune_candidate_releases(dry_run=True)
    assert (res.scanned, res.deleted) == (2, 0) and CandidateRelease.objects.count() == 5
    out = io.StringIO()
    call_command("prune_stale_data", stdout=out, stderr=io.StringIO())
    assert "candidate_releases: scanned=2 deleted=2" in out.getvalue()
    assert set(CandidateRelease.objects.values_list("id", flat=True)) == {r.id for r in kept}
    assert not CandidateRelease.objects.filter(id__in=[old_blocked.id, old_allowed.id]).exists()
    assert CandidateImage.objects.count() == 0 and CandidateFinding.objects.count() == 0  # went with their release


@pytest.mark.django_db
def test_osv_rematch_goes_on_after_a_release_that_fails():
    first, second, third = (_release(v, "tagged", 1) for v in ("1", "2", "3"))
    old = _release("0", "tagged", 200)  # past the window: not looked at
    seen = []

    def one(release_id, matcher, cfg):
        seen.append(release_id)
        if release_id == second.id:
            raise RuntimeError("value too long for type character varying(128)")
        return 2

    with patch.object(candidates_osv, "_rematch_release", side_effect=one):
        assert candidates_osv.rematch() == 4
    assert sorted(seen) == sorted([first.id, second.id, third.id]) and old.id not in seen


@pytest.mark.django_db
def test_gate_records_are_read_only_lists_in_the_admin(client):
    from django.contrib import admin

    rel = _release("1", "blocked", 1)
    img = CandidateImage.objects.create(release=rel, repository="ghcr.io/up/api", tag="1")
    now = timezone.now()
    CandidateFinding.objects.create(image=img, vuln_id="CVE-2026-0001", unit_key="CVE-2026-0001|openssl",
                                    pkg_name="openssl", severity="critical", band="immediate", blocking=True,
                                    first_seen=now, last_seen=now)
    request = RequestFactory().get("/admin/")
    request.user = User.objects.create_superuser("root", password="x")
    for model in (CandidateRelease, CandidateImage, CandidateFinding):
        assert admin.site._registry[model].has_add_permission(request) is False
    # Findings have a paged list of their own; an image page does not render thousands of them inline.
    assert not admin.site._registry[CandidateImage].inlines
    client.force_login(request.user)
    assert b"CVE-2026-0001" in client.get("/admin/core/candidatefinding/").content
    assert client.get(f"/admin/core/candidateimage/{img.id}/change/").status_code == 200
    assert client.get(f"/admin/core/candidaterelease/{rel.id}/change/").status_code == 200
    assert client.get("/admin/core/candidaterelease/add/").status_code == 403


def test_the_mcp_instructions_name_only_tools_that_exist():
    import re
    from pathlib import Path

    from core.management.commands import cve_mcp

    source = Path(cve_mcp.__file__).read_text()
    tools = set(re.findall(r"@server\.tool\(\)\n    def (\w+)\(", source))
    prompts = set(re.findall(r"@server\.prompt\(\)\n    def (\w+)\(", source))
    assert {"candidates_list", "candidate", "decide_release", "approvals", "approve", "fix_eta"} <= tools
    called = set(re.findall(r"\b([a-z_]+)\(", cve_mcp.INSTRUCTIONS))
    assert called and called <= tools, called - tools
    assert set(re.findall(r"prompt `(\w+)`", cve_mcp.INSTRUCTIONS)) <= prompts
    # The prompts walk through tools by name too.
    for name in re.findall(r"\b([a-z_]+)\((?:state=|id\))", source.split("@server.prompt()", 1)[1]):
        assert name in tools, name

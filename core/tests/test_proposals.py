"""init_policy_repo and propose_policy (core.proposals), against an in-memory repository."""
from __future__ import annotations

from datetime import date, timedelta

import pytest
import yaml
from django.core.management import call_command
from django.core.management.base import CommandError
from django.utils import timezone

from core import gates, policy, proposals
from core import policy_file as pf
from core import policy_repo as pr
from core.models import (
    CandidateFinding,
    CandidateImage,
    CandidateRelease,
    LearnedSource,
    UnitDecision,
)
from core.tests.test_gate import _finding, _world

REASON = "not reachable, the controller makes no outbound TLS with it"


@pytest.fixture(autouse=True)
def _fresh(settings):
    settings.POLICY_REPO_URL = "https://github.com/example/supply-chain-policy"
    gates.reset()
    yield
    gates.reset()


def _learn(tool, kind, pattern, via="import", clusters=("prod-1",)):
    now = timezone.now()
    LearnedSource.objects.create(tool=tool, kind=kind, pattern=pattern, via=via, clusters=list(clusters),
                                 first_seen=now, last_seen=now)


def _load(files: dict[str, bytes], tmp_path):
    for path, data in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_bytes(data)
    return pf.load_tree(tmp_path)


# ── Files and entries ────────────────────────────────────────────


def test_entries_round_trip_through_the_parser(tmp_path):
    f = proposals.Finding(id="CVE-2026-0001", purl="pkg:golang/example.com/lib", package="example.com/lib",
                          band="immediate", facts=["CRITICAL in ghcr.io/up/api: fixed in 1.2.3"])
    text = proposals.decisions_yaml([f], limits={"immediate": 14}, today=date(2026, 12, 21))
    assert "# CRITICAL in ghcr.io/up/api" in text and "expires: 2027-01-04" in text
    comp = proposals.component_file("api", images=["ghcr.io/up/api"], purpose="The API", owner="platform")
    tree = _load({"components/api.yaml": comp + text.encode()}, tmp_path)
    d = tree.components[0].decisions[0]
    assert (d.id, d.package, d.reason, d.expires) == ("CVE-2026-0001", "pkg:golang/example.com/lib", "TODO", date(2027, 1, 4))
    assert pf.check(tree, today=date(2026, 12, 21)).errors == []                        # learning: TODO passes
    no_purl = proposals.entry_yaml(proposals.Finding("CVE-1", "", "lib", "immediate"), limits={})
    assert "- id" not in no_purl and "no purl" in no_purl
    q = proposals.quarantine_yaml("hold", "sha256:" + "a" * 64, until=date(2027, 1, 10))
    r = proposals.quarantine_yaml("release", "sha256:" + "a" * 64)
    tree = _load({"components/api.yaml": comp + q.replace("TODO", "a reason long enough to pass").encode()
                  + r.replace("TODO", "a reason long enough to pass").encode()}, tmp_path / "q")
    assert tree.components[0].holds[0].until == date(2027, 1, 10) and tree.components[0].releases


def test_add_entries_and_set_expires_keep_the_text():
    e = proposals.entry_yaml(proposals.Finding("CVE-1", "pkg:npm/x", "x", "scheduled"), limits={}, today=date(2026, 1, 1))
    for text in ("purpose: a\nowner: b\n", "purpose: a\nowner: b", "purpose: a\ndecisions: []\nowner: b\n",
                 "# keep me\npurpose: a\ndecisions:\n  - id: CVE-0\n    package: pkg:npm/y  # mine\nowner: b\n",
                 "decisions:\n- id: CVE-0\n  package: pkg:npm/y\n", ""):
        out = proposals.add_entries(text, e)
        doc = yaml.safe_load(out)
        assert doc["decisions"][-1]["id"] == "CVE-1" and out.startswith(text.split("decisions")[0].rstrip("\n")[:5])
        if "# keep me" in text:
            assert "# keep me" in out and "# mine" in out and len(doc["decisions"]) == 2
    for bad in ("- a\n", "decisions: x\n", "decisions: [{id: a}]\n"):
        with pytest.raises(proposals.EditError):
            proposals.add_entries(bad, e)
    text = "decisions:\n  - id: a\n    expires: 2027-01-01  # c\n"
    assert proposals.set_expires(text, 0, date(2027, 2, 2)) == "decisions:\n  - id: a\n    expires: 2027-02-02  # c\n"
    for idx, t in ((1, text), (0, "decisions:\n  - id: a\n")):
        with pytest.raises(proposals.EditError):
            proposals.set_expires(t, idx, date(2027, 2, 2))


def test_expiry_uses_the_policy_limit_else_the_default():
    assert proposals.expiry("out_of_band", {"out_of_band": 10}, date(2026, 1, 1)) == date(2026, 1, 11)
    assert proposals.expiry("defer", {}, date(2026, 1, 1)) == date(2026, 6, 30)


# ── init_policy_repo ─────────────────────────────────────────────


@pytest.mark.django_db
def test_init_out_writes_files_that_pass_the_check(tmp_path, capsys):
    _learn("cert-manager", "image", "quay.io/example/cert-manager-controller")
    _learn("cert-manager", "chart", "https://charts.example.org/cert-manager", via="gitops")
    _learn("lonely", "chart", "lonely", via="label")
    _learn("lonely", "image", "docker.io/library/nginx")
    _learn("plain", "image", "ghcr.io/up/plain")                                    # no chart at all
    call_command("init_policy_repo", "--out", str(tmp_path / "repo"))
    assert "3 component(s)" in capsys.readouterr().out
    tree = pf.load_tree(tmp_path / "repo")
    assert tree.policy.mode == "learning" and set(tree.policy.profiles) == {"third-party", "internal"}
    comps = {c.name: c for c in tree.components}
    assert comps["cert-manager"].charts == ("https://charts.example.org/cert-manager",)
    assert comps["lonely"].charts == ("TODO",) and comps["lonely"].profile == ""        # default_profile
    assert comps["plain"].charts == () and comps["plain"].images == ("ghcr.io/up/plain",)
    assert "repository unknown): lonely" in (tmp_path / "repo/components/lonely.yaml").read_text()
    assert (tmp_path / "repo/.github/workflows/check.yml").exists() and (tmp_path / "repo/CODEOWNERS").exists()
    assert pf.check(tree, today=timezone.localdate()).errors == []
    with pytest.raises(CommandError, match="not empty"):
        call_command("init_policy_repo", "--out", str(tmp_path / "repo"))


@pytest.mark.django_db
def test_init_with_nothing_learned_keeps_components_dir(tmp_path):
    call_command("init_policy_repo", "--out", str(tmp_path / "r"))
    assert (tmp_path / "r/components/.gitkeep").exists() and pf.load_tree(tmp_path / "r").components == ()


@pytest.mark.django_db
def test_init_commits_once_to_an_empty_repository(monkeypatch, settings, capsys):
    settings.POLICY_REPO_URL = ""
    repo = pr.MemoryRepo()
    monkeypatch.setattr(pr, "from_settings", lambda **kw: repo)
    _learn("api", "image", "ghcr.io/up/api")
    call_command("init_policy_repo")
    assert len(repo.commits) == 1 and "components/api.yaml" in repo.files()
    assert "committed" in capsys.readouterr().out
    with pytest.raises(CommandError, match="already has commits"):
        call_command("init_policy_repo")
    monkeypatch.setattr(pr, "from_settings", lambda **kw: None)
    with pytest.raises(CommandError, match="POLICY_REPO_URL"):
        call_command("init_policy_repo")
    settings.POLICY_REPO_URL = "https://github.com/example/supply-chain-policy"   # push mode
    with pytest.raises(CommandError, match="push mode"):
        call_command("init_policy_repo")


# ── propose_policy ───────────────────────────────────────────────


def _repo_with(component_yaml: str, *, mode="learning") -> pr.MemoryRepo:
    return pr.MemoryRepo({
        "policy.yaml": f"gate: {{mode: {mode}}}\ndecisions: {{max_days: {{out_of_band: 30, immediate: 14}}}}\n".encode(),
        "components/api.yaml": component_yaml.encode(),
    })


def _candidate(blocking=True, unit="CVE-2026-0001|openssl", purl="pkg:deb/debian/openssl"):
    now = timezone.now()
    rel = CandidateRelease.objects.create(source="ghcr.io/up/api", kind="image", name="ghcr.io/up/api", version="1.1",
                                          state="blocked", verdict="block", evaluated_at=now)
    img = CandidateImage.objects.create(release=rel, repository="ghcr.io/up/api", tag="1.1")
    CandidateFinding.objects.create(image=img, vuln_id=unit.split("|")[0], unit_key=unit, pkg_name=unit.split("|")[1],
                                    purl=purl, installed_version="1.0", fixed_version="1.2", severity="critical",
                                    band="immediate", blocking=blocking, first_seen=now, last_seen=now)
    return rel


API = "purpose: The API\nowner: platform\nimages: [ghcr.io/up/api]\n"


@pytest.mark.django_db
def test_a_blocking_finding_gets_a_draft_updated_in_place_and_closed_when_decided():
    repo = _repo_with(API, mode="enforce")
    policy.sync(repo)
    _candidate()
    out = proposals.run(repo)
    assert [p["branch"] for p in out["opened"]] == ["proposals/api"] and out["opened"][0]["draft"]
    pr_ = next(iter(repo.prs.values()))
    text = repo.files("proposals/api")["components/api.yaml"].decode()
    assert "reason: TODO" in text and "CVE-2026-0001" in text and text.startswith(API)
    # Again: the same PR, left as it is (people may be editing it).
    head = repo.refs["proposals/api"]
    out = proposals.run(repo)
    assert out["opened"] == [] and [p["branch"] for p in out["kept"]] == ["proposals/api"]
    assert len(repo.prs) == 1 and pr_.state == "open" and repo.refs["proposals/api"] == head
    # Security writes the reason and merges; the sync brings the decision; nothing is left to propose.
    soon = (timezone.localdate() + timedelta(days=10)).isoformat()
    repo.push({"components/api.yaml": (API + "decisions:\n  - id: CVE-2026-0001\n    package: pkg:deb/debian/openssl\n"
               f"    status: accepted\n    band: immediate\n    expires: {soon}\n    reason: {REASON}\n"
               "    owner: security\n").encode()}, "accept")
    policy.sync(repo)
    out = proposals.run(repo)
    assert out["opened"] == [] and out["closed"] == ["proposals/api"] and pr_.state == "closed"


@pytest.mark.django_db
def test_renewal_only_while_the_finding_is_present():
    soon = (timezone.localdate() + timedelta(days=3)).isoformat()
    repo = _repo_with(API + "decisions:\n  # why\n  - id: CVE-2026-0001\n    package: pkg:deb/debian/openssl\n"
                      f"    status: accepted\n    band: out_of_band\n    expires: {soon}\n    reason: {REASON}\n"
                      "    owner: security\n", mode="enforce")
    policy.sync(repo)
    assert proposals.run(repo)["opened"] == []                     # not present anywhere: let it expire
    c, w, img = _world()
    _finding(c, w, img, "CVE-2026-0001", "openssl")
    out = proposals.run(repo)
    assert [p["branch"] for p in out["opened"]] == ["renewals/api"] and not out["opened"][0]["draft"]
    text = repo.files("renewals/api")["components/api.yaml"].decode()
    new = (timezone.localdate() + timedelta(days=30)).isoformat()
    assert f"expires: {new}" in text and "# why" in text and REASON in text


@pytest.mark.django_db
def test_learned_sources_only_in_learning():
    repo = _repo_with(API)
    policy.sync(repo)
    _learn("api", "image", "ghcr.io/up/api")                       # listed already
    _learn("vector", "image", "docker.io/timberio/vector")
    _learn("cert-manager", "image", "quay.io/jetstack/cert-manager-controller")
    out = proposals.run(repo)
    assert [p["branch"] for p in out["opened"]] == ["sources/cert-manager", "sources/vector"]   # one PR per tool
    assert set(repo.files("sources/vector")) - set(repo.files()) == {"components/vector.yaml"}
    assert set(repo.files("sources/cert-manager")) - set(repo.files()) == {"components/cert-manager.yaml"}
    repo.push({"policy.yaml": b"gate: {mode: enforce}\n"}, "enforce")
    policy.sync(repo)
    out = proposals.run(repo)
    assert out["opened"] == [] and out["closed"] == ["sources/cert-manager", "sources/vector"]


@pytest.mark.django_db
def test_propose_command(monkeypatch, settings, capsys):
    settings.POLICY_REPO_URL = "https://github.com/example/supply-chain-policy"
    settings.POLICY_REPO_CREDENTIALS_DIR = ""
    call_command("propose_policy")
    assert "push mode" in capsys.readouterr().out
    settings.POLICY_REPO_URL = ""
    monkeypatch.setattr(pr, "from_settings", lambda **kw: None)
    call_command("propose_policy")
    assert "nothing to propose" in capsys.readouterr().out
    monkeypatch.setattr(pr, "from_settings", lambda **kw: pr.MemoryRepo())
    call_command("propose_policy")
    assert "is empty" in capsys.readouterr().out
    repo = _repo_with(API)
    monkeypatch.setattr(pr, "from_settings", lambda **kw: repo)
    _learn("vector", "image", "docker.io/timberio/vector")
    call_command("propose_policy", "--dry-run")
    assert "would open sources/vector" in capsys.readouterr().out and not repo.prs
    call_command("propose_policy")
    assert "opened sources/vector" in capsys.readouterr().out and repo.prs
    call_command("propose_policy")
    assert "open already, left as it is: sources/vector" in capsys.readouterr().out

    class Down(pr.MemoryRepo):
        def read(self):
            raise pr.PolicyRepoError("HTTP 503")

    monkeypatch.setattr(pr, "from_settings", lambda **kw: Down())
    with pytest.raises(CommandError, match="503"):
        call_command("propose_policy")


@pytest.mark.django_db
def test_a_decided_or_unlisted_finding_is_not_proposed():
    UnitDecision.objects.all().delete()
    repo = _repo_with(API, mode="enforce")
    policy.sync(repo)
    rel = _candidate()
    rel.source = rel.name = "ghcr.io/other/x"
    rel.save()
    CandidateImage.objects.update(repository="ghcr.io/other/x")
    assert proposals.blocking_findings(policy.current(), now=timezone.now()) == {}

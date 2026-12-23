"""Push mode: the policy repository's workflow sends its commits and asks for the proposals
(core.api.views_policy, core.policy.apply_pushed, core.proposals.for_commit / apply)."""
from __future__ import annotations

import json

import pytest
import yaml
from django.core.management import call_command
from django.utils import timezone

from core import oidc, policy, proposals
from core import policy_repo as pr
from core.models import LearnedSource, PolicyComponent, PolicyState, TrustedIdentity
from core.tests.test_gate import GH, _jwks, _token
from core.tests.test_gate import key as _key  # noqa: F401  (module-scoped fixture)

key = _key
URL = "https://github.com/example/supply-chain-policy"
REPO = "example/supply-chain-policy"
SUB = f"repo:{REPO}:ref:refs/heads/main"
SHA = "a" * 40
SHA2 = "b" * 40
SNAPSHOT = "/api/v1/gate/policy/snapshot/"
PROPOSALS = "/api/v1/gate/policy/proposals/"
COMPONENT = "purpose: The API\nowner: platform\nimages: [ghcr.io/up/api]\n"


def _files(mode="learning", **extra) -> dict[str, str]:
    return {"policy.yaml": f"gate: {{mode: {mode}}}\n", "components/api.yaml": COMPONENT, **extra}


@pytest.fixture(autouse=True)
def _push_mode(settings):
    settings.POLICY_REPO_URL = URL
    settings.POLICY_REPO_REF = "main"
    settings.POLICY_REPO_CREDENTIALS_DIR = ""
    oidc.clear_cache()


@pytest.fixture
def identity(db, key):
    return TrustedIdentity.objects.create(name="policy-repo", scope="policy", issuer=GH, audience="kubeposture-gate",
                                          subject=SUB, may_record=True, jwks=_jwks(key))


def _auth(key, **claims) -> dict:
    claims = {"repository": REPO, "ref": "refs/heads/main", **claims}
    return {"HTTP_AUTHORIZATION": f"Bearer {_token(key, sub=SUB, **claims)}"}


def _push(client, key, files=None, sha=SHA, **claims):
    body = {"sha": sha, "ref": "refs/heads/main", "files": _files() if files is None else files}
    return client.post(SNAPSHOT, json.dumps(body), content_type="application/json", **_auth(key, **claims))


def _proposals(client, key, sha=SHA, **claims):
    return client.post(PROPOSALS, json.dumps({"sha": sha}), content_type="application/json", **_auth(key, **claims))


# ── Snapshot ─────────────────────────────────────────────────────


def test_a_pushed_commit_is_applied_and_its_files_kept(client, identity, key):
    r = _push(client, key)
    assert r.status_code == 200, r.content
    assert r.json()["sha"] == SHA and r.json()["components"] == 1 and r.json()["mode"] == "learning"
    state = policy.state()
    assert state.sha == SHA and state.files == _files() and not state.error
    assert PolicyComponent.objects.get().name == "api"
    assert TrustedIdentity.objects.get(pk=identity.pk).last_used_at is not None


def test_a_refused_commit_keeps_the_previous_policy(client, identity, key):
    assert _push(client, key).status_code == 200
    r = _push(client, key, files=_files(mode="sometimes"), sha=SHA2)
    assert r.status_code == 422 and "gate.mode" in r.json()["detail"]
    state = policy.state()
    assert state.sha == SHA and state.files == _files() and "gate.mode" in state.error
    assert r.json()["detail"] == state.error == policy.last_error()   # the recorded reason, not an exception's text


def test_no_policy_file_is_an_empty_repository(client, identity, key):
    r = _push(client, key, files={})
    assert r.status_code == 200 and r.json()["empty"]
    state = policy.state()
    assert state.sha == SHA and state.empty and state.files == {} and state.mode == "learning"


@pytest.mark.parametrize("claims, detail", [
    ({"repository": "example/other"}, "is not example/supply-chain-policy"),
    ({"ref": "refs/heads/feature"}, "is not refs/heads/main"),
])
def test_another_repository_or_branch_is_refused(client, identity, key, claims, detail):
    identity.subject = "repo:*"
    identity.save()
    for call in (_push, _proposals):
        r = call(client, key, **claims)
        assert r.status_code == 403 and detail in r.json()["detail"], call
    assert policy.state() is None


def test_without_a_repository_url_the_claims_are_not_compared(client, identity, key, settings):
    settings.POLICY_REPO_URL = ""
    assert _push(client, key, repository="example/other").status_code == 200


def test_an_identity_without_may_record_reads_proposals_only(client, identity, key):
    assert _push(client, key).status_code == 200
    identity.may_record = False
    identity.save()
    r = _push(client, key, sha=SHA2)
    assert r.status_code == 403 and "may_record" in r.json()["detail"]
    assert _proposals(client, key).status_code == 200


def test_other_scopes_and_no_token_are_refused(client, identity, key):
    identity.scope = "gate"
    identity.save()
    assert _push(client, key).status_code in (401, 403)
    assert client.post(SNAPSHOT, "{}", content_type="application/json").status_code in (401, 403)
    assert client.post(PROPOSALS, "{}", content_type="application/json").status_code in (401, 403)


def test_pull_mode_takes_no_push(client, identity, key, settings):
    settings.POLICY_REPO_CREDENTIALS_DIR = "/etc/kubeposture/policy-repo"
    for call in (_push, _proposals):
        r = call(client, key)
        assert r.status_code == 409 and r.json()["error"] == "pull_mode", call


@pytest.mark.parametrize("body, detail", [
    ({"sha": "abc", "files": {}}, "sha: a full commit id"),
    ({"sha": 7, "files": {}}, "sha: a full commit id"),
    ({"sha": SHA, "files": []}, "files: an object"),
    ({"sha": SHA, "files": {"policy.yaml": 1}}, "files: an object"),
    ({"sha": SHA, "files": {"README.md": "x"}}, "not a policy file"),
    ({"sha": SHA, "files": {"components/../policy.yaml": "x"}}, "must be relative"),
    ({"sha": SHA, "files": {"components/big.yaml": "x" * (pr.MAX_BLOB_BYTES + 1)}}, "byte limit"),
    ([1, 2], "sha: a full commit id"),
])
def test_bad_bodies(client, identity, key, body, detail):
    r = client.post(SNAPSHOT, json.dumps(body), content_type="application/json", **_auth(key))
    assert r.status_code == 400 and detail in r.json()["detail"]


def test_too_many_files(client, identity, key, monkeypatch):
    monkeypatch.setattr("core.policy_file.MAX_FILES", 1)
    files = {f"components/c{n}.yaml": COMPONENT for n in range(5)}
    r = client.post(SNAPSHOT, json.dumps({"sha": SHA, "files": files}), content_type="application/json", **_auth(key))
    assert r.status_code == 400 and "more than 1 components" in r.json()["detail"]


def test_body_size(client, identity, key, settings):
    settings.POLICY_PUSH_MAX_BODY_BYTES = 10
    r = _push(client, key)
    assert r.status_code == 413 and r.json()["max_bytes"] == 10
    r = client.post(SNAPSHOT, b"", content_type="application/json", HTTP_CONTENT_LENGTH="", **_auth(key))
    assert r.status_code in (400, 411)


@pytest.mark.django_db
def test_apply_pushed_refuses_what_cannot_be_written_or_read():
    with pytest.raises(policy.SyncError, match="not UTF-8"):
        policy.apply_pushed({"policy.yaml": b"\xff"}, SHA)
    with pytest.raises(policy.SyncError, match="must be relative"):
        policy.apply_pushed({"components/../x.yaml": b"a: 1"}, SHA)
    with pytest.raises(policy.SyncError, match="only <component>.yaml"):
        policy.apply_pushed({"components/x.txt": b"a: 1"}, SHA)
    assert policy.state().error and not policy.state().sha
    # .gitkeep and files outside the policy are neither applied nor kept.
    out = policy.apply_pushed({"components/.gitkeep": b"", "README.md": b"hi", "policy.yaml": b"gate: {mode: learning}\n"}, SHA)
    assert out["components"] == 0 and policy.state().files == {"policy.yaml": "gate: {mode: learning}\n"}
    assert policy.apply_pushed({"components/.keep": b""}, SHA2)["empty"]


@pytest.mark.django_db
def test_pull_sync_keeps_the_policy_files_only():
    repo = pr.MemoryRepo({"README.md": b"x", "components/.gitkeep": b"", **{k: v.encode() for k, v in _files().items()}})
    policy.sync(repo)
    assert policy.state().files == _files()


# ── Proposals ────────────────────────────────────────────────────


def _learn(tool, kind, pattern):
    now = timezone.now()
    LearnedSource.objects.create(tool=tool, kind=kind, pattern=pattern, via="import", clusters=["prod"],
                                 first_seen=now, last_seen=now)


def test_proposals_of_the_commit_in_force(client, identity, key):
    r = _proposals(client, key)
    assert r.status_code == 409 and r.json()["error"] == "not_in_force" and "no commit" in r.json()["detail"]
    assert _push(client, key).status_code == 200
    r = _proposals(client, key, sha=SHA2)
    assert r.status_code == 409 and r.json()["sha"] == SHA
    assert r.json()["detail"] == f"{SHA2[:12]} is not the commit in force ({SHA[:12]}): push it first"
    _learn("api", "image", "ghcr.io/up/api")                              # listed already
    _learn("vector", "image", "docker.io/timberio/vector")
    r = _proposals(client, key)
    assert r.status_code == 200
    body = r.json()
    assert body["sha"] == SHA and body["mode"] == "learning" and set(body["prefixes"]) == set(proposals.PREFIXES)
    [p] = body["proposals"]
    assert p["branch"] == "sources/vector" and not p["draft"] and list(p["files"]) == ["components/vector.yaml"]
    assert "docker.io/timberio/vector" in p["files"]["components/vector.yaml"]
    assert yaml.safe_load(p["files"]["components/vector.yaml"])["owner"] == "TODO"
    assert _proposals(client, key, sha="nope").status_code == 400


def test_proposals_after_an_empty_push(client, identity, key):
    assert _push(client, key, files={}).status_code == 200
    _learn("vector", "image", "docker.io/timberio/vector")
    assert [p["branch"] for p in _proposals(client, key).json()["proposals"]] == ["sources/vector"]


# ── Opening them (core.proposals.apply) ──────────────────────────


def _found(*names, files=None):
    return [{"branch": f"sources/{n}", "title": f"{n}: allow its sources", "body": "b", "draft": False,
             "files": files or {f"components/{n}.yaml": COMPONENT.replace("The API", n)}} for n in names]


def test_apply_opens_at_most_max_new_and_never_rewrites_an_open_one():
    repo = pr.MemoryRepo({k: v.encode() for k, v in _files().items()})
    out = proposals.apply(repo, _found("a", "b", "c"), max_new=2, dispatch="check.yml")
    assert [p["branch"] for p in out["opened"]] == ["sources/a", "sources/b"] and out["waiting"] == ["sources/c"]
    assert repo.dispatched == [("check.yml", "sources/a"), ("check.yml", "sources/b")]
    head = repo.refs["sources/a"]
    out = proposals.apply(repo, _found("a", "b", "c", files={"components/a.yaml": "changed: true\n"}), max_new=2)
    assert [p["branch"] for p in out["kept"]] == ["sources/a", "sources/b"]
    assert [p["branch"] for p in out["opened"]] == ["sources/c"] and repo.refs["sources/a"] == head
    out = proposals.apply(repo, _found("b"))
    assert out["closed"] == ["sources/a", "sources/c"] and len(repo.open_prs("sources/")) == 1


def test_apply_dry_run_and_no_change():
    repo = pr.MemoryRepo({k: v.encode() for k, v in _files().items()})
    out = proposals.apply(repo, _found("a"), dry_run=True)
    assert out["opened"][0]["files"] == ["components/a.yaml"] and not repo.prs
    same = _found("api", files={"components/api.yaml": COMPONENT})              # main holds it already
    assert proposals.apply(repo, same)["opened"] == [] and not repo.prs
    proposals.apply(repo, _found("a"))
    out = proposals.apply(repo, [], dry_run=True)
    assert out["closed"] == ["sources/a"] and repo.open_prs("sources/")


def test_memory_repo_dispatch_needs_the_branch():
    repo = pr.MemoryRepo({"policy.yaml": b"gate: {mode: learning}\n"})
    with pytest.raises(pr.PolicyRepoError, match="no branch"):
        repo.dispatch("check.yml", "sources/a")


# ── Identities and the local token ───────────────────────────────


@pytest.mark.django_db
def test_sync_trusted_identities_takes_policy_identities(tmp_path):
    entry = {"name": "policy-repo", "scope": "policy", "issuer": GH, "audience": "kubeposture-gate",
             "subject": SUB, "claims": {"repository": REPO}, "may_record": True}
    path = tmp_path / "ids.yaml"
    path.write_text(yaml.safe_dump([entry]))
    call_command("sync_trusted_identities", str(path))
    row = TrustedIdentity.objects.get(name="policy-repo")
    assert row.scope == "policy" and row.may_record
    path.write_text(yaml.safe_dump([{**entry, "cluster": "prod"}]))
    with pytest.raises(Exception, match="ingest identities only"):
        call_command("sync_trusted_identities", str(path))


@pytest.mark.django_db
def test_dev_token_for_the_policy_api(client, settings, capsys):
    settings.DEBUG = True
    call_command("dev_ingest_token", "--policy")
    token = capsys.readouterr().out.strip().splitlines()[-1]
    settings.POLICY_REPO_URL = ""
    r = client.post(SNAPSHOT, json.dumps({"sha": SHA, "files": _files()}), content_type="application/json",
                    HTTP_AUTHORIZATION=f"Bearer {token}")
    assert r.status_code == 200, r.content
    assert TrustedIdentity.objects.get(name="dev-policy").scope == "policy"
    assert PolicyState.objects.get().sha == SHA

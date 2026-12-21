"""kp_policy.py: the policy repository's workflow in push mode (files sent, proposals opened, exit codes)."""
import os

import kp_policy as kpp
import pytest

from core.tests.fake_github import FakeGitHub

from .conftest import FakeOpener, http_error

SHA = "c" * 40
POLICY = "gate: {mode: learning}\n"
COMPONENT = "purpose: The API\nowner: platform\nimages: [ghcr.io/up/api]\n"
PUSHED = {"sha": SHA, "mode": "learning", "components": 1, "sources": 1, "decisions": 0, "entries": 0,
          "skipped": [], "warnings": ["components/api.yaml: TODO left"]}


def _proposal(name, draft=False):
    return {"branch": f"sources/{name}", "title": f"{name}: allow its sources", "body": "b", "draft": draft,
            "files": {f"components/{name}.yaml": COMPONENT.replace("The API", name)}}


def _answer(*names):
    return {"sha": SHA, "mode": "learning", "prefixes": ["renewals/", "proposals/", "sources/"],
            "proposals": [_proposal(n) for n in names]}


@pytest.fixture
def checkout(tmp_path):
    root = tmp_path / "policy"
    (root / "components").mkdir(parents=True)
    (root / "policy.yaml").write_text(POLICY)
    (root / "components/api.yaml").write_text(COMPONENT)
    (root / "components/.gitkeep").write_text("")
    (root / "README.md").write_text("not sent")
    (root / ".github/workflows").mkdir(parents=True)
    (root / ".github/workflows/check.yml").write_text("not sent")
    return root


@pytest.fixture
def gh():
    fake = FakeGitHub()
    fake.seed({"policy.yaml": POLICY.encode(), "components/api.yaml": COMPONENT.encode()})
    return fake


@pytest.fixture
def genv(env):
    return {**env, "GITHUB_TOKEN": "test-token", "GITHUB_REPOSITORY": "acme/supply-chain-policy", "GITHUB_SHA": SHA,
            "GITHUB_REF": "refs/heads/main", "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_API_URL": "https://api.github.com", "CF_ACCESS_CLIENT_ID": "cf-id", "CF_ACCESS_CLIENT_SECRET": "cf-s"}


def _run(checkout, genv, opener, gh, *args):
    return kpp.main(["--dir", str(checkout), *args], env=genv, opener=opener, transport=gh)


def test_pushes_the_policy_files_then_opens_the_proposals(checkout, genv, gh):
    opener = FakeOpener(PUSHED, _answer("vector", "cert-manager"))
    assert _run(checkout, genv, opener, gh) == 0
    push, ask = opener.requests
    assert push.full_url == "https://kp.example/api/v1/gate/policy/snapshot/"
    assert ask.full_url == "https://kp.example/api/v1/gate/policy/proposals/"
    import json

    body = json.loads(push.data)
    assert body == {"sha": SHA, "ref": "refs/heads/main",
                    "files": {"policy.yaml": POLICY, "components/api.yaml": COMPONENT}}
    assert json.loads(ask.data) == {"sha": SHA}
    assert push.get_header("Cf-access-client-id") == "cf-id" and push.get_header("Authorization") == "Bearer static.jwt.token"
    opened = sorted(p["head"]["ref"] for p in gh.pulls if p["state"] == "open")
    assert opened == ["sources/cert-manager", "sources/vector"]
    assert sorted(gh.dispatched) == [("check.yml", "sources/cert-manager"), ("check.yml", "sources/vector")]
    summary = open(genv["GITHUB_STEP_SUMMARY"]).read()
    assert "Mode **learning**" in summary and "opened `sources/vector`" in summary and "TODO left" in summary

    # Next run: both open already, one has nothing left: it is closed, the other left as it is.
    head = gh.refs["sources/vector"]
    assert _run(checkout, genv, FakeOpener(PUSHED, _answer("vector")), gh) == 0
    assert [p["head"]["ref"] for p in gh.pulls if p["state"] == "open"] == ["sources/vector"]
    assert gh.refs["sources/vector"] == head and "closed `sources/cert-manager`" in open(genv["GITHUB_STEP_SUMMARY"]).read()


def test_max_new_waiting_dry_run_and_no_dispatch(checkout, genv, gh):
    assert _run(checkout, genv, FakeOpener(PUSHED, _answer("a", "b", "c")), gh, "--max-new", "1",
                "--check-workflow", "") == 0
    assert [p["head"]["ref"] for p in gh.pulls] == ["sources/a"] and not gh.dispatched
    assert "waits for the next run: `sources/b`" in open(genv["GITHUB_STEP_SUMMARY"]).read()
    assert _run(checkout, genv, FakeOpener(PUSHED, _answer("a", "b", "c")), gh, "--dry-run") == 0
    assert [p["head"]["ref"] for p in gh.pulls] == ["sources/a"]


def test_no_propose_pushes_only(checkout, genv, gh):
    opener = FakeOpener(PUSHED)
    assert _run(checkout, genv, opener, gh, "--no-propose") == 0
    assert len(opener.requests) == 1 and not gh.pulls


def test_a_refused_policy_exits_1(checkout, genv, gh, capsys):
    opener = FakeOpener(http_error(422, {"error": "invalid", "detail": "c1: gate.mode: learning or enforce"}))
    assert _run(checkout, genv, opener, gh) == 1
    assert "keeps the previous one" in capsys.readouterr().err and len(opener.requests) == 1


def test_kp_down_and_fail_open(checkout, genv, gh):
    assert _run(checkout, genv, FakeOpener(http_error(503), http_error(503)), gh) == 2
    assert _run(checkout, genv, FakeOpener(http_error(503), http_error(503)), gh, "--fail-open") == 0
    assert _run(checkout, genv, FakeOpener(http_error(409, {"detail": "not in force"})), gh) == 2


def test_github_errors(checkout, genv, gh, capsys):
    gh.fail = [500, 500]
    assert _run(checkout, genv, FakeOpener(PUSHED, _answer("a")), gh) == 2
    assert "GitHub:" in capsys.readouterr().err
    env = {k: v for k, v in genv.items() if k != "GITHUB_TOKEN"}
    assert kpp.main(["--dir", str(checkout)], env=env, opener=FakeOpener(PUSHED, _answer("a")), transport=gh) == 2


@pytest.mark.parametrize("args, env_change, message", [
    (["--max-new", "-1"], {}, "--max-new"),
    ([], {"GITHUB_SHA": ""}, "no commit"),
    ([], {"GITHUB_REF": "refs/tags/v1"}, "run on a branch"),
    ([], {"KUBEPOSTURE_URL": ""}, "no KubePosture URL"),
])
def test_bad_input(checkout, genv, gh, capsys, args, env_change, message):
    assert kpp.main(["--dir", str(checkout), *args], env={**genv, **env_change}, opener=FakeOpener(), transport=gh) == 2
    assert message in capsys.readouterr().err


def test_collect(tmp_path):
    with pytest.raises(kpp.kc.ClientError, match="not a directory"):
        kpp.collect(tmp_path / "none")
    root = tmp_path / "r"
    (root / "components").mkdir(parents=True)
    (root / "global.yaml").write_text("decisions: []\n")
    (root / "components/x.yaml").write_bytes(b"\xff")
    with pytest.raises(kpp.kc.ClientError, match="not UTF-8"):
        kpp.collect(root)
    (root / "components/x.yaml").write_text("x: 1\n")
    (root / "components/.keep").write_text("")
    assert kpp.collect(root) == {"global.yaml": "decisions: []\n", "components/x.yaml": "x: 1\n"}
    os.symlink(root / "global.yaml", root / "components/link.yaml")
    with pytest.raises(kpp.kc.ClientError, match="symbolic link"):
        kpp.collect(root)
    os.remove(root / "components/link.yaml")
    (root / "components/big.yaml").write_text("x" * (kpp.MAX_FILE_BYTES + 1))
    with pytest.raises(kpp.kc.ClientError, match="over"):
        kpp.collect(root)

"""The policy repository client (core.policy_repo) against an in-memory GitHub (fake_github).

The contract suite runs the same tests on MemoryRepo and on GitHubRepo + FakeGitHub, so neither
the fake nor the in-memory repository can drift from what the client does. No test here touches
the database or the network."""
from __future__ import annotations

import base64
import io
import json
import types
import urllib.error
import urllib.request
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from core import policy_repo as pr
from core.policy_repo import (
    Credentials,
    CredentialsError,
    GitHubRepo,
    MemoryRepo,
    PolicyRepoError,
    Snapshot,
    from_settings,
    load_credentials,
    parse_repo_url,
)
from core.tests.fake_github import FakeGitHub

URL = "https://github.com/acme/supply-chain-policy"
FILES = {"policy.yaml": b"gate:\n  mode: learning\n", "components/cert-manager.yaml": b"purpose: TLS\n",
         "README.md": b"# policy\n"}


def _pem(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def github(fake: FakeGitHub | None = None, **kw) -> tuple[GitHubRepo, FakeGitHub]:
    fake = fake or FakeGitHub()
    return GitHubRepo(URL, kw.pop("ref", "main"), kw.pop("credentials", Credentials(token=fake.token)),
                      transport=fake, **kw), fake


# ── Contract: MemoryRepo and GitHubRepo behave the same ─────────


@pytest.fixture(params=["memory", "github"])
def provider(request):
    if request.param == "memory":
        repo = MemoryRepo()
        return types.SimpleNamespace(repo=repo, files=repo.files, comments=lambda n: repo.prs[n].comments)
    repo, fake = github()
    return types.SimpleNamespace(repo=repo, files=fake.files, comments=lambda n: fake.comments.get(n, []))


def test_empty_repository(provider):
    repo = provider.repo
    assert repo.is_empty()
    assert repo.read() is None
    assert repo.open_prs("") == []
    with pytest.raises(PolicyRepoError, match="empty"):
        repo.open_or_update_pr(branch="kp/x", title="t", body="", changes={"a": b"1"})


def test_init_commit_then_read(provider):
    repo = provider.repo
    sha = repo.init_commit(FILES, "Initial policy")
    assert not repo.is_empty()
    snapshot = repo.read()
    assert snapshot.sha == sha
    assert snapshot.files == FILES
    assert provider.files("main") == FILES


def test_init_commit_single_file(provider):
    sha = provider.repo.init_commit({"policy.yaml": b"x\n"}, "init")
    assert provider.repo.read() == Snapshot(sha, {"policy.yaml": b"x\n"})


def test_init_commit_refused_when_not_empty_or_nothing(provider):
    repo = provider.repo
    with pytest.raises(PolicyRepoError, match="at least one file"):
        repo.init_commit({}, "init")
    with pytest.raises(PolicyRepoError, match="cannot delete"):
        repo.init_commit({"a": None}, "init")
    repo.init_commit(FILES, "init")
    with pytest.raises(PolicyRepoError, match="not empty"):
        repo.init_commit({"other.yaml": b"x"}, "again")
    assert repo.read().files == FILES


@pytest.mark.parametrize("path", ["../x", "/abs", "a//b", "a/./b", "a\\b", ""])
def test_bad_paths_refused(provider, path):
    with pytest.raises(PolicyRepoError, match="must be relative"):
        provider.repo.init_commit({path: b"x"}, "init")
    provider.repo.init_commit(FILES, "init")
    with pytest.raises(PolicyRepoError, match="must be relative"):
        provider.repo.open_or_update_pr(branch="kp/x", title="t", body="", changes={path: b"x"})


def test_open_then_update_pr_in_place(provider):
    repo = provider.repo
    repo.init_commit(FILES, "init")
    first = repo.open_or_update_pr(branch="kubeposture/learned", title="Learned 1", body="b1",
                                   changes={"components/new.yaml": b"purpose: new\n"}, draft=True)
    assert first.created and first.draft and first.title == "Learned 1" and first.branch == "kubeposture/learned"
    assert provider.files("kubeposture/learned") == {**FILES, "components/new.yaml": b"purpose: new\n"}
    assert repo.read().files == FILES                       # ref untouched

    second = repo.open_or_update_pr(branch="kubeposture/learned", title="Learned 2", body="b2",
                                    changes={"policy.yaml": b"gate:\n  mode: enforce\n"})
    assert second.number == first.number and not second.created
    assert second.title == "Learned 2" and second.url == first.url and second.draft
    # rebuilt on ref: the earlier change is not carried over
    assert provider.files("kubeposture/learned") == {**FILES, "policy.yaml": b"gate:\n  mode: enforce\n"}
    assert [p.title for p in repo.open_prs("kubeposture/")] == ["Learned 2"]


def test_pr_deletes_paths(provider):
    repo = provider.repo
    repo.init_commit(FILES, "init")
    repo.open_or_update_pr(branch="kp/rm", title="rm", body="",
                           changes={"components/cert-manager.yaml": None, "missing.yaml": None})
    assert provider.files("kp/rm") == {k: v for k, v in FILES.items() if k != "components/cert-manager.yaml"}


@pytest.mark.parametrize("changes", [{"policy.yaml": FILES["policy.yaml"]}, {"missing.yaml": None}, {}])
def test_no_change_refused(provider, changes):
    repo = provider.repo
    repo.init_commit(FILES, "init")
    with pytest.raises(PolicyRepoError, match="no change"):
        repo.open_or_update_pr(branch="kp/same", title="t", body="", changes=changes)
    assert repo.open_prs("") == []


def test_branch_and_title_checked(provider):
    repo = provider.repo
    repo.init_commit(FILES, "init")
    for branch in ["main", "a..b", "-x", "x/", "x.lock", "a b", ""]:
        with pytest.raises(PolicyRepoError, match="branch"):
            repo.open_or_update_pr(branch=branch, title="t", body="", changes={"a": b"1"})
    with pytest.raises(PolicyRepoError, match="title"):
        repo.open_or_update_pr(branch="kp/x", title=" ", body="", changes={"a": b"1"})
    with pytest.raises(PolicyRepoError, match="bytes"):
        repo.open_or_update_pr(branch="kp/x", title="t", body="", changes={"a": "text"})


def test_close_pr(provider):
    repo = provider.repo
    repo.init_commit(FILES, "init")
    opened = repo.open_or_update_pr(branch="kp/x", title="t", body="", changes={"a.yaml": b"1"})
    assert repo.close_pr("kp/x", comment="superseded")
    assert provider.comments(opened.number) == ["superseded"]
    assert repo.open_prs("") == []
    assert provider.files("kp/x") == {}
    assert repo.close_pr("kp/x") is False
    assert repo.close_pr("kp/never") is False
    # a new proposal on the same branch is a new PR
    again = repo.open_or_update_pr(branch="kp/x", title="t2", body="", changes={"a.yaml": b"2"})
    assert again.created and again.number != opened.number


def test_close_pr_without_comment(provider):
    repo = provider.repo
    repo.init_commit(FILES, "init")
    opened = repo.open_or_update_pr(branch="kp/x", title="t", body="", changes={"a.yaml": b"1"})
    assert repo.close_pr("kp/x")
    assert provider.comments(opened.number) == []


def test_open_prs_by_prefix(provider):
    repo = provider.repo
    repo.init_commit(FILES, "init")
    for branch in ["kp/a", "kp/b", "other/c"]:
        repo.open_or_update_pr(branch=branch, title=branch, body="", changes={f"{branch}.yaml": b"1"})
    assert [p.branch for p in repo.open_prs("kp/")] == ["kp/a", "kp/b"]
    assert len(repo.open_prs("")) == 3
    assert repo.open_prs("nope/") == []


# ── MemoryRepo only ─────────────────────────────────────────────


def test_memory_repo_history_push_and_merge():
    repo = MemoryRepo(FILES)
    assert [c.message for c in repo.commits] == ["initial"]
    repo.push({"README.md": None, "x.yaml": b"x"}, "person")
    opened = repo.open_or_update_pr(branch="kp/p", title="Proposal", body="", changes={"y.yaml": b"y"})
    assert repo.files("kp/p")["y.yaml"] == b"y" and "README.md" not in repo.files("kp/p")
    sha = repo.merge(opened.number)
    assert repo.read().sha == sha and repo.read().files["y.yaml"] == b"y"
    assert [c.message for c in repo.commits] == ["initial", "person", "Proposal"]
    assert repo.prs[opened.number].state == "merged" and repo.open_prs("") == []
    with pytest.raises(PolicyRepoError, match="merged"):
        repo.merge(opened.number)


def test_memory_repo_missing_ref():
    repo = MemoryRepo(FILES, ref="release")
    repo.ref = "nope"
    with pytest.raises(PolicyRepoError, match="no branch"):
        repo.read()


# ── GitHubRepo only ─────────────────────────────────────────────


def test_token_auth_and_headers():
    repo, fake = github()
    repo.read()
    method, url, headers, _ = fake.requests[0]
    assert (method, url) == ("GET", "https://api.github.com/repos/acme/supply-chain-policy/commits/main")
    assert headers["Authorization"] == "Bearer test-token"
    assert headers["Accept"] == "application/vnd.github+json"
    assert headers["X-GitHub-Api-Version"] == "2022-11-28"
    assert headers["User-Agent"] == "kubeposture"


def test_init_commit_is_one_root_commit():
    repo, fake = github()
    sha = repo.init_commit(FILES, "Initial policy")
    assert fake.refs["main"] == sha
    assert fake.history() == ["Initial policy"]
    assert fake.commits[sha]["parents"] == []
    put = [r for r in fake.requests if r[0] == "PUT"]
    assert len(put) == 1 and put[0][1].endswith("/contents/README.md")


def test_init_commit_refused_on_contents_conflict():
    """Someone else initialised the repository between the check and the write."""
    repo, fake = github()

    def racing(method, url, headers, body):
        if method == "PUT" and not fake.refs:
            fake.seed({"README.md": b"theirs"})
        return fake(method, url, headers, body)

    repo._transport = racing
    with pytest.raises(PolicyRepoError, match=r"(?s)HTTP 422: Invalid request.*sha"):
        repo.init_commit(FILES, "init")


def test_pr_commit_message_is_title_and_parent_is_ref():
    repo, fake = github()
    repo.init_commit(FILES, "init")
    repo.open_or_update_pr(branch="kp/x", title="Accept CVE-1", body="", changes={"a.yaml": b"1"})
    c = fake.commits[fake.refs["kp/x"]]
    assert c["message"] == "Accept CVE-1" and c["parents"] == [fake.refs["main"]]


def test_leftover_branch_without_pr_is_reused():
    repo, fake = github()
    repo.init_commit(FILES, "init")
    fake.seed({"stale": b"x"}, branch="kp/x")
    opened = repo.open_or_update_pr(branch="kp/x", title="t", body="", changes={"a.yaml": b"1"})
    assert opened.created and fake.files("kp/x") == {**FILES, "a.yaml": b"1"}


def test_open_prs_ignores_forks_and_paginates():
    fake = FakeGitHub(max_per_page=2)
    repo, _ = github(fake)
    repo.init_commit(FILES, "init")
    for i in range(5):
        repo.open_or_update_pr(branch=f"kp/{i}", title=f"t{i}", body="", changes={f"{i}.yaml": b"1"})
    fake.add_pull("kp/fork", head_repo="someone/supply-chain-policy")
    fake.requests.clear()
    assert [p.branch for p in repo.open_prs("kp/")] == [f"kp/{i}" for i in range(5)]
    pages = [r[1] for r in fake.requests]
    assert len(pages) == 3 and "page=3" in pages[-1]


def test_pagination_link_to_another_host_refused():
    repo, fake = github(FakeGitHub(max_per_page=1))
    repo.init_commit(FILES, "init")
    for i in range(2):
        repo.open_or_update_pr(branch=f"kp/{i}", title="t", body="", changes={f"{i}.yaml": b"1"})

    def evil(method, url, headers, body):
        status, h, raw = fake(method, url, headers, body)
        if "Link" in h:
            h["Link"] = '<https://evil.example/repos/x?page=2>; rel="next"'
        return status, h, raw

    repo._transport = evil
    with pytest.raises(PolicyRepoError, match="next page outside"):
        repo.open_prs("")


def test_list_endpoint_must_return_a_list():
    repo, fake = github()
    repo._transport = lambda m, u, h, b: (200, {}, b'{"message": "odd"}')
    with pytest.raises(PolicyRepoError, match="expected a list"):
        repo.open_prs("")


def test_wrong_token_names_auth_kind_never_the_token():
    repo, fake = github(credentials=Credentials(token="s3cret-wrong-token"))
    with pytest.raises(PolicyRepoError) as e:
        repo.read()
    assert "HTTP 401" in str(e.value) and "GitHub refused the token" in str(e.value) and "Bad credentials" in str(e.value)
    assert "s3cret-wrong-token" not in str(e.value)


def test_error_carries_status_and_message_redacted():
    repo, _ = github()
    secret = "test-token"
    repo._transport = lambda m, u, h, b: (403, {}, json.dumps(
        {"message": f"rate limited for {secret}", "errors": [{"code": "too_many"}, "plain"]}).encode())
    with pytest.raises(PolicyRepoError) as e:
        repo.read()
    text = str(e.value)
    assert text.startswith("GET /repos/acme/supply-chain-policy/commits/main: HTTP 403: rate limited")
    assert "too_many" in text and "plain" in text and secret not in text and "***" in text


def test_error_with_non_json_body():
    repo, _ = github()
    repo._transport = lambda m, u, h, b: (500, {}, b"<html>oops</html>")
    with pytest.raises(PolicyRepoError, match=r"HTTP 500: <html>oops</html>"):
        repo.read()
    repo._transport = lambda m, u, h, b: (500, {}, b"")
    with pytest.raises(PolicyRepoError, match=r"HTTP 500: no message"):
        repo.read()


def test_success_with_non_json_body_refused():
    repo, _ = github()
    repo._transport = lambda m, u, h, b: (200, {}, b"not json")
    with pytest.raises(PolicyRepoError, match="not JSON"):
        repo.read()


def test_unexpected_payload_refused():
    repo, _ = github()
    repo._transport = lambda m, u, h, b: (200, {}, b'{"sha": "abc"}')
    with pytest.raises(PolicyRepoError, match="no commit.tree.sha"):
        repo.read()


def test_missing_ref_or_repository():
    repo, fake = github(ref="release")
    fake.seed(FILES)
    with pytest.raises(PolicyRepoError, match=r"no branch 'release'.*HTTP 422"):
        repo.read()
    other = GitHubRepo("https://github.com/acme/other", "main", Credentials(token=fake.token), transport=fake)
    with pytest.raises(PolicyRepoError, match="HTTP 404"):
        other.is_empty()


def test_network_error():
    def down(*_):
        raise urllib.error.URLError("connection refused")

    repo, _ = github()
    repo._transport = down
    with pytest.raises(PolicyRepoError, match="URLError.*connection refused"):
        repo.read()


def test_502_retried_once():
    repo, fake = github()
    fake.seed(FILES)
    fake.fail = [502]
    assert repo.read().files == FILES
    fake.fail = [503, 504]
    with pytest.raises(PolicyRepoError, match="HTTP 504"):
        repo.read()
    fake.fail = [500]
    with pytest.raises(PolicyRepoError, match="HTTP 500"):
        repo.read()


def test_read_skips_symlinks_and_submodules_and_caches_blobs():
    repo, fake = github()
    fake.seed({**FILES, "link": b"policy.yaml", "sub": b""}, modes={"link": "120000", "sub": "160000"})
    assert repo.read().files == FILES
    fake.requests.clear()
    assert repo.read().files == FILES
    assert not [r for r in fake.requests if "/git/blobs/" in r[1]]


def test_truncated_tree_refused():
    repo, fake = github()
    fake.seed(FILES)
    fake.truncate_trees = True
    with pytest.raises(PolicyRepoError, match="truncated"):
        repo.read()


def test_too_many_files_refused(monkeypatch):
    monkeypatch.setattr(pr, "MAX_FILES", 2)
    repo, fake = github()
    fake.seed(FILES)
    with pytest.raises(PolicyRepoError, match="3 files, over the limit of 2"):
        repo.read()


def test_huge_blob_refused(monkeypatch):
    repo, fake = github()
    fake.seed({"big.yaml": b"x" * 64})
    monkeypatch.setattr(pr, "MAX_BLOB_BYTES", 10)
    with pytest.raises(PolicyRepoError, match="big.yaml: 64 bytes"):
        repo.read()
    with pytest.raises(PolicyRepoError, match="big.yaml: 64 bytes"):
        repo.open_or_update_pr(branch="kp/x", title="t", body="", changes={"big.yaml": b"x" * 64})


def test_blob_checked_after_download(monkeypatch):
    repo, fake = github()
    fake.seed({"a.yaml": b"x" * 64})

    def lying(method, url, headers, body):
        status, h, raw = fake(method, url, headers, body)
        if "/git/trees/" in url:
            data = json.loads(raw)
            for e in data["tree"]:
                e["size"] = 1
            raw = json.dumps(data).encode()
        return status, h, raw

    repo._transport = lying
    monkeypatch.setattr(pr, "MAX_BLOB_BYTES", 10)
    with pytest.raises(PolicyRepoError, match="a.yaml: 64 bytes"):
        repo.read()


def test_blob_encoding_must_be_base64():
    repo, fake = github()
    fake.seed({"a.yaml": b"x"})

    def utf8(method, url, headers, body):
        status, h, raw = fake(method, url, headers, body)
        if "/git/blobs/" in url:
            raw = json.dumps({"encoding": "utf-8", "content": "x"}).encode()
        return status, h, raw

    repo._transport = utf8
    with pytest.raises(PolicyRepoError, match="encoding 'utf-8'"):
        repo.read()


def test_github_enterprise_api_url():
    fake = FakeGitHub(api_url="https://git.example.com/api/v3")
    repo = GitHubRepo("https://git.example.com/acme/supply-chain-policy", "main", Credentials(token=fake.token),
                      api_url="https://git.example.com/api/v3/", transport=fake)
    repo.init_commit(FILES, "init")
    assert repo.read().files == FILES
    assert all(r[1].startswith("https://git.example.com/api/v3/repos/") for r in fake.requests)


def test_ref_must_be_a_branch_name():
    with pytest.raises(PolicyRepoError, match="branch"):
        GitHubRepo(URL, "../main", Credentials(token="t"), transport=FakeGitHub())


# ── GitHub App ──────────────────────────────────────────────────


class Clock:
    def __init__(self, now: float = 1_800_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


def app_repo(rsa_key, clock, **fake_kw):
    fake = FakeGitHub(token="", public_key=rsa_key.public_key(), clock=clock, **fake_kw)
    creds = Credentials(app_id="12345", installation_id="67890", private_key=_pem(rsa_key))
    return GitHubRepo(URL, "main", creds, transport=fake, clock=clock), fake


def test_app_token_exchanged_cached_and_renewed(rsa_key):
    clock = Clock()
    repo, fake = app_repo(rsa_key, clock)
    repo.init_commit(FILES, "init")
    repo.read()
    assert len(fake.installation_tokens) == 1
    assert fake.token_requests == [{"repositories": ["supply-chain-policy"]}]
    exchange = next(r for r in fake.requests if r[1].endswith("/access_tokens"))
    claims = jwt.decode(exchange[2]["Authorization"].removeprefix("Bearer "), rsa_key.public_key(),
                        algorithms=["RS256"], options={"verify_exp": False, "verify_iat": False})
    assert claims == {"iat": int(clock.now) - 60, "exp": int(clock.now) + 540, "iss": "12345"}
    others = [r[2]["Authorization"] for r in fake.requests if not r[1].endswith("/access_tokens")]
    assert set(others) == {"Bearer ghs_fake1"}

    clock.now += 3600 - 301                    # still more than 5 minutes left
    repo.read()
    assert len(fake.installation_tokens) == 1
    clock.now += 2                             # within 5 minutes of expires_at
    repo.read()
    assert len(fake.installation_tokens) == 2
    assert fake.requests[-1][2]["Authorization"] == "Bearer ghs_fake2"


def test_app_token_revoked_is_renewed_after_the_401(rsa_key):
    repo, fake = app_repo(rsa_key, Clock())
    repo.is_empty()
    fake.installation_tokens.clear()
    with pytest.raises(PolicyRepoError, match="HTTP 401: GitHub refused the GitHub App"):
        repo.is_empty()
    assert repo.is_empty()
    assert len(fake.installation_tokens) == 1


def test_app_wrong_key_or_installation(rsa_key):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fake = FakeGitHub(token="", public_key=rsa_key.public_key())
    repo = GitHubRepo(URL, "main", Credentials(app_id="12345", installation_id="67890", private_key=_pem(other)),
                      transport=fake)
    with pytest.raises(PolicyRepoError, match=r"access_tokens: HTTP 401: GitHub refused the GitHub App: A JSON web"):
        repo.read()
    repo = GitHubRepo(URL, "main", Credentials(app_id="999", installation_id="67890", private_key=_pem(rsa_key)),
                      transport=fake)
    with pytest.raises(PolicyRepoError, match="claim is invalid"):
        repo.read()
    repo = GitHubRepo(URL, "main", Credentials(app_id="12345", installation_id="1", private_key=_pem(rsa_key)),
                      transport=fake)
    with pytest.raises(PolicyRepoError, match="HTTP 404"):
        repo.read()


@pytest.mark.parametrize("payload", [{"token": "x"}, {"expires_at": "2030-01-01T00:00:00Z"},
                                     {"token": "x", "expires_at": "soon"}])
def test_app_token_response_checked(rsa_key, payload):
    creds = Credentials(app_id="1", installation_id="2", private_key=_pem(rsa_key))
    repo = GitHubRepo(URL, "main", creds, transport=lambda m, u, h, b: (201, {}, json.dumps(payload).encode()))
    with pytest.raises(PolicyRepoError, match="without token or expires_at"):
        repo.read()


# ── Credentials, settings, URL ──────────────────────────────────


def write_secret(directory: Path, **files: str) -> Path:
    directory.mkdir(exist_ok=True)
    for name, value in files.items():
        (directory / name.replace("_", "-")).write_text(value)
    return directory


def test_load_token(tmp_path):
    creds = load_credentials(write_secret(tmp_path / "s", token="  ghp_abc123\n"))
    assert creds.token == "ghp_abc123" and creds.kind == "token"
    assert "ghp_abc123" not in repr(creds) and "ghp_abc123" not in str(creds)


def test_load_app(tmp_path, rsa_key):
    creds = load_credentials(write_secret(tmp_path / "s", app_id="12345\n", installation_id=" 67890 ",
                                          private_key=_pem(rsa_key) + "\n\n"))
    assert (creds.app_id, creds.installation_id, creds.kind) == ("12345", "67890", "GitHub App")
    assert creds.private_key.startswith("-----BEGIN PRIVATE KEY-----") and creds.private_key.endswith("-----")
    assert "PRIVATE" not in repr(creds)


@pytest.mark.parametrize("files, message", [
    ({}, "no credentials"),
    ({"token": "t", "app_id": "1"}, "both `token` and GitHub App files \\(app-id\\)"),
    ({"app_id": "1", "private_key": "k"}, "incomplete, missing installation-id"),
    ({"token": "  \n"}, "token is empty"),
    ({"token": "two words"}, "not a token"),
    ({"token": "tab\tinside"}, "not a token"),
    ({"app_id": "1;x", "installation_id": "2", "private_key": "k"}, "app-id: not an app id"),
    ({"app_id": "1", "installation_id": "2a", "private_key": "k"}, "installation-id: not a number"),
    ({"app_id": "1", "installation_id": "2", "private_key": "not a pem"}, "private-key: not an unencrypted PEM"),
])
def test_load_credentials_refusals(tmp_path, files, message):
    with pytest.raises(CredentialsError, match=message):
        load_credentials(write_secret(tmp_path / "s", **files))


def test_load_credentials_non_rsa_key_and_missing_dir(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import ec

    ec_pem = _pem(ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(CredentialsError, match="RSA"):
        load_credentials(write_secret(tmp_path / "s", app_id="1", installation_id="2", private_key=ec_pem))
    with pytest.raises(CredentialsError, match="does not exist"):
        load_credentials(tmp_path / "missing")


def test_load_credentials_unreadable(tmp_path):
    d = write_secret(tmp_path / "s")
    (d / "token").write_bytes(b"\xff\xfe")
    with pytest.raises(CredentialsError, match="unreadable"):
        load_credentials(d)


def test_from_settings(settings, tmp_path):
    settings.POLICY_REPO_URL = ""
    assert from_settings() is None
    settings.POLICY_REPO_URL = URL
    settings.POLICY_REPO_CREDENTIALS_DIR = ""
    assert from_settings() is None                  # push mode: KubePosture reads nothing itself
    settings.POLICY_REPO_CREDENTIALS_DIR = str(tmp_path / "missing")
    with pytest.raises(CredentialsError, match="does not exist"):
        from_settings()
    settings.POLICY_REPO_CREDENTIALS_DIR = str(write_secret(tmp_path / "s", token="test-token"))
    settings.POLICY_REPO_REF = "policy"
    settings.POLICY_REPO_API_URL = "https://api.github.com"
    fake = FakeGitHub()
    repo = from_settings(transport=fake)
    assert isinstance(repo, GitHubRepo) and repo.ref == "policy" and repo.url == URL
    assert repo.read() is None


@pytest.mark.parametrize("url, expected", [
    ("https://github.com/acme/supply-chain-policy", ("acme", "supply-chain-policy")),
    ("https://github.com/acme/supply-chain-policy.git", ("acme", "supply-chain-policy")),
    ("https://github.com/acme/supply-chain-policy/", ("acme", "supply-chain-policy")),
    (" https://git.example.com:8443/Org.Name/policy_repo.git/ ", ("Org.Name", "policy_repo")),
])
def test_parse_repo_url(url, expected):
    assert parse_repo_url(url) == expected


@pytest.mark.parametrize("url", [
    "http://github.com/acme/p", "git@github.com:acme/p.git", "ssh://git@github.com/acme/p",
    "https://github.com/acme", "https://github.com/acme/p/tree/main", "https://github.com/acme/p?x=1",
    "https://github.com/acme/p#x", "https://github.com/../p", "https://github.com/acme/.git", "",
    "https:///acme/p", "https://github.com:port/acme/p", None,
])
def test_parse_repo_url_refusals(url):
    with pytest.raises(PolicyRepoError, match="expected https://<host>/<owner>/<repo>"):
        parse_repo_url(url)


def test_parse_repo_url_with_credentials_never_echoes_them():
    with pytest.raises(PolicyRepoError) as e:
        parse_repo_url("https://x-access-token:ghs_secret@github.com/acme/p")
    assert "ghs_secret" not in str(e.value) and "must not carry credentials" in str(e.value)


# ── Snapshot ────────────────────────────────────────────────────


def test_snapshot_write_to(tmp_path):
    Snapshot("abc", FILES).write_to(tmp_path)
    assert (tmp_path / "components" / "cert-manager.yaml").read_bytes() == FILES["components/cert-manager.yaml"]
    assert (tmp_path / "policy.yaml").read_bytes() == FILES["policy.yaml"]


@pytest.mark.parametrize("path", ["../escape", "/etc/x", "a/../../b", "a//b"])
def test_snapshot_write_to_refuses_traversal(tmp_path, path):
    root = tmp_path / "root"
    with pytest.raises(PolicyRepoError, match="must be relative"):
        Snapshot("abc", {"ok.yaml": b"1", path: b"x"}).write_to(root)
    assert not root.exists()


# ── Default transport ───────────────────────────────────────────


def test_urllib_transport(monkeypatch):
    seen = {}

    class Response(io.BytesIO):
        status = 200
        headers = {"Link": "<x>"}

    class Opener:
        def open(self, request, timeout):
            seen.update(url=request.full_url, method=request.get_method(), timeout=timeout,
                        auth=request.get_header("Authorization"), body=request.data)
            if request.full_url.endswith("/missing"):
                raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {"X": "1"}, io.BytesIO(b"{}"))
            return Response(b'{"ok": true}')

    handlers = []
    monkeypatch.setattr(urllib.request, "build_opener", lambda *h: handlers.extend(h) or Opener())
    send = pr.urllib_transport(7)
    assert send("POST", "https://api.example/x", {"Authorization": "Bearer t"}, b"{}") == (200, {"Link": "<x>"},
                                                                                            b'{"ok": true}')
    assert seen == {"url": "https://api.example/x", "method": "POST", "timeout": 7, "auth": "Bearer t", "body": b"{}"}
    assert send("GET", "https://api.example/missing", {}, None) == (404, {"X": "1"}, b"{}")
    assert handlers == [pr._NoRedirect]
    assert pr._NoRedirect().redirect_request(None, None, 301, "Moved", {}, "https://elsewhere") is None


def test_default_transport_is_urllib():
    repo = GitHubRepo(URL, "main", Credentials(token="t"))
    assert repo._transport.__qualname__ == "urllib_transport.<locals>.send"


def test_b64_roundtrip_helper():
    assert base64.b64decode(pr._b64(b"\x00\xff")) == b"\x00\xff"


def test_dispatch_starts_a_workflow_on_a_branch():
    repo, fake = github()
    fake.seed({"policy.yaml": b"gate: {mode: learning}\n"})
    repo.open_or_update_pr(branch="sources/a", title="a", body="b", changes={"components/a.yaml": b"purpose: a\n"})
    repo.dispatch("check.yml", "sources/a")
    assert fake.dispatched == [("check.yml", "sources/a")]
    with pytest.raises(PolicyRepoError, match="HTTP 422"):
        repo.dispatch("check.yml", "sources/none")
    with pytest.raises(PolicyRepoError, match="a file name"):
        repo.dispatch("../check.yml", "sources/a")
    with pytest.raises(PolicyRepoError, match="not a valid branch"):
        repo.dispatch("check.yml", "../main")


def test_no_change_is_its_own_error(provider):
    repo = provider.repo
    repo.init_commit({"policy.yaml": b"gate: {mode: learning}\n"}, "first")
    from core.policy_repo import NoChange

    with pytest.raises(NoChange):
        repo.open_or_update_pr(branch="sources/a", title="a", body="b", changes={"policy.yaml": b"gate: {mode: learning}\n"})

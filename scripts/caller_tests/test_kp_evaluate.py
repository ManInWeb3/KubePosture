"""kp_evaluate.py: Trivy conversion, the request body (run through the server's parse_request),
exit codes, Markdown, and the shared client (token sources, headers, URL, retries)."""
import http.client
import json
from urllib.error import URLError

import kp_client_common as kc
import kp_evaluate as ev
import pytest

from .conftest import DIGEST, OIDC_URL, FakeOpener, http_error

REPO = "ghcr.io/org/app"


def trivy(results=None, repo_digests=None) -> dict:
    meta = {} if repo_digests is None else {"RepoDigests": repo_digests}
    return {"SchemaVersion": 2, "ArtifactName": REPO, "Metadata": meta, "Results": results}


def vuln(vid="CVE-2024-1", pkg="openssl", installed="3.0.1", fixed="3.0.2", sev="HIGH",
         purl="pkg:deb/debian/openssl@3.0.1?arch=amd64&distro=debian-12"):
    return {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": installed, "FixedVersion": fixed,
            "Severity": sev, "PkgIdentifier": {"PURL": purl, "UID": "x"}}


REPORT = trivy([
    {"Target": "app (debian 12)", "Class": "os-pkgs",
     "Packages": [
         {"Name": "openssl", "Version": "3.0.1", "Identifier": {"PURL": "pkg:deb/debian/openssl@3.0.1"}},
         {"Name": "openssl", "Version": "3.0.1", "Identifier": {"PURL": "pkg:deb/debian/openssl@3.0.1"}},
         {"Name": "bash", "Version": "5.2", "Release": "15", "Epoch": 1,
          "Identifier": {"PURL": "pkg:rpm/redhat/bash@1:5.2-15"}},
         {"Version": "nameless"},
     ],
     "Vulnerabilities": [vuln(), vuln(), vuln(vid="CVE-2024-2", sev="Critical"), {"PkgName": "no-id"}]},
    {"Target": "app/node_modules", "Class": "lang-pkgs",
     "Packages": [{"Name": "@types/node", "Version": "20.0.0", "Identifier": {"PURL": "pkg:npm/%40types/node@20.0.0"}}],
     "Vulnerabilities": [vuln(vid="GHSA-xxxx", pkg="@types/node", installed="20.0.0", fixed="", sev="weird",
                              purl="pkg:npm/%40types/node@20.0.0")]},
    {"Target": "no vulns", "Class": "lang-pkgs"},
    "not-an-object",
], repo_digests=[f"{REPO}@{DIGEST}"])


def write(tmp_path, doc) -> str:
    path = tmp_path / "trivy.json"
    path.write_text(json.dumps(doc))
    return str(path)


def args(path, *extra):
    return [path, "--repository", REPO, "--tag", "1.4.2", "--digest", DIGEST, *extra]


def answer(verdict="allow", mode="enforce", quarantine=None, **kw):
    body = {"verdict": verdict, "mode": mode, "blocking": [], "would_block": [], "not_allowed": [],
            "release": {"id": 7, "url": "/gates/candidates/7/"}, **kw}
    if quarantine is not None:
        body["quarantine"] = quarantine
    return body


# ── Trivy conversion ─────────────────────────────────────────────


def test_convert_findings_packages_dedupe_purl_severity():
    img = ev.convert(REPORT, repository=REPO, tag="1.4.2", digest=DIGEST)
    assert (img["repository"], img["tag"], img["digest"]) == (REPO, "1.4.2", DIGEST)
    assert img["findings"] == [
        {"id": "CVE-2024-1", "package": "openssl", "installed": "3.0.1", "fixed": "3.0.2",
         "purl": "pkg:deb/debian/openssl", "severity": "high"},
        {"id": "CVE-2024-2", "package": "openssl", "installed": "3.0.1", "fixed": "3.0.2",
         "purl": "pkg:deb/debian/openssl", "severity": "critical"},
        {"id": "GHSA-xxxx", "package": "@types/node", "installed": "20.0.0", "fixed": "",
         "purl": "pkg:npm/@types/node", "severity": "unknown"},
    ]
    assert img["packages"] == [
        {"name": "openssl", "version": "3.0.1", "purl": "pkg:deb/debian/openssl@3.0.1"},
        {"name": "bash", "version": "1:5.2-15", "purl": "pkg:rpm/redhat/bash@1:5.2-15"},
        {"name": "@types/node", "version": "20.0.0", "purl": "pkg:npm/%40types/node@20.0.0"},
    ]


@pytest.mark.parametrize("purl,bare", [
    ("pkg:npm/@types/node@20.0.0", "pkg:npm/@types/node"),
    ("pkg:npm/@types/node", "pkg:npm/@types/node"),
    ("pkg:golang/github.com/a/b@v1.2.3%2Bincompatible", "pkg:golang/github.com/a/b"),
    ("pkg:maven/org.x/y@1.0#sub", "pkg:maven/org.x/y"),
    ("", ""),
    ("pkg:generic", "pkg:generic"),
])
def test_bare_purl_matches_the_server(purl, bare):
    from core.cve.repos import bare_purl

    assert ev.bare_purl(purl) == bare == bare_purl(purl)


@pytest.mark.parametrize("doc", [trivy(None), trivy([]), {"Results": None}, {}])
def test_empty_report_is_valid(doc):
    img = ev.convert(doc, repository=REPO, tag="t", digest=DIGEST)
    assert img["findings"] == [] and img["packages"] == []


def test_report_of_another_image_refused():
    other = trivy([], repo_digests=[f"{REPO}@sha256:{'b' * 64}"])
    with pytest.raises(kc.ClientError, match="another image"):
        ev.convert(other, repository=REPO, tag="t", digest=DIGEST)


def test_report_not_an_object_refused():
    with pytest.raises(kc.ClientError, match="not a Trivy JSON report"):
        ev.convert([], repository=REPO, tag="t", digest=DIGEST)


# ── The request body ─────────────────────────────────────────────


def test_body_passes_parse_request(tmp_path, env):
    from core.cve.gate import parse_request

    op = FakeOpener(answer())
    env |= {"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "org/app", "GITHUB_RUN_ID": "42"}
    assert ev.main(args(write(tmp_path, REPORT)), env=env, opener=op) == 0
    body = op.body
    assert set(body) == {"source", "kind", "version", "dry_run", "run_url", "images"}
    assert body["source"] == REPO and body["kind"] == "image" and body["version"] == "1.4.2"
    assert body["dry_run"] is False
    assert body["run_url"] == "https://github.com/org/app/actions/runs/42"
    parsed = parse_request(body)
    img = parsed["images"][0]
    assert (img["repository"], img["tag"], img["digest"]) == (REPO, "1.4.2", DIGEST)
    assert img["findings"] == body["images"][0]["findings"]
    assert img["packages"] == body["images"][0]["packages"]
    assert op.requests[0].full_url == "https://kp.example/api/v1/gate/evaluate/"
    assert op.requests[0].get_method() == "POST"
    assert op.header("Content-type") == "application/json"


def test_body_empty_report_and_overrides_pass_parse_request(tmp_path, env):
    from core.cve.gate import parse_request

    op = FakeOpener(answer())
    rc = ev.main(args(write(tmp_path, trivy(None)), "--source", "org/app", "--version", "v1.4.2", "--dry-run",
                      "--run-url", "https://ci.example/run/1"), env=env, opener=op)
    assert rc == 0
    parsed = parse_request(op.body)
    assert (parsed["source"], parsed["version"], parsed["dry_run"]) == ("org/app", "v1.4.2", True)
    assert parsed["run_url"] == "https://ci.example/run/1"
    assert parsed["images"][0]["findings"] == []


def test_default_run_url_needs_https():
    assert ev.default_run_url({"GITHUB_SERVER_URL": "http://ghes", "GITHUB_REPOSITORY": "o/r",
                               "GITHUB_RUN_ID": "1"}) == ""
    assert ev.default_run_url({}) == ""


# ── Exit codes and Markdown ──────────────────────────────────────


def test_allow_released_passes_and_writes_summary(tmp_path, env, capsys):
    op = FakeOpener(answer(quarantine={"state": "released", "until": None, "profile": "default"}))
    assert ev.main(args(write(tmp_path, REPORT)), env=env, opener=op) == 0
    out = capsys.readouterr().out
    assert "KubePosture release gate: PASS" in out
    assert "[Release record](https://kp.example/gates/candidates/7/)" in out
    summary = open(env["GITHUB_STEP_SUMMARY"]).read()
    assert "PASS" in summary


def test_block_exits_1_with_table(tmp_path, env, capsys):
    blocking = [{"repository": REPO, "id": "CVE-2024-2", "package": "open|ssl", "severity": "critical",
                 "band": "immediate", "unit": "CVE-2024-2/openssl"}] * 52
    resp = answer("block", blocking=blocking, not_allowed=[{"kind": "image", "source": "docker.io/evil/x"}],
                  release={"id": 8, "url": "https://kp.other/gates/candidates/8/"})
    assert ev.main(args(write(tmp_path, REPORT)), env=env, opener=FakeOpener(resp)) == 1
    out = capsys.readouterr().out
    assert "BLOCKED" in out and "#### Blocking findings (52)" in out
    assert "| ghcr.io/org/app | CVE-2024-2 | open\\|ssl | critical | immediate | CVE-2024-2/openssl |" in out
    assert "… and 2 more." in out
    assert "- image `docker.io/evil/x`" in out
    assert "[Release record](https://kp.other/gates/candidates/8/)" in out


def test_learning_mode_shows_would_block(tmp_path, env, capsys):
    would = [{"repository": REPO, "id": "CVE-1", "package": "p", "severity": "high", "band": "out_of_band",
              "unit": "u"}]
    resp = answer("allow", mode="learning", would_block=would, release=None)
    assert ev.main(args(write(tmp_path, REPORT), "--dry-run"), env=env, opener=FakeOpener(resp)) == 0
    out = capsys.readouterr().out
    assert "#### Would block in enforce mode (1)" in out and "| learning |" in out
    assert "Dry run: nothing recorded." in out


@pytest.mark.parametrize("state", ["quarantined", "held"])
def test_not_released_exits_1(tmp_path, env, capsys, state):
    q = {"state": state, "until": "2026-12-24T00:00:00+00:00" if state == "quarantined" else None,
         "profile": "default"}
    assert ev.main(args(write(tmp_path, REPORT)), env=env, opener=FakeOpener(answer(quarantine=q))) == 1
    out = capsys.readouterr().out
    assert f"NOT RELEASED YET ({state})" in out and f"Quarantine: **{state}**" in out
    if state == "quarantined":
        assert "until 2026-12-24T00:00:00+00:00 (profile `default`)" in out


def test_null_quarantine_is_released(tmp_path, env):
    resp = answer()
    resp["quarantine"] = None
    assert ev.main(args(write(tmp_path, REPORT)), env=env, opener=FakeOpener(resp)) == 0


def test_no_verdict_is_an_error(tmp_path, env, capsys):
    assert ev.main(args(write(tmp_path, REPORT)), env=env, opener=FakeOpener({"error": "?"})) == 2
    assert "no verdict" in capsys.readouterr().err


@pytest.mark.parametrize("failure", [
    URLError(ConnectionRefusedError("refused")),
    TimeoutError("timed out"),
    http_error(500, {"error": "server_error"}),
])
def test_unreachable_or_5xx_exits_2_and_fail_open_0(tmp_path, env, capsys, failure):
    path = write(tmp_path, REPORT)
    assert ev.main(args(path), env=env, opener=FakeOpener(failure)) == 2
    assert "::error::" in capsys.readouterr().err
    assert ev.main(args(path, "--fail-open"), env=env, opener=FakeOpener(failure)) == 0
    assert "::warning::KubePosture gate skipped (--fail-open)" in capsys.readouterr().err


@pytest.mark.parametrize("code,detail", [(400, "images: a list of 1 to 200"), (403, "may only send dry runs")])
def test_client_errors_do_not_fail_open(tmp_path, env, capsys, code, detail):
    op = FakeOpener(http_error(code, {"error": "x", "detail": detail}))
    assert ev.main(args(write(tmp_path, REPORT), "--fail-open"), env=env, opener=op) == 2
    assert f"kP answered HTTP {code}: {detail}" in capsys.readouterr().err


def test_bad_input_exits_2(tmp_path, env, capsys):
    path = write(tmp_path, REPORT)
    assert ev.main([path, "--repository", REPO, "--tag", "t", "--digest", "sha256:short"], env=env,
                   opener=FakeOpener()) == 2
    assert ev.main([path, "--repository", " ", "--tag", "t", "--digest", DIGEST], env=env,
                   opener=FakeOpener()) == 2
    assert ev.main(args(str(tmp_path / "missing.json")), env=env, opener=FakeOpener()) == 2
    assert ev.main(args(path, "--run-url", "http://ci/1"), env=env, opener=FakeOpener()) == 2
    other = write(tmp_path, trivy([], repo_digests=[f"{REPO}@sha256:{'c' * 64}"]))
    assert ev.main(args(other, "--fail-open"), env=env, opener=FakeOpener()) == 2
    assert "another image" in capsys.readouterr().err


def test_report_from_stdin(env, monkeypatch, capsys):
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(REPORT)))
    op = FakeOpener(answer())
    assert ev.main(args("-"), env=env, opener=op) == 0
    assert len(op.body["images"][0]["findings"]) == 3


# ── Shared client: token, headers, URL, retries ──────────────────


def test_token_from_env_never_printed(tmp_path, env, capsys):
    op = FakeOpener(answer())
    assert ev.main(args(write(tmp_path, REPORT)), env=env, opener=op) == 0
    assert op.header("Authorization") == "Bearer static.jwt.token"
    assert op.token_requests == []
    captured = capsys.readouterr()
    assert "static.jwt.token" not in captured.out + captured.err


def test_token_from_github_oidc_with_audience(tmp_path, env):
    del env["KUBEPOSTURE_TOKEN"]
    env |= {"ACTIONS_ID_TOKEN_REQUEST_URL": OIDC_URL, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runner-secret"}
    op = FakeOpener(answer())
    assert ev.main(args(write(tmp_path, REPORT), "--audience", "kp gate/x"), env=env, opener=op) == 0
    treq = op.token_requests[0]
    assert treq.full_url == OIDC_URL + "&audience=kp%20gate%2Fx"
    assert treq.get_header("Authorization") == "bearer runner-secret"
    assert op.header("Authorization") == "Bearer gh.oidc.jwt"


def test_oidc_url_without_query_and_default_audience():
    op = FakeOpener()
    token = kc.get_token(kc.DEFAULT_AUDIENCE, {"ACTIONS_ID_TOKEN_REQUEST_URL": OIDC_URL.split("?")[0],
                                               "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "t"}, opener=op)
    assert token == "gh.oidc.jwt"
    assert op.token_requests[0].full_url.endswith("/idtoken?audience=kubeposture-gate")


@pytest.mark.parametrize("raw,match", [
    (b"{}", "no token in the answer"),
    (b"not json", "no token in the answer"),
    (http_error(500), "HTTP 500"),
    (URLError("dns"), "dns"),
])
def test_oidc_failures(raw, match):
    def opener(req, timeout=None):
        if isinstance(raw, BaseException):
            raise raw
        from .conftest import _Resp
        return _Resp(raw)

    env = {"ACTIONS_ID_TOKEN_REQUEST_URL": OIDC_URL, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "t"}
    with pytest.raises(kc.ClientError, match=match) as exc:
        kc.get_token("a", env, opener=opener)
    assert not exc.value.transient


def test_no_token_exits_2(tmp_path, env, capsys):
    del env["KUBEPOSTURE_TOKEN"]
    assert ev.main(args(write(tmp_path, REPORT), "--fail-open"), env=env, opener=FakeOpener()) == 2
    assert "no token" in capsys.readouterr().err


def test_cf_access_and_extra_headers(tmp_path, env):
    env |= {"CF_ACCESS_CLIENT_ID": "cf-id", "CF_ACCESS_CLIENT_SECRET": "cf-secret"}
    op = FakeOpener(answer())
    assert ev.main(args(write(tmp_path, REPORT), "--header", "X-Team = sec"), env=env, opener=op) == 0
    assert op.header("CF-Access-Client-Id") == "cf-id"
    assert op.header("CF-Access-Client-Secret") == "cf-secret"
    assert op.header("X-Team") == "sec"


@pytest.mark.parametrize("pairs,cf,match", [
    ([], {"CF_ACCESS_CLIENT_ID": "only-id"}, "both"),
    (["novalue"], {}, "NAME=VALUE"),
    (["=v"], {}, "NAME=VALUE"),
    (["X-A=b\r\nX-B: c"], {}, "NAME=VALUE"),
    (["Authorization=Bearer x"], {}, "set by the client"),
])
def test_bad_headers(pairs, cf, match):
    with pytest.raises(kc.ClientError, match=match):
        kc.extra_headers(pairs, cf)


@pytest.mark.parametrize("url,ok", [
    ("https://kp.example/", "https://kp.example"),
    ("http://localhost:8000", "http://localhost:8000"),
    ("http://127.0.0.1:8000/", "http://127.0.0.1:8000"),
    ("http://[::1]:8000", "http://[::1]:8000"),
    ("http://kp.example", None),
    ("ftp://kp.example", None),
    ("kp.example", None),
    ("", None),
])
def test_https_only_except_localhost(url, ok):
    if ok:
        assert kc.base_url(url, {}) == ok
    else:
        with pytest.raises(kc.ClientError):
            kc.base_url(url, {})


def test_http_url_refused_before_any_request(tmp_path, env):
    op = FakeOpener()
    assert ev.main(args(write(tmp_path, REPORT), "--url", "http://kp.example"), env=env, opener=op) == 2
    assert op.requests == []


@pytest.mark.parametrize("first", [
    http_error(502), http_error(503), http_error(504),
    ConnectionResetError("reset"), URLError(ConnectionResetError("reset")),
    http.client.RemoteDisconnected("closed"),
])
def test_one_retry_on_gateway_errors_and_resets(first):
    op, slept = FakeOpener(first, {"verdict": "allow"}), []
    doc = kc.post_json("https://kp.example/x", {}, token="t", headers={}, opener=op, sleep=slept.append)
    assert doc == {"verdict": "allow"} and len(op.requests) == 2 and slept == [kc.RETRY_DELAY]


def test_retry_only_once():
    op = FakeOpener(http_error(503), http_error(503, b"<html>"))
    with pytest.raises(kc.ClientError, match="HTTP 503") as exc:
        kc.post_json("https://kp.example/x", {}, token="t", headers={}, opener=op, sleep=lambda s: None)
    assert exc.value.transient and len(op.requests) == 2


def test_500_is_not_retried():
    op = FakeOpener(http_error(500, b"oops"))
    with pytest.raises(kc.ClientError, match="HTTP 500"):
        kc.post_json("https://kp.example/x", {}, token="t", headers={}, opener=op, sleep=lambda s: None)
    assert len(op.requests) == 1


def test_non_json_answer_is_an_error():
    with pytest.raises(kc.ClientError, match="access proxy") as exc:
        kc.post_json("https://kp.example/x", {}, token="t", headers={}, opener=FakeOpener(b"<html>login</html>"))
    assert not exc.value.transient


def test_http_error_body_unreadable():
    class Broken:
        def read(self):
            raise OSError("gone")

    err = http_error(401)
    err.fp = Broken()
    err.read = Broken().read
    with pytest.raises(kc.ClientError, match="HTTP 401: Error$"):
        kc.post_json("https://kp.example/x", {}, token="t", headers={}, opener=FakeOpener(err))

"""kp_check.py: image extraction from rendered manifests, charts, the request, exit codes."""
import builtins
import io

import kp_check as ck
import kp_client_common as kc
import pytest

from .conftest import DIGEST, FakeOpener, http_error

POD_SPEC = """
      initContainers:
        - name: init
          image: busybox:1.36
      containers:
        - name: app
          image: ghcr.io/org/app:1.4.2@{digest}
        - name: sidecar
          image: registry.local:5000/team/proxy:v2
      ephemeralContainers:
        - name: debug
          image: docker.io/library/alpine@{digest}
"""

MANIFESTS = f"""
apiVersion: apps/v1
kind: Deployment
metadata: {{name: app}}
spec:
  template:
    spec:{POD_SPEC.format(digest=DIGEST)}
---
apiVersion: v1
kind: Service
metadata: {{name: app}}
spec: {{ports: [{{port: 80}}]}}
---
# an empty document
---
apiVersion: batch/v1
kind: CronJob
metadata: {{name: nightly}}
spec:
  schedule: "0 0 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: job
              image: ghcr.io/org/cron:3
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata: {{name: p}}
    spec:
      containers:
        - name: c
          image: nginx
        - name: dup
          image: busybox:1.36
  - kind: DeploymentList
    items:
      - kind: StatefulSet
        spec: {{template: {{spec: {{containers: [{{image: "quay.io/x/db:15"}}]}}}}}}
"""


def answer(verdict="allow", items=None, markdown="| kind | ref |\n|---|---|"):
    return {"verdict": verdict, "mode": "enforce", "env": "prod", "items": items or [], "markdown": markdown}


def run(stdin, argv, env, opener, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    return ck.main(argv, env=env, opener=opener)


# ── Image extraction ─────────────────────────────────────────────


def test_images_from_every_workload_kind_once():
    assert ck.images_in(MANIFESTS) == [
        {"repository": "busybox", "tag": "1.36", "digest": ""},
        {"repository": "ghcr.io/org/app", "tag": "1.4.2", "digest": DIGEST},
        {"repository": "registry.local:5000/team/proxy", "tag": "v2", "digest": ""},
        {"repository": "docker.io/library/alpine", "tag": "", "digest": DIGEST},
        {"repository": "ghcr.io/org/cron", "tag": "3", "digest": ""},
        {"repository": "nginx", "tag": "", "digest": ""},
        {"repository": "quay.io/x/db", "tag": "15", "digest": ""},
    ]


@pytest.mark.parametrize("kind", ["Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"])
def test_each_workload_kind(kind):
    pod = {"containers": [{"image": f"r/{kind.lower()}:1"}]}
    if kind == "Pod":
        spec = pod
    elif kind == "CronJob":
        spec = {"jobTemplate": {"spec": {"template": {"spec": pod}}}}
    else:
        spec = {"template": {"spec": pod}}
    import yaml

    assert ck.images_in(yaml.safe_dump({"kind": kind, "spec": spec})) == [
        {"repository": f"r/{kind.lower()}", "tag": "1", "digest": ""}]


@pytest.mark.parametrize("doc", [
    "kind: Deployment\nspec: null",
    "kind: Deployment\nspec: {template: {spec: null}}",
    "kind: CronJob\nspec: {jobTemplate: null}",
    "kind: ConfigMap\nspec: {template: {spec: {containers: [{image: a:1}]}}}",
    "kind: Pod\nspec: {containers: [{name: no-image}, 'str', {image: ''}, {image: 5}]}",
    "- a list\n- at top level",
    "kind: List\nitems: null",
])
def test_no_images(doc):
    assert ck.images_in(doc) == []


@pytest.mark.parametrize("ref,parsed", [
    ("nginx", ("nginx", "", "")),
    ("nginx:1.27", ("nginx", "1.27", "")),
    ("library/nginx:1.27", ("library/nginx", "1.27", "")),
    ("localhost:5000/app", ("localhost:5000/app", "", "")),
    ("localhost:5000/app:2", ("localhost:5000/app", "2", "")),
    (f"ghcr.io/o/a@{DIGEST}", ("ghcr.io/o/a", "", DIGEST)),
    (f"reg:443/o/a:1.0@{DIGEST}", ("reg:443/o/a", "1.0", DIGEST)),
    (" ghcr.io/o/a:1 ", ("ghcr.io/o/a", "1", "")),
])
def test_parse_ref(ref, parsed):
    r = ck.parse_ref(ref)
    assert (r["repository"], r["tag"], r["digest"]) == parsed


def test_yaml_error_exits_2(env, monkeypatch, capsys):
    assert run("kind: [unclosed", ["--env", "prod"], env, FakeOpener(), monkeypatch) == 2
    assert "not YAML" in capsys.readouterr().err


def test_pyyaml_missing_exits_2(env, monkeypatch, capsys):
    real = builtins.__import__

    def no_yaml(name, *a, **kw):
        if name == "yaml":
            raise ImportError(name)
        return real(name, *a, **kw)

    monkeypatch.setattr(builtins, "__import__", no_yaml)
    assert run(MANIFESTS, ["--env", "prod"], env, FakeOpener(), monkeypatch) == 2
    assert "pip install pyyaml" in capsys.readouterr().err


# ── Request, charts, verdicts ────────────────────────────────────


def test_request_body_and_allow(env, monkeypatch, capsys):
    op = FakeOpener(answer())
    argv = ["--env", "prod", "--chart", "oci://ghcr.io/org/charts", "app", "1.4.2",
            "--chart", "https://charts.example", "db", "15.0.1", DIGEST]
    assert run(MANIFESTS, argv, env, op, monkeypatch) == 0
    assert op.requests[0].full_url == "https://kp.example/api/v1/gate/check/"
    body = op.body
    assert set(body) == {"env", "images", "charts"} and body["env"] == "prod"
    assert len(body["images"]) == 7
    assert body["charts"] == [
        {"repo": "oci://ghcr.io/org/charts", "name": "app", "version": "1.4.2", "digest": ""},
        {"repo": "https://charts.example", "name": "db", "version": "15.0.1", "digest": DIGEST},
    ]
    out = capsys.readouterr().out
    assert "KubePosture check `prod`: **ALLOW** (enforce mode): 7 image(s), 2 chart(s), 0 blocked" in out
    assert "| kind | ref |" in out
    assert "**ALLOW**" in open(env["GITHUB_STEP_SUMMARY"]).read()


def test_block_exits_1(env, monkeypatch, capsys):
    items = [{"kind": "image", "ref": "nginx", "state": "unpinned", "until": None, "verdict": "block",
              "blocking": [], "not_allowed": False, "reasons": ["no digest", "no tag"]},
             {"kind": "image", "ref": "busybox:1.36", "state": "released", "verdict": "allow"}, "junk"]
    op = FakeOpener(answer("block", items=items, markdown=""))
    assert run(MANIFESTS, ["--env", "prod"], env, op, monkeypatch) == 1
    out = capsys.readouterr().out
    assert "**BLOCK**" in out and "1 blocked" in out
    assert "| image | nginx | unpinned | block | no digest; no tag |" in out


def test_charts_only_from_file(env, tmp_path):
    empty = tmp_path / "empty.yaml"
    empty.write_text("")
    op = FakeOpener(answer())
    assert ck.main(["--env", "stg", "-f", str(empty), "--chart", "r", "n", "1"], env=env, opener=op) == 0
    assert op.body == {"env": "stg", "images": [], "charts": [{"repo": "r", "name": "n", "version": "1",
                                                                "digest": ""}]}


def test_missing_file_exits_2(env, tmp_path, capsys):
    assert ck.main(["--env", "prod", "-f", str(tmp_path / "nope")], env=env, opener=FakeOpener()) == 2
    assert "input" in capsys.readouterr().err


@pytest.mark.parametrize("stdin", ["", "kind: Service\nspec: {}\n"])
def test_nothing_to_check_exits_2(env, monkeypatch, capsys, stdin):
    op = FakeOpener()
    assert run(stdin, ["--env", "prod", "--fail-open"], env, op, monkeypatch) == 2
    assert "nothing to check" in capsys.readouterr().err and op.requests == []


@pytest.mark.parametrize("chart", [["r", "n"], ["r", "n", "1", "d", "x"], ["r", " ", "1"]])
def test_bad_chart_exits_2(env, monkeypatch, chart):
    assert run(MANIFESTS, ["--env", "prod", "--chart", *chart], env, FakeOpener(), monkeypatch) == 2


def test_blank_env_exits_2(env, monkeypatch):
    assert run(MANIFESTS, ["--env", " "], env, FakeOpener(), monkeypatch) == 2


def test_no_verdict_exits_2(env, monkeypatch):
    assert run(MANIFESTS, ["--env", "prod"], env, FakeOpener({"items": []}), monkeypatch) == 2


@pytest.mark.parametrize("failure", [http_error(503), http_error(500), TimeoutError()])
def test_unreachable_exits_2_or_fail_open(env, monkeypatch, capsys, failure):
    monkeypatch.setattr(kc, "RETRY_DELAY", 0)
    op = FakeOpener(failure, failure)
    assert run(MANIFESTS, ["--env", "prod"], env, op, monkeypatch) == 2
    op = FakeOpener(failure, failure)
    assert run(MANIFESTS, ["--env", "prod", "--fail-open"], env, op, monkeypatch) == 0
    assert "--fail-open" in capsys.readouterr().err


def test_unauthorized_does_not_fail_open(env, monkeypatch):
    op = FakeOpener(http_error(401, {"detail": "Token not accepted"}))
    assert run(MANIFESTS, ["--env", "prod", "--fail-open"], env, op, monkeypatch) == 2


def test_sleep_is_injectable(env, monkeypatch):
    op, slept = FakeOpener(http_error(502), answer()), []
    monkeypatch.setattr("sys.stdin", io.StringIO(MANIFESTS))
    assert ck.main(["--env", "prod"], env=env, opener=op, sleep=slept.append) == 0
    assert slept == [kc.RETRY_DELAY]

"""The policy repository's files (core.policy_file) and `manage.py check_policy`.

No test here may touch the database (none is marked django_db, so pytest-django refuses any query):
the policy repository's CI runs check_policy with none."""
from __future__ import annotations

import re
import textwrap
from datetime import date, timedelta
from io import StringIO
from pathlib import Path

import pytest
import yaml
from django.core.management import call_command
from django.core.management.base import CommandError

from core import policy_file as pf
from core.management.commands.check_policy import _annotation

TEMPLATE = Path(__file__).resolve().parents[2] / "deploy" / "supply-chain-policy"
TODAY = date(2027, 1, 10)

COMPONENT = """\
purpose: TLS certificates
owner: platform
charts: [https://charts.jetstack.io/cert-manager]
images: [quay.io/jetstack/cert-manager-*]
"""


def decision(**over) -> dict:
    d = {"id": "CVE-2026-0001", "package": "pkg:golang/example.com/lib", "status": "accepted",
         "band": "out_of_band", "expires": "2027-01-20", "reason": "not reachable: no outbound TLS here",
         "owner": "security"}
    d.update(over)
    return {k: v for k, v in d.items() if v is not None}


def write(root: Path, files: dict) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if not isinstance(body, str):
            body = yaml.safe_dump(body, sort_keys=False)
        path.write_text(textwrap.dedent(body), encoding="utf-8")
    return root


def component(**over) -> dict:
    doc = yaml.safe_load(COMPONENT)
    doc.update(over)
    return {k: v for k, v in doc.items() if v is not None}


def problems(root: Path) -> list[str]:
    with pytest.raises(pf.PolicyFileError) as exc:
        pf.load_tree(root)
    return exc.value.problems


def one_problem(root: Path, pattern: str) -> None:
    found = problems(root)
    assert any(re.search(pattern, p) for p in found), found


# ── The template ─────────────────────────────────────────────────


def test_template_passes_its_own_check():
    tree = pf.load_tree(TEMPLATE)
    assert tree.policy.mode == "learning"
    assert tree.components == ()
    assert tree.policy.max_days == {"immediate": 14, "out_of_band": 30, "scheduled": 90, "defer": 180}
    assert tree.policy.approvals == {"immediate": 2, "out_of_band": 1, "scheduled": 1, "defer": 1}
    assert pf.check(tree, today=TODAY, approvals=0).ok


def test_template_workflow_runs_check_policy():
    wf = yaml.safe_load((TEMPLATE / ".github" / "workflows" / "check.yml").read_text())
    assert set(wf[True]) == {"pull_request", "pull_request_review", "push", "workflow_dispatch"}  # `on` is True in YAML 1.1
    assert wf["permissions"] == {"contents": "read", "pull-requests": "read"}
    assert re.fullmatch(r"ghcr\.io/maninweb3/kubeposture:\d+\.\d+\.\d+", wf["env"]["KUBEPOSTURE_IMAGE"])
    steps = wf["jobs"]["policy"]["steps"]
    run = next(s["run"] for s in steps if s.get("name") == "check_policy")
    assert "manage.py check_policy" in run and "--base /policy/base" in run and '--approvals "$APPROVALS"' in run
    assert "--network none" in run
    assert all(s.get("with", {}).get("persist-credentials") is False for s in steps if "uses" in s)


def test_template_codeowners_and_readme():
    assert (TEMPLATE / "CODEOWNERS").read_text().strip().splitlines()[-1].startswith("* @")
    assert "check_policy" in (TEMPLATE / "README.md").read_text()


# ── Reading ──────────────────────────────────────────────────────


def test_empty_directory_is_learning_with_defaults(tmp_path):
    tree = pf.load_tree(tmp_path)
    p = tree.policy
    assert (p.mode, p.gate, p.onboarding_max_days, p.default_profile) == ("learning", {}, 30, "third-party")
    assert (p.max_days, p.approvals) == (pf.DEFAULTS["decisions"]["max_days"], pf.DEFAULTS["decisions"]["approvals"])
    assert p.profiles == {
        "third-party": pf.Profile("third-party", 3, (), True, {}),
        "internal": pf.Profile("internal", 0, (), True, {}),
    }
    assert tree.decisions() == []


def test_not_a_directory(tmp_path):
    assert problems(tmp_path / "missing") == [f"{tmp_path / 'missing'}: not a directory"]


@pytest.mark.parametrize("name,right", [("policy.yml", "policy.yaml"), ("global.yml", "global.yaml")])
def test_yml_names_refused(tmp_path, name, right):
    write(tmp_path, {name: "{}"})
    one_problem(tmp_path, f"{name}: name it {right}")


@pytest.mark.parametrize("body,pattern", [
    ("gate: [", "not valid YAML"),
    ("- a\n- b\n", "a mapping at the top"),
    ("gate: {mode: learning}\ngate: {mode: enforce}\n", "key 'gate' written twice"),
])
def test_bad_yaml(tmp_path, body, pattern):
    write(tmp_path, {"policy.yaml": body})
    one_problem(tmp_path, f"policy.yaml: .*{pattern}")


def test_empty_file_is_an_empty_mapping(tmp_path):
    write(tmp_path, {"policy.yaml": "", "global.yaml": "# nothing yet\n"})
    assert pf.load_tree(tmp_path).policy.mode == "learning"


def test_file_too_large(tmp_path, monkeypatch):
    monkeypatch.setattr(pf, "MAX_FILE_BYTES", 10)
    write(tmp_path, {"policy.yaml": "gate: {mode: learning}\n"})
    one_problem(tmp_path, "policy.yaml: larger than")


def test_not_utf8(tmp_path):
    (tmp_path / "policy.yaml").write_bytes(b"gate: \xff\xfe\n")
    one_problem(tmp_path, "policy.yaml: not valid YAML")


# ── policy.yaml ──────────────────────────────────────────────────


def test_policy_overrides_and_limits(tmp_path):
    write(tmp_path, {"policy.yaml": {
        "gate": {"mode": "enforce", "block_bands": ["immediate"], "oob_min_severity": "high", "ratchet": False},
        "onboarding": {"max_days": 14},
        "decisions": {"max_days": {"immediate": 7, "not_affected": 60}, "approvals": {"out_of_band": 2}},
    }})
    p = pf.load_tree(tmp_path).policy
    assert p.mode == "enforce"
    assert p.gate == {"block_bands": ["immediate"], "oob_min_severity": "high", "ratchet": False}
    assert p.onboarding_max_days == 14
    assert p.max_days == {"immediate": 7, "out_of_band": 30, "scheduled": 90, "defer": 180, "not_affected": 60}
    assert p.approvals["out_of_band"] == 2 and p.approvals["immediate"] == 2


def test_policy_empty_severity_is_an_override(tmp_path):
    write(tmp_path, {"policy.yaml": {"gate": {"oob_min_severity": ""}}})
    assert pf.load_tree(tmp_path).policy.gate == {"oob_min_severity": ""}


@pytest.mark.parametrize("doc,pattern", [
    ({"gates": {}}, r"policy.yaml: unknown keys \['gates'\]"),
    ({"gate": []}, "gate: a mapping"),
    ({"gate": {"mode": "learning", "target": "prod"}}, r"gate: unknown keys \['target'\]"),
    ({"gate": {"mode": "shadow"}}, "gate.mode: one of"),
    ({"gate": {"block_bands": ["urgent"]}}, "gate.block_bands: a list of"),
    ({"gate": {"block_bands": "immediate"}}, "gate.block_bands: a list of"),
    ({"gate": {"oob_min_severity": "info"}}, "gate.oob_min_severity: one of"),
    ({"gate": {"ratchet": "yes"}}, "gate.ratchet: true or false"),
    ({"onboarding": 30}, "onboarding: a mapping"),
    ({"onboarding": {"days": 30}}, r"onboarding: unknown keys \['days'\]"),
    ({"onboarding": {"max_days": 0}}, "onboarding.max_days: 1 to 365"),
    ({"onboarding": {"max_days": 400}}, "onboarding.max_days: 1 to 365"),
    ({"onboarding": {"max_days": True}}, "onboarding.max_days: 1 to 365"),
    ({"decisions": []}, "decisions: a mapping"),
    ({"decisions": {"roles": []}}, r"decisions: unknown keys \['roles'\]"),
    ({"decisions": {"max_days": []}}, "decisions.max_days: a mapping"),
    ({"decisions": {"max_days": {"urgent": 7}}}, "decisions.max_days.urgent: not one of"),
    ({"decisions": {"max_days": {"immediate": "7"}}}, "decisions.max_days.immediate: 1 to 365"),
    ({"decisions": {"approvals": {"immediate": 6}}}, "decisions.approvals.immediate: 1 to 5"),
    ({"decisions": {"approvals": {"not_affected": 1}}}, "decisions.approvals.not_affected: not one of"),
])
def test_policy_refused(tmp_path, doc, pattern):
    write(tmp_path, {"policy.yaml": doc})
    one_problem(tmp_path, pattern)


# ── Components ───────────────────────────────────────────────────


def test_component_read(tmp_path):
    write(tmp_path, {"components/cert-manager.yaml": component(
        onboarding_until="2027-01-31", decisions=[decision(images=["b/x", "a/y", "b/x"])])})
    (c,) = pf.load_tree(tmp_path).components
    assert (c.name, c.path, c.purpose, c.owner) == ("cert-manager", "components/cert-manager.yaml",
                                                     "TLS certificates", "platform")
    assert c.charts == ("https://charts.jetstack.io/cert-manager",)
    assert c.images == ("quay.io/jetstack/cert-manager-*",)
    assert c.onboarding_until == date(2027, 1, 31)
    (d,) = c.decisions
    assert d.images == ("a/y", "b/x") and d.expires == date(2027, 1, 20) and d.where == "components/cert-manager.yaml: decisions[0]"


@pytest.mark.parametrize("chart", [
    "https://charts.jetstack.io/cert-manager", "http://charts.example.com/app", "oci://ghcr.io/org/charts/app",
    "ghcr.io/org/charts/app", "registry.example.com:5000/charts/app", "https://charts.example.com/*", "TODO",
])
def test_chart_forms_accepted(tmp_path, chart):
    write(tmp_path, {"components/a.yaml": component(charts=[chart])})
    assert pf.load_tree(tmp_path).components[0].charts == (chart,)


@pytest.mark.parametrize("chart,pattern", [
    ("ftp://example.com/x", "https://, http:// or oci://"),
    ("charts/app", "a registry path"),
    ("https://charts.example.com", r"<repository URL>/<chart>"),
    ("https://charts.example.com/", r"<repository URL>/<chart>"),
    ("ghcr.io/org charts", "no spaces"),
    ("", "no spaces"),
    (7, "no spaces"),
])
def test_chart_forms_refused(tmp_path, chart, pattern):
    write(tmp_path, {"components/a.yaml": component(charts=[chart])})
    one_problem(tmp_path, rf"components/a.yaml: charts\[0\]: .*{pattern}")


@pytest.mark.parametrize("image", ["quay.io/jetstack/cert-manager-*", "docker.io/library/redis",
                                   "registry.example.com:5000/app", "timberio/vector", "TODO"])
def test_image_forms_accepted(tmp_path, image):
    write(tmp_path, {"components/a.yaml": component(images=[image])})
    assert pf.load_tree(tmp_path).components[0].images == (image,)


@pytest.mark.parametrize("image,pattern", [
    ("docker.io/library/redis:7", "without tag or digest"),
    ("docker.io/library/redis@sha256:abc", "without tag or digest"),
    ("redis:7", "without tag or digest"),
    ("a b", "no spaces"),
    (None, "no spaces"),
])
def test_image_forms_refused(tmp_path, image, pattern):
    write(tmp_path, {"components/a.yaml": {"purpose": "x", "owner": "y", "images": [image]}})
    one_problem(tmp_path, rf"components/a.yaml: images\[0\]: .*{pattern}")


@pytest.mark.parametrize("doc,pattern", [
    (component(flavour="internal"), r"unknown keys \['flavour'\]"),
    (component(purpose=None), "purpose: required"),
    (component(owner=""), "owner: required"),
    (component(purpose=["x"]), "purpose: a string"),
    (component(charts=None, images=None), "list at least one of charts and images"),
    (component(charts=[], images=[]), "list at least one of charts and images"),
    (component(charts="https://x.io/a"), "charts: a list"),
    (component(images=["a/b", "a/b"]), r"images\[1\]: 'a/b' listed twice"),
    (component(charts=["https://x.io/a", "https://x.io/a"]), r"charts\[1\]: .* listed twice"),
    (component(onboarding_until="soon"), "onboarding_until: YYYY-MM-DD"),
    (component(decisions={"id": "x"}), "decisions: a list"),
])
def test_component_refused(tmp_path, doc, pattern):
    write(tmp_path, {"components/a.yaml": doc})
    one_problem(tmp_path, f"components/a.yaml: .*{pattern}")


@pytest.mark.parametrize("name,pattern", [
    ("Cert-Manager.yaml", "a component name is lowercase"),
    ("a.yml", "only <component>.yaml files"),
    ("notes.md", "only <component>.yaml files"),
])
def test_component_file_names(tmp_path, name, pattern):
    write(tmp_path, {f"components/{name}": COMPONENT})
    one_problem(tmp_path, f"components/{name}: {pattern}")


def test_component_subdirectory_refused_and_gitkeep_skipped(tmp_path):
    write(tmp_path, {"components/.gitkeep": "", "components/sub/a.yaml": COMPONENT})
    assert problems(tmp_path) == ["components/sub: only <component>.yaml files belong here"]


def test_components_must_be_a_directory(tmp_path):
    write(tmp_path, {"components": "x"})
    assert problems(tmp_path) == ["components: a directory"]


def test_too_many_component_files(tmp_path, monkeypatch):
    monkeypatch.setattr(pf, "MAX_FILES", 1)
    write(tmp_path, {"components/a.yaml": COMPONENT, "components/b.yaml": COMPONENT})
    assert problems(tmp_path) == ["components/: more than 1 files"]


def test_a_source_in_two_components(tmp_path):
    write(tmp_path, {"components/a.yaml": COMPONENT, "components/b.yaml": component(images=["other/*"])})
    one_problem(tmp_path, r"components/b.yaml: charts: 'https://charts.jetstack.io/cert-manager' is also listed by components/a.yaml")


def test_todo_sources_may_repeat(tmp_path):
    write(tmp_path, {"components/a.yaml": component(charts=["TODO"]), "components/b.yaml": component(charts=["TODO"], images=["b/*"])})
    assert len(pf.load_tree(tmp_path).components) == 2


# ── Decisions ────────────────────────────────────────────────────


@pytest.mark.parametrize("package,read", [
    ("pkg:golang/example.com/lib", "pkg:golang/example.com/lib"),
    ("pkg:npm/@types/node", "pkg:npm/@types/node"),
    ("pkg:npm/%40types/node", "pkg:npm/@types/node"),
    ("pkg:deb/debian/openssl", "pkg:deb/debian/openssl"),
    ("pkg:maven/org.apache.logging.log4j/log4j-core", "pkg:maven/org.apache.logging.log4j/log4j-core"),
])
def test_package_forms_accepted(tmp_path, package, read):
    write(tmp_path, {"global.yaml": {"decisions": [decision(package=package)]}})
    assert pf.load_tree(tmp_path).global_decisions[0].package == read


@pytest.mark.parametrize("package,pattern", [
    ("pkg:golang/example.com/lib@v1.2.3", "without @version"),
    ("pkg:npm/%40types/node%4020.0.0", "without @version"),
    ("pkg:deb/debian/openssl?distro=debian-12", "without qualifiers or subpath"),
    ("pkg:golang/example.com/lib#sub", "without qualifiers or subpath"),
    ("golang/example.com/lib", "a purl, pkg:<type>/<name>"),
    ("pkg:golang", "a purl, pkg:<type>/<name>"),
    ("", "required, a purl"),
    (None, "required, a purl"),
])
def test_package_forms_refused(tmp_path, package, pattern):
    write(tmp_path, {"global.yaml": {"decisions": [decision(package=package)]}})
    one_problem(tmp_path, rf"global.yaml: decisions\[0\].package: .*{re.escape(pattern)}")


def test_purl_is_read_as_package(tmp_path):
    d = decision(package=None, purl="pkg:golang/example.com/lib")
    write(tmp_path, {"global.yaml": {"decisions": [d, decision(id="CVE-2026-0002", purl="pkg:golang/example.com/lib")]}})
    assert [x.package for x in pf.load_tree(tmp_path).global_decisions] == ["pkg:golang/example.com/lib"] * 2


def test_package_and_purl_differ(tmp_path):
    write(tmp_path, {"global.yaml": {"decisions": [decision(purl="pkg:golang/other")]}})
    one_problem(tmp_path, "package and purl differ")


@pytest.mark.parametrize("over,pattern", [
    ({"aliases": ["GHSA-x"]}, r"unknown keys \['aliases'\]"),
    ({"id": None}, r"\.id: required"),
    ({"id": "CVE 2026 1"}, r"\.id: .*an advisory ID"),
    ({"id": 2026}, r"\.id: a string"),
    ({"images": ["TODO"]}, r"images\[0\]: name the repositories"),
    ({"images": ["redis:7"]}, r"images\[0\]: .*without tag"),
    ({"images": "redis"}, r"\.images: a list"),
    ({"status": "upgrade"}, r"\.status: one of"),
    ({"band": None}, r"\.band: one of"),
    ({"expires": None}, r"\.expires: required"),
    ({"expires": "15/01/2027"}, r"\.expires: YYYY-MM-DD"),
    ({"reason": None}, r"\.reason: required"),
    ({"owner": None}, r"\.owner: required"),
    ({"status": "not_affected"}, r"\.justification: required with not_affected"),
    ({"status": "not_affected", "justification": "component_not_present"}, r"\.evidence: required with not_affected"),
    ({"status": "not_affected", "justification": "trust me", "evidence": "x"}, r"\.justification: one of"),
    ({"justification": "component_not_present"}, "justification and evidence go with not_affected only"),
    ({"evidence": "https://example.com/run/1"}, "justification and evidence go with not_affected only"),
])
def test_decision_refused(tmp_path, over, pattern):
    write(tmp_path, {"components/a.yaml": component(decisions=[decision(**over)])})
    one_problem(tmp_path, rf"components/a.yaml: decisions\[0\].*{pattern}")


def test_decision_not_a_mapping(tmp_path):
    write(tmp_path, {"global.yaml": {"decisions": ["CVE-2026-0001"]}})
    assert problems(tmp_path) == ["global.yaml: decisions[0]: a mapping"]


def test_not_affected_read(tmp_path):
    d = decision(status="not_affected", justification="vulnerable_code_not_in_execute_path",
                 evidence="govulncheck: no call path", ticket="SEC-1", expires=date(2027, 2, 1))
    write(tmp_path, {"global.yaml": {"decisions": [d]}})
    (x,) = pf.load_tree(tmp_path).global_decisions
    assert (x.status, x.justification, x.evidence, x.ticket, x.expires) == (
        "not_affected", "vulnerable_code_not_in_execute_path", "govulncheck: no call path", "SEC-1", date(2027, 2, 1))


def test_global_unknown_key(tmp_path):
    write(tmp_path, {"global.yaml": {"decisions": [], "images": []}})
    one_problem(tmp_path, r"global.yaml: unknown keys \['images'\]")


def test_the_same_decision_twice(tmp_path):
    write(tmp_path, {
        "global.yaml": {"decisions": [decision(images=["a/x", "b/y"])]},
        "components/a.yaml": component(decisions=[decision(images=["b/y", "a/x"], expires="2027-01-15")]),
    })
    assert problems(tmp_path) == [
        "components/a.yaml: decisions[0]: the same finding, package and images as global.yaml: decisions[0]"]


def test_same_finding_other_images_is_another_decision(tmp_path):
    write(tmp_path, {"global.yaml": {"decisions": [decision(), decision(images=["a/x"])]}})
    assert len(pf.load_tree(tmp_path).decisions()) == 2


def test_every_problem_is_listed(tmp_path):
    write(tmp_path, {"policy.yaml": {"gate": {"mode": "x"}},
                     "components/a.yaml": component(owner=None, decisions=[decision(band="x")])})
    assert len(problems(tmp_path)) == 3


# ── Rules (check) ────────────────────────────────────────────────


def load(tmp_path, files) -> pf.PolicyTree:
    return pf.load_tree(write(tmp_path, files))


def test_todo_passes_in_learning(tmp_path):
    tree = load(tmp_path, {"components/a.yaml": {
        "purpose": "TODO", "owner": "TODO", "charts": ["TODO"], "images": ["learned/*"],
        "decisions": [decision(reason="TODO", owner="TODO")]}})
    report = pf.check(tree, today=TODAY)
    assert report.ok and report.warnings == []


def test_todo_fails_in_enforce(tmp_path):
    tree = load(tmp_path, {
        "policy.yaml": {"gate": {"mode": "enforce"}},
        "components/a.yaml": {"purpose": "TODO", "owner": "TODO: who runs it", "charts": ["TODO"], "images": ["TODO"],
                              "decisions": [decision(reason="TODO", owner="TODO", status="not_affected",
                                                     justification="component_not_present", evidence="TODO")]}})
    errors = pf.check(tree, today=TODAY).errors
    where = "components/a.yaml"
    assert errors == [
        f"{where}: purpose: TODO: write it before gate.mode is enforce",
        f"{where}: owner: TODO: write it before gate.mode is enforce",
        f"{where}: charts[0]: TODO: write it before gate.mode is enforce",
        f"{where}: images[0]: TODO: write it before gate.mode is enforce",
        f"{where}: decisions[0].reason: TODO: write it before gate.mode is enforce",
        f"{where}: decisions[0].owner: TODO: write it before gate.mode is enforce",
        f"{where}: decisions[0].evidence: TODO: write it before gate.mode is enforce",
    ]


def test_todo_inside_a_word_is_not_todo(tmp_path):
    tree = load(tmp_path, {"policy.yaml": {"gate": {"mode": "enforce"}},
                           "components/a.yaml": component(purpose="TODOLIST renderer")})
    assert pf.check(tree, today=TODAY).ok


def test_reason_too_short(tmp_path):
    tree = load(tmp_path, {"global.yaml": {"decisions": [decision(reason="fine")]}})
    assert pf.check(tree, today=TODAY).errors == [
        "global.yaml: decisions[0].reason: at least 20 characters, in words a reviewer understands"]


@pytest.mark.parametrize("band,days", [("immediate", 14), ("out_of_band", 30), ("scheduled", 90), ("defer", 180)])
def test_expiry_per_band(tmp_path, band, days):
    at = load(tmp_path / "at", {"global.yaml": {"decisions": [decision(band=band, expires=TODAY + timedelta(days=days))]}})
    assert pf.check(at, today=TODAY).ok
    past = load(tmp_path / "past", {"global.yaml": {"decisions": [decision(band=band, expires=TODAY + timedelta(days=days + 1))]}})
    assert pf.check(past, today=TODAY).errors == [
        f"global.yaml: decisions[0].expires: at most {days} days ahead for accepted at {band} ({TODAY + timedelta(days=days)})"]


def test_not_affected_limit(tmp_path):
    na = {"status": "not_affected", "justification": "component_not_present", "evidence": "sbom shows it absent",
          "band": "defer", "expires": TODAY + timedelta(days=61)}
    tree = load(tmp_path / "a", {"policy.yaml": {"decisions": {"max_days": {"not_affected": 60}}},
                                 "global.yaml": {"decisions": [decision(**na)]}})
    assert "at most 60 days ahead for not_affected at defer" in pf.check(tree, today=TODAY).errors[0]
    no_cap = load(tmp_path / "b", {"global.yaml": {"decisions": [decision(**na)]}})
    assert pf.check(no_cap, today=TODAY).ok


def test_expired_is_a_warning(tmp_path):
    tree = load(tmp_path, {"global.yaml": {"decisions": [decision(expires="2027-01-09")]}})
    report = pf.check(tree, today=TODAY)
    assert report.ok and report.warnings == ["global.yaml: decisions[0]: expired 2027-01-09; renew it or remove it"]


def test_onboarding_until(tmp_path):
    ok = load(tmp_path / "ok", {"components/a.yaml": component(onboarding_until=TODAY + timedelta(days=30))})
    assert pf.check(ok, today=TODAY).ok
    far = load(tmp_path / "far", {"components/a.yaml": component(onboarding_until=TODAY + timedelta(days=31))})
    assert pf.check(far, today=TODAY).errors == [
        f"components/a.yaml: onboarding_until: at most 30 days ahead ({TODAY + timedelta(days=30)})"]
    over = load(tmp_path / "over", {"components/a.yaml": component(onboarding_until="2027-01-01")})
    report = pf.check(over, today=TODAY)
    assert report.ok and report.warnings == ["components/a.yaml: onboarding_until 2027-01-01 has passed; remove it"]


def test_onboarding_limit_from_policy(tmp_path):
    tree = load(tmp_path, {"policy.yaml": {"onboarding": {"max_days": 7}},
                           "components/a.yaml": component(onboarding_until=TODAY + timedelta(days=8))})
    assert "at most 7 days ahead" in pf.check(tree, today=TODAY).errors[0]


# ── Approvals and the base ───────────────────────────────────────


def test_approvals_not_checked_when_not_given(tmp_path):
    tree = load(tmp_path, {"global.yaml": {"decisions": [decision(band="immediate", expires="2027-01-12")]}})
    assert pf.check(tree, today=TODAY).ok


@pytest.mark.parametrize("band,given,ok", [
    ("immediate", 1, False), ("immediate", 2, True), ("out_of_band", 0, False), ("out_of_band", 1, True),
    ("scheduled", 1, True), ("defer", 0, False),
])
def test_approvals_per_band(tmp_path, band, given, ok):
    tree = load(tmp_path, {"global.yaml": {"decisions": [decision(band=band, expires="2027-01-12")]}})
    report = pf.check(tree, today=TODAY, approvals=given)
    assert report.ok is ok
    if not ok:
        need = pf.DEFAULTS["decisions"]["approvals"][band]
        assert report.errors == [f"global.yaml: decisions[0]: a decision at {band} needs {need} approvals, this change has {given}"]


def test_only_changed_decisions_need_approvals(tmp_path):
    kept = decision(band="immediate", expires="2027-01-12")
    base = load(tmp_path / "base", {"global.yaml": {"decisions": [kept, decision(id="CVE-2026-0009")]}})
    # Unchanged and moved: no approvals. Removed (CVE-2026-0009): none either.
    same = load(tmp_path / "same", {"global.yaml": {"decisions": [decision(id="CVE-2026-0003", band="scheduled",
                                                                           expires="2027-02-01"), kept]}})
    assert [d.id for d in pf.changed(same, base)] == ["CVE-2026-0003"]
    assert pf.check(same, today=TODAY, base=base, approvals=1).ok
    renewed = load(tmp_path / "renewed", {"global.yaml": {"decisions": [{**kept, "expires": "2027-01-20"}]}})
    assert pf.check(renewed, today=TODAY, base=base, approvals=1).errors == [
        "global.yaml: decisions[0]: a decision at immediate needs 2 approvals, this change has 1"]


def test_moved_to_another_file_is_a_change(tmp_path):
    base = load(tmp_path / "base", {"global.yaml": {"decisions": [decision()]}})
    head = load(tmp_path / "head", {"components/a.yaml": component(decisions=[decision()])})
    assert [d.path for d in pf.changed(head, base)] == ["components/a.yaml"]


def test_without_base_every_decision_is_changed(tmp_path):
    tree = load(tmp_path, {"global.yaml": {"decisions": [decision(), decision(id="CVE-2026-0002")]}})
    assert len(pf.changed(tree, None)) == 2


def test_limits_are_the_stricter_of_base_and_change(tmp_path):
    base = load(tmp_path / "base", {})
    loosened = load(tmp_path / "head", {
        "policy.yaml": {"onboarding": {"max_days": 90},
                        "decisions": {"max_days": {"immediate": 60, "not_affected": 30}, "approvals": {"immediate": 1}}},
        "global.yaml": {"decisions": [decision(band="immediate", expires=TODAY + timedelta(days=20))]},
        "components/a.yaml": component(onboarding_until=TODAY + timedelta(days=60)),
    })
    p = pf.limits(loosened, base)
    assert p.max_days["immediate"] == 14 and p.max_days["not_affected"] == 30
    assert p.approvals["immediate"] == 2 and p.onboarding_max_days == 30
    errors = pf.check(loosened, today=TODAY, base=base, approvals=1).errors
    assert len(errors) == 3, errors
    # Merged, the looser limits hold for the next change.
    assert pf.check(loosened, today=TODAY, base=loosened, approvals=1).ok


def test_limits_without_base_are_the_change(tmp_path):
    tree = load(tmp_path, {})
    assert pf.limits(tree) is tree.policy


# ── manage.py check_policy ───────────────────────────────────────


def run(*args) -> tuple[str, str]:
    out, err = StringIO(), StringIO()
    call_command("check_policy", *args, stdout=out, stderr=err)
    return out.getvalue(), err.getvalue()


def run_fails(*args) -> tuple[str, str, str]:
    out, err = StringIO(), StringIO()
    with pytest.raises(CommandError) as exc:
        call_command("check_policy", *args, stdout=out, stderr=err)
    return str(exc.value), out.getvalue(), err.getvalue()


def test_command_ok_on_template():
    out, _ = run(str(TEMPLATE), "--today", "2027-01-10")
    assert out.strip() == "ok: gate.mode learning, 0 component(s), 0 decision(s), 0 warning(s)"


def test_command_reports_problems_of_form(tmp_path):
    write(tmp_path, {"policy.yaml": {"gate": {"mode": "x"}}})
    msg, _, err = run_fails(str(tmp_path))
    assert msg == f"1 problem(s) in {tmp_path}"
    assert err.strip().startswith("error: policy.yaml: gate.mode: one of")


def test_command_reports_rule_problems_and_warnings(tmp_path):
    write(tmp_path, {"global.yaml": {"decisions": [decision(expires="2027-01-01"),
                                                   decision(id="CVE-2026-0002", band="immediate", expires="2027-01-12")]}})
    msg, out, err = run_fails(str(tmp_path), "--today", "2027-01-10", "--approvals", "1")
    assert msg == f"1 problem(s) in {tmp_path}"
    assert "warning: global.yaml: decisions[0]: expired 2027-01-01" in out
    assert "error: global.yaml: decisions[1]: a decision at immediate needs 2 approvals" in err


def test_command_with_base(tmp_path):
    write(tmp_path / "base", {"global.yaml": {"decisions": [decision(band="immediate", expires="2027-01-12")]}})
    write(tmp_path / "head", {"global.yaml": {"decisions": [decision(band="immediate", expires="2027-01-12")]}})
    out, _ = run(str(tmp_path / "head"), "--base", str(tmp_path / "base"), "--approvals", "0", "--today", "2027-01-10")
    assert out.startswith("ok:")


def test_command_broken_base_is_a_warning(tmp_path):
    write(tmp_path / "base", {"policy.yaml": "gate: ["})
    write(tmp_path / "head", {"policy.yaml": {"gate": {"mode": "learning"}}})
    out, _ = run(str(tmp_path / "head"), "--base", str(tmp_path / "base"), "--approvals", "0")
    assert f"warning: base {tmp_path / 'base'}: policy.yaml: not valid YAML" in out
    assert "ok: gate.mode learning" in out


def test_command_github_format(tmp_path):
    write(tmp_path, {"global.yaml": {"decisions": [decision(expires="2027-01-01", reason="short")]}})
    _, out, err = run_fails(str(tmp_path), "--today", "2027-01-10", "--format", "github")
    assert "::warning file=global.yaml::decisions[0]: expired 2027-01-01; renew it or remove it" in out
    assert "::error file=global.yaml::decisions[0].reason: at least 20 characters" in out
    assert err == ""


def test_command_refuses_negative_approvals(tmp_path):
    msg, _, _ = run_fails(str(tmp_path), "--approvals", "-1")
    assert msg == "--approvals: 0 or more"


@pytest.mark.parametrize("message,line", [
    ("components/a.yaml: owner: required", "::error file=components/a.yaml::owner: required"),
    ("/tmp/x: not a directory", "::error::/tmp/x: not a directory"),
    ("base /tmp/b: policy.yaml: x", "::error::base /tmp/b: policy.yaml: x"),
    ("policy.yaml: 100% sure\nsecond", "::error file=policy.yaml::100%25 sure%0Asecond"),
])
def test_annotation(message, line):
    assert _annotation("error", message) == line

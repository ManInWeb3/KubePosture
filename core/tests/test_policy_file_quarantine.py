"""policy_file: quarantine profiles, component profiles, release and hold entries. No database."""
from __future__ import annotations

from datetime import date

import pytest

from core import policy_file as pf
from core.tests.test_policy_file import COMPONENT, component, load, one_problem, problems, write

TODAY = date(2027, 1, 10)
D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64
WHY = "built by our CI from a reviewed tag of main"


def test_profiles_read(tmp_path):
    tree = load(tmp_path, {"policy.yaml": {
        "default_profile": "slow",
        "profiles": {"slow": {"cooldown_days": 7, "allowed_in": ["dev", "staging"], "require_digest": False},
                     "fast": {"cooldown_days": 0, "gate": {"block_bands": ["immediate"], "ratchet": False}}},
    }})
    p = tree.policy
    assert p.default_profile == "slow"
    assert p.profiles["slow"] == pf.Profile("slow", 7, ("dev", "staging"), False, {})
    assert p.profiles["fast"] == pf.Profile("fast", 0, (), True, {"block_bands": ["immediate"], "ratchet": False})


def test_limits_keep_profiles(tmp_path):
    base = load(tmp_path / "b", {})
    head = load(tmp_path / "h", {"policy.yaml": {"default_profile": "x", "profiles": {"x": {"cooldown_days": 1}}}})
    lim = pf.limits(head, base)
    assert lim.default_profile == "x" and set(lim.profiles) == {"x"}


@pytest.mark.parametrize("doc,pattern", [
    ({"profiles": []}, "profiles: a mapping"),
    ({"profiles": {}}, "profiles: a mapping"),
    ({"profiles": {"Third Party": {}}}, r"profiles.Third Party: a name is lowercase"),
    ({"profiles": {"a": 3}, "default_profile": "a"}, "profiles.a: a mapping"),
    ({"profiles": {"a": {"cooldown": 3}}, "default_profile": "a"}, r"profiles.a: unknown keys \['cooldown'\]"),
    ({"profiles": {"a": {"cooldown_days": 91}}, "default_profile": "a"}, "cooldown_days: 0 to 90"),
    ({"profiles": {"a": {"cooldown_days": -1}}, "default_profile": "a"}, "cooldown_days: 0 to 90"),
    ({"profiles": {"a": {"cooldown_days": True}}, "default_profile": "a"}, "cooldown_days: 0 to 90"),
    ({"profiles": {"a": {"allowed_in": ["qa"]}}, "default_profile": "a"}, "allowed_in: a list of"),
    ({"profiles": {"a": {"require_digest": "yes"}}, "default_profile": "a"}, "require_digest: true or false"),
    ({"profiles": {"a": {"gate": []}}, "default_profile": "a"}, r"profiles.a.gate: a mapping"),
    ({"profiles": {"a": {"gate": {"mode": "enforce"}}}, "default_profile": "a"}, r"profiles.a.gate: unknown keys \['mode'\]"),
    ({"profiles": {"a": {"gate": {"block_bands": ["x"]}}}, "default_profile": "a"}, r"profiles.a.gate.block_bands"),
    ({"default_profile": "none"}, "default_profile: one of profiles"),
    ({"default_profile": 3}, "default_profile: one of profiles"),
])
def test_profiles_refused(tmp_path, doc, pattern):
    write(tmp_path, {"policy.yaml": doc})
    one_problem(tmp_path, f"policy.yaml: .*{pattern}")


def test_component_profile_and_entries(tmp_path):
    tree = load(tmp_path, {"components/a.yaml": component(
        profile="internal",
        release=[{"digest": D1, "reason": WHY, "owner": "platform"}],
        hold=[{"digest": D2, "until": "2027-01-20", "reason": "upstream maintainer account compromised"}],
    )})
    (c,) = tree.components
    assert c.profile == "internal"
    assert c.releases == (pf.Entry("release", "components/a.yaml", 0, D1, WHY, "platform"),)
    (h,) = c.holds
    assert (h.digest, h.until, h.owner, h.where) == (D2, date(2027, 1, 20), "", "components/a.yaml: hold[0]")


@pytest.mark.parametrize("over,pattern", [
    ({"profile": "nope"}, r"profile: 'nope' is not one of"),
    ({"release": {"digest": D1}}, "release: a list"),
    ({"release": ["x"]}, r"release\[0\]: a mapping"),
    ({"release": [{"digest": "sha256:abc", "reason": WHY, "owner": "x"}]}, r"release\[0\].digest: sha256:"),
    ({"release": [{"digest": D1, "reason": WHY}]}, r"release\[0\].owner: required"),
    ({"release": [{"digest": D1, "reason": WHY, "owner": "x", "until": "2027-01-01"}]}, r"release\[0\]: unknown keys \['until'\]"),
    ({"hold": [{"digest": D1, "reason": WHY}]}, r"hold\[0\].until: required"),
    ({"hold": [{"reason": WHY, "until": "2027-01-01"}]}, r"hold\[0\].digest: required"),
])
def test_entries_refused(tmp_path, over, pattern):
    write(tmp_path, {"components/a.yaml": component(**over)})
    one_problem(tmp_path, f"components/a.yaml: {pattern}")


def test_a_digest_released_twice(tmp_path):
    e = {"digest": D1, "reason": WHY, "owner": "x"}
    write(tmp_path, {"components/a.yaml": component(release=[e]),
                     "components/b.yaml": component(charts=["https://x.io/b"], images=["b/*"], release=[e])})
    assert problems(tmp_path) == [f"components/b.yaml: release[0]: {D1} is also in components/a.yaml: release[0]"]


def test_release_and_hold_of_one_digest_may_coexist(tmp_path):
    tree = load(tmp_path, {"components/a.yaml": component(
        release=[{"digest": D1, "reason": WHY, "owner": "x"}],
        hold=[{"digest": D1, "until": "2027-02-01", "reason": WHY}])})
    assert pf.check(tree, today=TODAY).ok


def test_entry_rules(tmp_path):
    tree = load(tmp_path, {"policy.yaml": {"gate": {"mode": "enforce"}}, "components/a.yaml": component(
        release=[{"digest": D1, "reason": "TODO", "owner": "TODO"}],
        hold=[{"digest": D2, "until": "2027-01-01", "reason": "short"}])})
    report = pf.check(tree, today=TODAY)
    assert report.errors == [
        "components/a.yaml: release[0].reason: TODO: write it before gate.mode is enforce",
        "components/a.yaml: release[0].owner: TODO: write it before gate.mode is enforce",
        "components/a.yaml: hold[0].reason: at least 20 characters, in words a reviewer understands",
    ]
    assert report.warnings == ["components/a.yaml: hold[0]: ended 2027-01-01; remove it"]


def test_template_has_the_default_profiles():
    from core.tests.test_policy_file import TEMPLATE

    tree = pf.load_tree(TEMPLATE)
    assert set(tree.policy.profiles) == {"third-party", "internal"} and tree.policy.default_profile == "third-party"


def test_component_constant_still_reads(tmp_path):
    assert load(tmp_path, {"components/a.yaml": COMPONENT}).components[0].profile == ""

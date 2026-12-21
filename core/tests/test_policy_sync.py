"""sync_policy: the policy repository into the database (core.policy)."""
from __future__ import annotations

from datetime import timedelta

import pytest
import yaml
from django.core.management import call_command
from django.core.management.base import CommandError
from django.utils import timezone

from core import gates, policy
from core import policy_repo as pr
from core.cve import decisions
from core.models import AllowedSource, PolicyComponent, PolicyState, QuarantineEntry, UnitDecision

D1 = "sha256:" + "1" * 64
D2 = "sha256:" + "2" * 64
REASON = "not reachable: the controller makes no outbound TLS with it"


def _files(*, mode="learning", decisions_=None, comp=None, extra=None) -> dict[str, bytes]:
    soon = (timezone.localdate() + timedelta(days=10)).isoformat()
    c = {
        "purpose": "TLS certificates", "owner": "platform",
        "charts": ["https://charts.example.org/cert-manager"], "images": ["quay.io/example/cert-manager-*"],
        "decisions": decisions_ if decisions_ is not None else [{
            "id": "CVE-2026-0001", "package": "pkg:golang/example.com/lib", "status": "accepted",
            "band": "out_of_band", "expires": soon, "reason": REASON, "owner": "security",
        }],
        "release": [{"digest": D1, "reason": "built by our CI from a reviewed tag", "owner": "platform"}],
        "hold": [{"digest": D2, "until": soon, "reason": "upstream account compromised, waiting", "owner": "security"}],
        **(comp or {}),
    }
    out = {
        "policy.yaml": yaml.safe_dump({"gate": {"mode": mode, "block_bands": ["immediate"]}}).encode(),
        "components/cert-manager.yaml": yaml.safe_dump(c).encode(),
    }
    out.update(extra or {})
    return out


@pytest.fixture(autouse=True)
def _fresh(settings):
    settings.POLICY_REPO_URL = "https://github.com/example/supply-chain-policy"
    gates.reset()
    yield
    gates.reset()


@pytest.mark.django_db
def test_sync_writes_components_sources_entries_and_git_decisions():
    repo = pr.MemoryRepo(_files())
    out = policy.sync(repo)
    sha = repo.commits[-1].sha
    assert (out["sha"], out["mode"], out["components"], out["decisions"]) == (sha, "learning", 1, 1)
    state = policy.state()
    assert (state.sha, state.mode, state.gate, state.error, state.empty) == (sha, "learning", {"block_bands": ["immediate"]}, "", False)
    assert set(state.profiles) == {"third-party", "internal"} and state.default_profile == "third-party"
    comp = PolicyComponent.objects.get()
    assert (comp.name, comp.owner, comp.profile, comp.path) == ("cert-manager", "platform", "third-party",
                                                                "components/cert-manager.yaml")
    assert set(AllowedSource.objects.values_list("kind", "pattern")) == {
        ("chart", "https://charts.example.org/cert-manager"), ("image", "quay.io/example/cert-manager-*")}
    assert set(QuarantineEntry.objects.values_list("kind", "digest")) == {("release", D1), ("hold", D2)}
    d = UnitDecision.objects.get()
    assert (d.source, d.source_sha, d.status, d.band, d.decided_by) == ("git", sha, "accepted", "out_of_band", "security")
    assert d.unit_key == "CVE-2026-0001|example.com/lib" and d.purl == "pkg:golang/example.com/lib"
    assert d.images == ["quay.io/example/cert-manager-*"]       # the component's images, when the entry names none
    assert d.source_path == "components/cert-manager.yaml: decisions[0]"


@pytest.mark.django_db
def test_only_git_decisions_count_once_a_repository_is_configured(settings):
    other = UnitDecision.objects.create(unit_key="CVE-2026-0009|zlib", status="accepted", reason=REASON,
                                        expires=timezone.localdate() + timedelta(days=5), decided_by="x")
    assert decisions.in_force() == []          # configured, nothing synced yet: no decision counts
    policy.sync(pr.MemoryRepo(_files()))
    assert {d.source for d in decisions.in_force()} == {"git"}
    settings.POLICY_REPO_URL = ""
    # A synced checkout still counts as the policy without a repository URL.
    assert policy.git_only() and {d.source for d in decisions.in_force()} == {"git"}
    PolicyState.objects.all().delete()
    assert not policy.git_only() and other.pk in {d.pk for d in decisions.in_force()}


@pytest.mark.django_db
def test_a_removed_entry_is_gone_after_the_next_sync():
    repo = pr.MemoryRepo(_files())
    policy.sync(repo)
    repo.push({"components/cert-manager.yaml": yaml.safe_dump({
        "purpose": "TLS certificates", "owner": "platform", "images": ["quay.io/example/cert-manager-*"]}).encode()},
        "drop the decision and entries")
    out = policy.sync(repo)
    assert out["decisions"] == 0 and not UnitDecision.objects.exists() and not QuarantineEntry.objects.exists()
    assert list(AllowedSource.objects.values_list("kind", flat=True)) == ["image"]


@pytest.mark.django_db
def test_a_bad_repository_keeps_the_previous_state():
    repo = pr.MemoryRepo(_files())
    policy.sync(repo)
    good = policy.state().sha
    repo.push({"components/cert-manager.yaml": b"purpose: [unclosed"}, "broken")
    with pytest.raises(policy.SyncError, match="cert-manager.yaml"):
        policy.sync(repo)
    state = policy.state()
    assert state.sha == good and "cert-manager.yaml" in state.error and state.checked_at >= state.synced_at
    assert UnitDecision.objects.count() == 1 and PolicyComponent.objects.count() == 1


@pytest.mark.django_db
def test_todo_in_enforce_is_refused_by_the_sync_as_by_the_repositorys_check():
    repo = pr.MemoryRepo(_files(mode="enforce", comp={"owner": "TODO"}))
    with pytest.raises(policy.SyncError, match="TODO"):
        policy.sync(repo)
    assert policy.mode() == "learning" and not PolicyComponent.objects.exists()


@pytest.mark.django_db
def test_an_empty_repository_is_learning_with_nothing_listed():
    policy.sync(pr.MemoryRepo(_files(mode="enforce")))
    assert policy.mode() == "enforce"
    out = policy.sync(pr.MemoryRepo())
    assert out["empty"] and policy.mode() == "learning" and policy.state().empty
    assert not PolicyComponent.objects.exists() and not UnitDecision.objects.filter(source="git").exists()
    assert policy.current().learning and policy.current().profiles["third-party"]["cooldown_days"] == 3


@pytest.mark.django_db
def test_a_provider_error_keeps_the_state_and_says_why():
    class Down(pr.MemoryRepo):
        def read(self):
            raise pr.PolicyRepoError("GET /repos/x: HTTP 503")

    with pytest.raises(policy.SyncError, match="HTTP 503"):
        policy.sync(Down(_files()))
    assert "HTTP 503" in policy.state().error and policy.state().sha == ""


@pytest.mark.django_db
def test_a_component_decision_without_images_is_skipped_not_widened():
    out = policy.sync(pr.MemoryRepo(_files(comp={"images": ["TODO"]})))
    assert out["decisions"] == 0 and out["skipped"] and "lists no images" in out["skipped"][0]


@pytest.mark.django_db
def test_global_decisions_hold_for_every_image():
    soon = (timezone.localdate() + timedelta(days=5)).isoformat()
    g = yaml.safe_dump({"decisions": [{"id": "GHSA-aaaa-bbbb-cccc", "package": "pkg:npm/lodash", "status": "accepted",
                                       "band": "scheduled", "expires": soon, "reason": REASON, "owner": "security"}]})
    policy.sync(pr.MemoryRepo(_files(decisions_=[], extra={"global.yaml": g.encode()})))
    d = UnitDecision.objects.get()
    assert d.images == [] and d.source_path == "global.yaml: decisions[0]"


@pytest.mark.django_db
def test_a_git_decision_made_at_a_lower_band_does_not_cover_a_higher_one():
    policy.sync(pr.MemoryRepo(_files()))
    d = UnitDecision.objects.get()
    assert decisions.outranked(d, "immediate") and not decisions.outranked(d, "out_of_band")


@pytest.mark.django_db
def test_policy_gate_keys_override_the_charts_and_a_profile_overrides_both():
    policy.sync(pr.MemoryRepo(_files(extra={"policy.yaml": yaml.safe_dump({
        "gate": {"mode": "enforce", "block_bands": ["immediate", "out_of_band"], "ratchet": False},
        "profiles": {"third-party": {"cooldown_days": 3}, "internal": {"cooldown_days": 0, "gate": {"block_bands": ["immediate"]}}},
    }).encode()})))
    rules = policy.current()
    assert gates.mirror(rules.gate_overrides())["ratchet"] is False
    assert gates.mirror(rules.gate_overrides())["block_bands"] == ["immediate", "out_of_band"]
    internal = PolicyComponent(name="app", profile="internal")
    assert gates.mirror(rules.gate_overrides(internal))["block_bands"] == ["immediate"]
    assert not gates.blocks("out_of_band", "critical", gates.mirror(rules.gate_overrides(internal)))
    assert gates.mirror()["ratchet"] is True    # the chart's default


@pytest.mark.django_db
def test_rules_match_charts_and_images():
    policy.sync(pr.MemoryRepo(_files(comp={"charts": ["oci://ghcr.io/example/charts/cert-manager"]})))
    rules = policy.current()
    assert rules.allowed("chart", "ghcr.io/example/charts/cert-manager")          # Argo CD drops the scheme
    assert rules.allowed("chart", "oci://ghcr.io/example/charts/cert-manager/")
    assert not rules.allowed("chart", "oci://ghcr.io/example/charts/other")
    assert rules.allowed("image", "quay.io/example/cert-manager-controller")
    assert not rules.allowed("image", "docker.io/library/nginx")
    assert rules.profile(None)[0] == "third-party" and rules.profile(rules.components[0])[0] == "third-party"


@pytest.mark.django_db
def test_onboarding_until_its_date():
    today = timezone.localdate()
    rules = policy.Rules()
    assert rules.onboarding(PolicyComponent(onboarding_until=today), today)
    assert not rules.onboarding(PolicyComponent(onboarding_until=today - timedelta(days=1)), today)
    assert not rules.onboarding(None, today)


# ── The command ──────────────────────────────────────────────────


@pytest.mark.django_db
def test_command_not_configured(settings, capsys):
    settings.POLICY_REPO_URL = ""
    call_command("sync_policy")
    assert "nothing to sync" in capsys.readouterr().out


@pytest.mark.django_db
def test_command_syncs_the_configured_repository(monkeypatch, settings, capsys):
    settings.POLICY_REPO_CREDENTIALS_DIR = "/etc/kubeposture/policy-repo"     # pull mode
    repo = pr.MemoryRepo(_files(comp={"images": ["TODO"]}))
    monkeypatch.setattr(pr, "from_settings", lambda **kw: repo)
    call_command("sync_policy")
    out = capsys.readouterr().out
    assert f"synced {repo.commits[-1].sha[:12]}: mode learning, 1 component(s)" in out and "warning:" in out
    monkeypatch.setattr(pr, "from_settings", lambda **kw: pr.MemoryRepo())
    call_command("sync_policy")
    assert "is empty" in capsys.readouterr().out
    repo.push({"policy.yaml": b"gate: {mode: sometimes}"}, "bad")
    monkeypatch.setattr(pr, "from_settings", lambda **kw: repo)
    with pytest.raises(CommandError, match="gate.mode"):
        call_command("sync_policy")


@pytest.mark.django_db
def test_command_in_push_mode_pulls_nothing(settings, capsys):
    settings.POLICY_REPO_CREDENTIALS_DIR = ""
    call_command("sync_policy")
    assert "push mode" in capsys.readouterr().out and policy.state() is None


@pytest.mark.django_db
def test_command_applies_a_local_checkout(tmp_path, settings, capsys):
    settings.POLICY_REPO_URL = ""
    for name, data in _files().items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(data)
    call_command("sync_policy", "--dir", str(tmp_path))
    assert "synced local: mode learning" in capsys.readouterr().out and policy.state().sha == "local"
    (tmp_path / "policy.yaml").write_text("gate: {mode: enforce}\nonboarding: {max_days: 0}\n")
    with pytest.raises(CommandError, match="max_days"):
        call_command("sync_policy", "--dir", str(tmp_path))
    (tmp_path / "policy.yaml").write_text("gate: {mode: enforce}\n")
    (tmp_path / "components/cert-manager.yaml").write_text("purpose: TODO\nowner: TODO\n")
    with pytest.raises(CommandError, match="TODO"):
        call_command("sync_policy", "--dir", str(tmp_path))

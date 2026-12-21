"""The supply-chain policy in force: synced from the repository, read by the gate.

`sync()` reads the configured repository (core.policy_repo), checks it with the same
rules as the repository's own CI (core.policy_file), and replaces in one transaction
the decisions of source `git`, the components with their allowed sources and
quarantine entries, and the policy state. A repository that fails keeps the previous
state. No repository configured, or an empty one: learning mode, nothing listed.

`current()` is what one gate request reads, once. docs/supply-chain-policy.md.
"""
from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from datetime import date, datetime

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from core import policy_file as pf
from core.cve.repos import bare_purl, glob_match, package_from_purl, repo_matches
from core.cve.units import _canonical, alias_map, unit_key
from core.models import AllowedSource, PolicyComponent, PolicyState, QuarantineEntry, UnitDecision

LEARNING, ENFORCE = PolicyState.Mode.LEARNING.value, PolicyState.Mode.ENFORCE.value


class SyncError(RuntimeError):
    """The repository could not be applied; the previous state is kept."""


def configured() -> bool:
    return bool(getattr(settings, "POLICY_REPO_URL", ""))


def state() -> PolicyState | None:
    return PolicyState.objects.filter(pk=1).first()


def _state_row() -> PolicyState:
    row, _ = PolicyState.objects.get_or_create(pk=1)
    return row


# ── Applying a tree ──────────────────────────────────────────────


def _defaults() -> pf.Policy:
    return pf._policy({}, [])


def _profile_dict(p: pf.Profile) -> dict:
    return {"cooldown_days": p.cooldown_days, "allowed_in": list(p.allowed_in),
            "require_digest": p.require_digest, "gate": dict(p.gate)}


def _decision_rows(tree: pf.PolicyTree, sha: str) -> tuple[list[UnitDecision], list[str]]:
    """Each entry as a UnitDecision, unit keys built as an imported exceptions file's are."""
    entries: list[tuple[pf.Decision, tuple[str, ...]]] = [(d, d.images) for d in tree.global_decisions]
    skipped = []
    for c in tree.components:
        scope = tuple(i for i in c.images if i != "TODO")
        for d in c.decisions:
            images = d.images or scope
            if not images:
                # A decision of a component with no images would hold for every repository.
                skipped.append(f"{d.where}: skipped, its component lists no images")
                continue
            entries.append((d, images))
    groups = alias_map({d.id for d, _ in entries})
    rows = []
    for d, images in entries:
        group = set(groups.get(d.id, frozenset({d.id}))) | {d.id}
        vuln = _canonical(group)
        purl = bare_purl(d.package)
        rows.append(UnitDecision(
            unit_key=unit_key(vuln, package_from_purl(purl) or purl), status=d.status, expires=d.expires,
            reason=d.reason, images=sorted(set(images)), purl=purl, aliases=sorted(group - {vuln}),
            decided_by=d.owner, band=d.band, source=UnitDecision.Source.GIT, source_sha=sha,
            source_path=d.where[:256],
        ))
    return rows, skipped


def apply(tree: pf.PolicyTree, sha: str, *, now: datetime | None = None) -> dict:
    """Replace the synced state with `tree` at commit `sha`, in one transaction. → counts."""
    now = now or timezone.now()
    p = tree.policy
    decisions, skipped = _decision_rows(tree, sha)
    with transaction.atomic():
        UnitDecision.objects.filter(source=UnitDecision.Source.GIT).delete()
        UnitDecision.objects.bulk_create(decisions)
        PolicyComponent.objects.all().delete()
        sources, entries = [], []
        for c in tree.components:
            comp = PolicyComponent.objects.create(
                name=c.name, path=c.path, purpose=c.purpose[:512], owner=c.owner[:128],
                profile=c.profile or p.default_profile, onboarding_until=c.onboarding_until,
            )
            sources += [AllowedSource(component=comp, kind="chart", pattern=x) for x in c.charts if x != "TODO"]
            sources += [AllowedSource(component=comp, kind="image", pattern=x) for x in c.images if x != "TODO"]
            for e in (*c.releases, *c.holds):
                entries.append(QuarantineEntry(component=comp, kind=e.kind, digest=e.digest, until=e.until,
                                               reason=e.reason, owner=e.owner[:128], path=e.where[:256]))
        AllowedSource.objects.bulk_create(sources)
        QuarantineEntry.objects.bulk_create(entries)
        row = _state_row()
        row.sha, row.mode, row.gate = sha, p.mode, dict(p.gate)
        row.onboarding_max_days, row.max_days, row.approvals = p.onboarding_max_days, dict(p.max_days), dict(p.approvals)
        row.profiles = {name: _profile_dict(prof) for name, prof in p.profiles.items()}
        row.default_profile, row.empty = p.default_profile, False
        row.synced_at = row.checked_at = now
        row.error = ""
        row.save()
    return {"sha": sha, "mode": p.mode, "components": len(tree.components), "decisions": len(decisions),
            "sources": len(sources), "entries": len(entries), "skipped": skipped}


def apply_empty(*, now: datetime | None = None) -> dict:
    """An empty repository: learning, nothing listed, no decision from git."""
    now = now or timezone.now()
    defaults = _defaults()
    with transaction.atomic():
        UnitDecision.objects.filter(source=UnitDecision.Source.GIT).delete()
        PolicyComponent.objects.all().delete()
        row = _state_row()
        row.sha, row.mode, row.gate, row.empty = "", LEARNING, {}, True
        row.onboarding_max_days, row.max_days, row.approvals = (
            defaults.onboarding_max_days, dict(defaults.max_days), dict(defaults.approvals))
        row.profiles = {n: _profile_dict(prof) for n, prof in defaults.profiles.items()}
        row.default_profile = defaults.default_profile
        row.synced_at = row.checked_at = now
        row.error = ""
        row.save()
    return {"sha": "", "mode": LEARNING, "components": 0, "decisions": 0, "sources": 0, "entries": 0,
            "skipped": [], "empty": True}


def _failed(message: str, now: datetime) -> SyncError:
    row = _state_row()
    row.checked_at, row.error = now, message[:4000]
    row.save(update_fields=["checked_at", "error"])
    return SyncError(message)


def sync(repo=None, *, today: date | None = None, now: datetime | None = None) -> dict:
    """Read the repository and apply it. Raises SyncError (previous state kept)."""
    from core import policy_repo

    now = now or timezone.now()
    today = today or timezone.localdate()
    try:
        repo = repo or policy_repo.from_settings()
        if repo is None:
            raise policy_repo.PolicyRepoError("POLICY_REPO_URL is not set")
        if repo.is_empty():
            return apply_empty(now=now)
        snap = repo.read()
    except policy_repo.PolicyRepoError as exc:
        raise _failed(f"policy repository: {exc}", now) from None
    with tempfile.TemporaryDirectory(prefix="kp-policy-") as tmp:
        snap.write_to(tmp)
        try:
            tree = pf.load_tree(tmp)
        except pf.PolicyFileError as exc:
            raise _failed(f"{snap.sha[:12]}: " + "; ".join(exc.problems), now) from None
    report = pf.check(tree, today=today)
    if report.errors:
        raise _failed(f"{snap.sha[:12]}: " + "; ".join(report.errors), now)
    out = apply(tree, snap.sha, now=now)
    out["warnings"] = report.warnings
    return out


# ── Reading it (one gate request) ────────────────────────────────


def _chart_key(value: str) -> str:
    """oci://ghcr.io/org/charts/x and ghcr.io/org/charts/x are the same chart (Argo CD writes the second)."""
    value = (value or "").strip().rstrip("/")
    return value[len("oci://"):] if value.startswith("oci://") else value


def chart_matches(pattern: str, value: str) -> bool:
    return glob_match(_chart_key(pattern), _chart_key(value))


@dataclass
class Rules:
    """The policy as one request sees it. `listed`: a commit is synced (else everything is unlisted)."""

    mode: str = LEARNING
    sha: str = ""
    gate: dict = field(default_factory=dict)
    profiles: dict = field(default_factory=lambda: {n: _profile_dict(p) for n, p in _defaults().profiles.items()})
    default_profile: str = "third-party"
    onboarding_max_days: int = 30
    components: list = field(default_factory=list)          # PolicyComponent, sources prefetched
    entries: dict = field(default_factory=dict)             # digest -> [QuarantineEntry]

    @property
    def learning(self) -> bool:
        return self.mode != ENFORCE

    def component_for(self, kind: str, value: str):
        for c in self.components:
            for s in c.sources.all():
                if s.kind != kind:
                    continue
                if (chart_matches(s.pattern, value) if kind == "chart" else repo_matches([s.pattern], value)):
                    return c
        return None

    def allowed(self, kind: str, value: str) -> bool:
        return self.component_for(kind, value) is not None

    def profile(self, component=None) -> tuple[str, dict]:
        name = getattr(component, "profile", "") or self.default_profile
        prof = self.profiles.get(name) or self.profiles.get(self.default_profile) or {
            "cooldown_days": 0, "allowed_in": [], "require_digest": True, "gate": {}}
        return name, prof

    def onboarding(self, component, today: date) -> bool:
        return bool(component and component.onboarding_until and component.onboarding_until >= today)

    def gate_overrides(self, component=None) -> dict:
        """policy.yaml's gate keys, then the component's profile's."""
        return {**{k: v for k, v in self.gate.items() if k != "mode"}, **(self.profile(component)[1].get("gate") or {})}


def git_only() -> bool:
    """Decisions come from the policy repository only once one is configured or a checkout was synced."""
    if configured():
        return True
    row = state()
    return bool(row and row.sha)


def current() -> Rules:
    """No state synced: learning, nothing listed. A state row without a repository (a checkout
    applied with `sync_policy --dir`) counts as the policy."""
    row = state()
    if row is None:
        return Rules()
    comps = list(PolicyComponent.objects.prefetch_related("sources"))
    entries: dict = {}
    for e in QuarantineEntry.objects.select_related("component"):
        entries.setdefault(e.digest, []).append(e)
    rules = Rules(mode=row.mode or LEARNING, sha=row.sha, gate=dict(row.gate or {}),
                  default_profile=row.default_profile or "third-party",
                  onboarding_max_days=row.onboarding_max_days, components=comps, entries=entries)
    if row.profiles:
        rules.profiles = dict(row.profiles)
    return rules


def mode() -> str:
    row = state()
    return row.mode if row is not None and row.mode else LEARNING

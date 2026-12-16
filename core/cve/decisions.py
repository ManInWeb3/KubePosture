"""Decisions in force, matched to a finding anywhere (runtime or candidate).

A decision holds for its vulnerability (every alias), its package (by purl when
both sides have one, else by name; a finding with no package only by a decision
with none) and its repository globs (none: every repository). Scoped: the
newest approved decision per (unit, globs) is in force until it expires, so a
unit may hold several, and a renewal that still waits for its second approver
(an Immediate unit, `decisions.approvers.immediate: 2`) does not end the one
before it.

A decision made in KubePosture covers a finding up to the band it was made at:
once the finding scores higher (Out-of-band → Immediate), it needs a new
decision under that band's rules. Imported decisions carry no band and are not
limited this way.

Who decides: members of `decisions.roles` (core.gates), on every path (UI, API,
MCP). The approver must be another member than the one who decided.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta

from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils import timezone

from core import gates
from core.constants import PriorityBand
from core.cve.classify import Facts, classify, max_days
from core.cve.repos import package_from_purl, repo_matches
from core.cve.units import BAND_RANK
from core.models import UnitDecision


class DecisionError(ValueError):
    """A refused decision. `detail` is written for the person deciding and is what the API returns."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


@dataclass(frozen=True)
class Target:
    """What a decision is about: one unit, as seen in some images."""

    unit_key: str
    aliases: tuple[str, ...]
    purl: str
    images: tuple[str, ...]
    band: str
    kev: bool = False
    has_fixed_version: bool = False
    vuln_class: str = ""


def _ids(d: UnitDecision) -> set[str]:
    vuln = d.unit_key.partition("|")[0]
    return {vuln, *(d.aliases or [])}


def _scope(d: UnitDecision) -> tuple:
    return d.unit_key, tuple(sorted(d.images or []))


def in_force(today: date | None = None) -> list[UnitDecision]:
    """The newest approved decision per (unit, repository globs), unless it has expired."""
    today = today or timezone.localdate()
    latest: dict[tuple, UnitDecision] = {}
    for d in UnitDecision.objects.order_by("created_at", "id"):
        if d.approved:
            latest[_scope(d)] = d
    return [d for d in latest.values() if d.expires and d.expires >= today]


def pending(keys=None, today: date | None = None) -> list[UnitDecision]:
    """Decisions that wait for their second approver: the newest row of their (unit, globs), not expired."""
    today = today or timezone.localdate()
    qs = UnitDecision.objects.order_by("created_at", "id")
    if keys is not None:
        qs = qs.filter(unit_key__in=set(keys))
    latest: dict[tuple, UnitDecision] = {}
    for d in qs:
        latest[_scope(d)] = d
    return [d for d in latest.values() if not d.approved and d.expires and d.expires >= today]


def outranked(d: UnitDecision, band: str | None) -> bool:
    """A decision made in KubePosture at a lower band than the finding has now does not cover it."""
    return bool(band and d.band and d.source == UnitDecision.Source.KUBEPOSTURE
                and BAND_RANK.get(d.band, 0) < BAND_RANK.get(band, 0))


class Matcher:
    """Matches findings to the decisions in force, loaded once."""

    def __init__(self, decisions: list[UnitDecision] | None = None) -> None:
        self.decisions = sorted(decisions if decisions is not None else in_force(),
                                key=lambda d: d.created_at, reverse=True)
        self._by_id: dict[str, list[UnitDecision]] = {}
        for d in self.decisions:
            for i in _ids(d):
                self._by_id.setdefault(i.upper(), []).append(d)

    def lookup(self, ids, package: str, purl: str, repository: str,
               band: str | None = None) -> tuple[UnitDecision | None, UnitDecision | None]:
        """→ (the decision that covers the finding, a decision that would but for its lower band).
        `band`: the finding's band now; None skips that rule."""
        seen, stale = set(), None
        for i in ids:
            for d in self._by_id.get(i.upper(), []):
                if d.pk in seen:
                    continue
                seen.add(d.pk)
                if d.purl and purl:
                    same = d.purl == purl
                else:
                    names = {n for n in (d.unit_key.partition("|")[2], package_from_purl(d.purl)) if n}
                    same = package in names if names and package else not names and not package
                if not same or not repo_matches(d.images, repository):
                    continue
                if outranked(d, band):
                    stale = stale or d
                    continue
                return d, None
        return None, stale

    def match(self, ids, package: str, purl: str, repository: str, band: str | None = None) -> UnitDecision | None:
        return self.lookup(ids, package, purl, repository, band)[0]


def required_approvers(band: str) -> int:
    return int(gates.config()["decisions"]["approvers"].get(band, 1))


def can_decide(user) -> bool:
    if user is None or not user.is_authenticated or not user.is_active:
        return False
    if user.is_superuser:
        return True
    roles = gates.config()["decisions"]["roles"]
    return user.groups.filter(name__in=roles).exists()


def actor_name(user) -> str:
    """One spelling per person, whatever path they came by."""
    return (user.email or user.username or "").strip().lower()


def resolve_actor(who: str):
    """The KubePosture user a named actor is (the MCP server's CVE_ACTOR)."""
    who = (who or "").strip()
    users = get_user_model().objects
    user = (users.filter(username=who).first() or users.filter(email__iexact=who).first()) if who else None
    if user is None:
        raise DecisionError(f"{who or 'nobody'!r} is no KubePosture user: set CVE_ACTOR to your username or email")
    return user


def require_decider(user) -> str:
    if not can_decide(user):
        raise DecisionError("not a member of the gates configuration's decisions.roles")
    return actor_name(user)


def limit_days(status: str, target: Target) -> int:
    """The longest a decision may last: the class limit (core.cve.classify), capped by the band's
    (or not_affected's) `decisions.max_days`."""
    vuln_class = target.vuln_class or classify(Facts(
        band=target.band, kev=target.kev, has_fixed_version=target.has_fixed_version,
    )).vuln_class
    status_class = {"upgrade": "upgrade", "accepted": "accept", "not_affected": "not_affected"}[status]
    limit = max_days(status_class, target.band)
    if vuln_class == "fix_now":
        limit = min(limit, max_days("fix_now", target.band))
    cap = gates.config()["decisions"]["max_days"]
    key = "not_affected" if status == "not_affected" else target.band
    if key in cap:
        limit = min(limit, int(cap[key]))
    return limit


def check(targets: list[Target], status: str, expires: date, reason: str) -> None:
    if status not in UnitDecision.Status.values:
        raise DecisionError(f"status: one of {UnitDecision.Status.values}")
    if expires <= timezone.localdate():
        raise DecisionError("expires: a date after today")
    if len((reason or "").strip()) < 20:
        raise DecisionError("reason: at least 20 characters, in words a reviewer understands")
    if not targets or len(targets) > 200:
        raise DecisionError("units: 1 to 200")
    problems = []
    for t in targets:
        limit = limit_days(status, t)
        if expires > timezone.localdate() + timedelta(days=limit):
            problems.append(f"{t.unit_key}: expires past the {limit}-day limit ({t.band})")
        # A deployed unit carries its class: not_affected needs the evidence that makes it so.
        if status == UnitDecision.Status.NOT_AFFECTED and t.vuln_class and t.vuln_class != "not_affected":
            problems.append(f"{t.unit_key}: not_affected needs govulncheck or a person's evidence first "
                            f"(class is {t.vuln_class})")
    if problems:
        raise DecisionError("; ".join(problems))


def record(targets: list[Target], status: str, expires: date, reason: str, *, actor: str,
           source: str = UnitDecision.Source.KUBEPOSTURE, check_limits: bool = True) -> list[UnitDecision]:
    if check_limits:
        check(targets, status, expires, reason)
    out = []
    with transaction.atomic():
        for t in targets:
            out.append(UnitDecision.objects.create(
                unit_key=t.unit_key, status=status, expires=expires, reason=reason.strip(),
                images=sorted(set(t.images)), purl=t.purl, aliases=sorted(set(t.aliases)),
                vuln_class=t.vuln_class, decided_by=actor, band=t.band, source=source,
                needs_approval=source == UnitDecision.Source.KUBEPOSTURE and required_approvers(t.band) >= 2,
            ))
    return out


def decide(user, keys, status: str, expires, reason: str, *, release_id=None, dry_run: bool = False) -> dict:
    """The one way a person decides, from the UI, the API or the MCP server.

    `keys`: unit keys of a candidate release (`release_id`) or of deployed units.
    → {targets, made}; `made` is empty on a dry run. Raises DecisionError."""
    actor = require_decider(user)
    if not isinstance(keys, (list, tuple)) or not keys or not all(isinstance(k, str) for k in keys):
        raise DecisionError("units: a list of unit keys, at least one")
    if not isinstance(expires, date):
        try:
            expires = date.fromisoformat(str(expires or ""))
        except ValueError:
            raise DecisionError("expires: YYYY-MM-DD") from None
    if release_id:
        from core.cve.candidates import targets_from_release

        try:
            release_id = int(release_id)
        except (TypeError, ValueError):
            raise DecisionError("release_id: a candidate id") from None
        targets = targets_from_release(release_id, list(keys))
    else:
        from core.cve.assess import InputError, targets_from_units

        try:
            targets = targets_from_units(list(keys))
        except InputError as exc:
            raise DecisionError(str(exc)) from None
    check(targets, str(status or ""), expires, reason)
    made = [] if dry_run else record(targets, status, expires, reason, actor=actor, check_limits=False)
    return {"targets": targets, "made": made, "expires": expires}


def approve(decision: UnitDecision, user) -> UnitDecision:
    actor = require_decider(user)
    if not decision.needs_approval:
        raise DecisionError("this decision needs no approval")
    if actor == (decision.decided_by or "").strip().lower():
        raise DecisionError("the approver must be another person than the one who decided")
    # A request that expired, or that a newer one of its scope replaced, is not what anyone is asking for now.
    if not decision.approved and decision.pk not in {d.pk for d in pending([decision.unit_key])}:
        raise DecisionError("this request no longer waits for approval: it expired or a newer one replaced it")
    # Conditional, so two approvers at once cannot both be recorded.
    done = UnitDecision.objects.filter(pk=decision.pk, approved_at__isnull=True).update(
        approved_by=actor, approved_at=timezone.now())
    decision.refresh_from_db()
    if not done:
        raise DecisionError(f"already approved by {decision.approved_by}")
    return decision


def worst_band(bands) -> str:
    bands = [b for b in bands if b]
    return max(bands, key=lambda b: BAND_RANK.get(b, 0)) if bands else PriorityBand.DEFER.value

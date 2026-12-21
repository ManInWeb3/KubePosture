"""Quarantine: a new digest waits its profile's cooldown, counted from KubePosture's first sighting.

The ledger is `Artifact` (core.models.gate): filled by the gate's recorded requests and by
cluster imports, `first_seen` set once. The policy repository sets the cooldown per
profile and may `release` a digest early or `hold` it past its date; a hold wins over a
release, and ends by itself after its `until`. The cooldown applies in learning and
enforce alike: learning relaxes the CVE verdict and the sources only. docs/supply-chain-policy.md.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta

from django.db import transaction
from django.utils import timezone

from core.models import Artifact

RELEASED, QUARANTINED, HELD = "released", "quarantined", "held"


@dataclass(frozen=True)
class State:
    state: str
    until: datetime | None
    profile: str
    reason: str
    first_seen: datetime | None

    def public(self) -> dict:
        return {"state": self.state, "until": self.until.isoformat() if self.until else None,
                "profile": self.profile, "reason": self.reason,
                "first_seen": self.first_seen.isoformat() if self.first_seen else None}


def _end_of(day) -> datetime:
    return datetime.combine(day + timedelta(days=1), time.min, tzinfo=UTC)


def state_for(*, first_seen: datetime | None, digest: str, profile: tuple[str, dict], entries=(),
              now: datetime | None = None) -> State:
    """`first_seen` None: never seen, counted as seen now. `entries`: the QuarantineEntry rows of `digest`."""
    now = now or timezone.now()
    name, prof = profile
    seen = first_seen or now
    holds = [e for e in entries if e.kind == "hold" and e.until and _end_of(e.until) > now]
    if digest and holds:
        e = max(holds, key=lambda h: h.until)
        return State(HELD, _end_of(e.until), name, f"hold: {e.reason} ({e.path})", first_seen)
    release = next((e for e in entries if e.kind == "release"), None) if digest else None
    if release is not None:
        return State(RELEASED, None, name, f"release: {release.reason} ({release.path})", first_seen)
    due = seen + timedelta(days=int(prof.get("cooldown_days") or 0))
    if now >= due:
        return State(RELEASED, None, name, f"cooldown of {prof.get('cooldown_days') or 0} day(s) over", first_seen)
    return State(QUARANTINED, due, name, f"cooldown of {prof.get('cooldown_days')} day(s) from first sighting",
                 first_seen)


def first_seen(kind: str, repository: str, digest: str = "", version: str = "") -> datetime | None:
    qs = Artifact.objects.filter(kind=kind, repository=repository)
    qs = qs.filter(digest=digest) if digest else qs.filter(digest="", version=version)
    return qs.values_list("first_seen", flat=True).first()


def first_seen_many(kind: str, keys) -> dict[tuple[str, str], datetime]:
    """(repository, digest) → first_seen, in one query."""
    keys = {(r, d) for r, d in keys if d}
    if not keys:
        return {}
    rows = Artifact.objects.filter(kind=kind, digest__in={d for _, d in keys}).values_list(
        "repository", "digest", "first_seen")
    return {(r, d): f for r, d, f in rows if (r, d) in keys}


def sight(kind: str, repository: str, *, digest: str = "", version: str = "", via: str, where: str = "",
          now: datetime | None = None) -> Artifact:
    """Record a sighting. The first one sets `first_seen`; later ones move only `last_seen` and `version`.
    A classic chart (no digest) is keyed by version."""
    now = now or timezone.now()
    lookup = {"kind": kind, "repository": repository[:512]}
    lookup |= {"digest": digest} if digest else {"digest": "", "version": version[:128]}
    with transaction.atomic():
        art, made = Artifact.objects.select_for_update().get_or_create(**lookup, defaults={
            "version": version[:128], "first_seen": now, "first_seen_via": via, "first_seen_where": where[:512],
            "last_seen": now,
        })
        if not made:
            art.last_seen = max(art.last_seen, now)
            if version:
                art.version = version[:128]
            art.save(update_fields=["last_seen", "version"])
    return art


def sight_images(rows, *, via: str, where: str, now: datetime | None = None) -> int:
    """Bulk: [(repository, digest, tag)] seen together (an import). New digests get `first_seen` now;
    known ones keep theirs. → how many were new."""
    now = now or timezone.now()
    rows = {(r[:512], d): t for r, d, t in rows if d}
    if not rows:
        return 0
    known = set(Artifact.objects.filter(kind="image", digest__in={d for _, d in rows})
                .values_list("repository", "digest"))
    new = [Artifact(kind="image", repository=r, digest=d, version=(t or "")[:128], first_seen=now,
                    first_seen_via=via, first_seen_where=where[:512], last_seen=now)
           for (r, d), t in rows.items() if (r, d) not in known]
    Artifact.objects.bulk_create(new, ignore_conflicts=True)
    seen = [k for k in rows if k in known]
    if seen:
        digests = {d for _, d in seen}
        Artifact.objects.filter(kind="image", digest__in=digests, last_seen__lt=now).update(last_seen=now)
    return len(new)

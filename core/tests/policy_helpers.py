"""A synced policy for tests, without a repository: rows as `sync_policy` would write them."""
from __future__ import annotations

from core.models import AllowedSource, PolicyComponent, PolicyState, QuarantineEntry

PROFILES = {
    "third-party": {"cooldown_days": 0, "allowed_in": [], "require_digest": True, "gate": {}},
    "internal": {"cooldown_days": 0, "allowed_in": [], "require_digest": True, "gate": {}},
}


def set_policy(*, mode="enforce", gate=None, profiles=None, default_profile="third-party", sha="") -> PolicyState:
    row, _ = PolicyState.objects.update_or_create(pk=1, defaults={
        "mode": mode, "gate": gate or {}, "profiles": profiles or PROFILES, "default_profile": default_profile,
        "sha": sha,
    })
    return row


def component(name, *, charts=(), images=(), profile="third-party", onboarding_until=None, release=(), hold=()):
    c = PolicyComponent.objects.create(name=name, path=f"components/{name}.yaml", purpose="p", owner="o",
                                       profile=profile, onboarding_until=onboarding_until)
    AllowedSource.objects.bulk_create([AllowedSource(component=c, kind="chart", pattern=p) for p in charts]
                                      + [AllowedSource(component=c, kind="image", pattern=p) for p in images])
    for n, d in enumerate(release):
        QuarantineEntry.objects.create(component=c, kind="release", digest=d, reason="released early by CI",
                                       owner="o", path=f"components/{name}.yaml: release[{n}]")
    for n, (d, until) in enumerate(hold):
        QuarantineEntry.objects.create(component=c, kind="hold", digest=d, until=until, reason="held for a review",
                                       owner="o", path=f"components/{name}.yaml: hold[{n}]")
    return c


def enforce_everything(gate=None):
    """The gate before the policy repository: enforce, every source listed, no ratchet, no cooldown."""
    set_policy(gate={"ratchet": False, **(gate or {})})
    component("everything", charts=["*"], images=["*"])

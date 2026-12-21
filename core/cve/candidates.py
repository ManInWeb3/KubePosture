"""Candidate releases the mirror gate judged, as the UI, the API and the MCP server show them."""
from __future__ import annotations

from collections import Counter

from django.db.models import Count, Q

from core.cve import decisions
from core.cve.decisions import DecisionError, Target
from core.cve.gate import release_dict
from core.models import CandidateFinding, CandidateRelease, UnitAnswer


def listing(state: str | None = None, limit: int = 100) -> list[dict]:
    qs = CandidateRelease.objects.all()
    if state:
        qs = qs.filter(state=state)
    qs = qs.annotate(
        blocking=Count("images__findings", filter=Q(images__findings__blocking=True)),
        findings=Count("images__findings"),
    ).order_by("-evaluated_at")[:max(1, min(limit, 500))]
    return [release_dict(r) | {"name": r.name, "kind": r.kind, "blocking": r.blocking, "findings": r.findings,
                               "evaluated_at": r.evaluated_at.isoformat() if r.evaluated_at else None}
            for r in qs]


def detail(release_id: int) -> dict | None:
    r = CandidateRelease.objects.filter(pk=release_id).first()
    if r is None:
        return None
    images, blocking = [], {}
    for img in r.images.defer("packages").order_by("repository"):
        fs = list(img.findings.select_related("decision").order_by("-blocking", "band", "vuln_id"))
        images.append({"repository": img.repository, "tag": img.tag, "digest": img.digest, "context": img.context,
                       "findings": len(fs), "by_band": dict(Counter(f.band for f in fs))})
        for f in fs:
            if not f.blocking and f.decision_id is None:
                continue
            row = blocking.setdefault(f.unit_key, {
                "unit": f.unit_key, "vuln_id": f.vuln_id, "package": f.pkg_name, "severity": f.severity,
                "band": f.band, "reasons": f.reasons, "fixed": f.fixed_version, "origin": f.origin,
                "blocking": False, "decision": None, "images": [], "_ids": set(), "purl": f.purl,
            })
            row["_ids"] |= {f.vuln_id, *(f.aliases or [])}
            row["blocking"] = row["blocking"] or f.blocking
            row["images"].append(img.repository)
            if f.decision is not None:
                row["decision"] = {"id": f.decision.id, "status": f.decision.status,
                                   "expires": f.decision.expires.isoformat() if f.decision.expires else None}
    matcher = decisions.Matcher()
    for row in blocking.values():
        # A decision that covered it until it scored higher: say so, the person renews it at this band.
        stale = None
        if row["blocking"] and row["decision"] is None:
            stale = next((s for s in (matcher.lookup(row["_ids"], row["package"], row["purl"], repo, row["band"])[1]
                                      for repo in row["images"]) if s), None)
        row["needs_renewal"] = None if stale is None else {"id": stale.id, "band": stale.band, "status": stale.status}
        del row["_ids"]
    return release_dict(r) | {
        "name": r.name, "kind": r.kind, "identity": r.identity, "run_url": r.run_url,
        "config_hash": r.config_hash, "scorer_version": r.scorer_version,
        "evaluated_at": r.evaluated_at.isoformat() if r.evaluated_at else None,
        "pushed_at": r.pushed_at.isoformat() if r.pushed_at else None,
        "images": images, "units": sorted(blocking.values(), key=lambda x: (not x["blocking"], x["unit"])),
    }


def targets_from_release(release_id: int, keys: list[str]) -> list[Target]:
    rows = list(CandidateFinding.objects.filter(image__release_id=release_id, unit_key__in=keys)
                .select_related("image"))
    by_key: dict[str, list[CandidateFinding]] = {}
    for r in rows:
        by_key.setdefault(r.unit_key, []).append(r)
    missing = sorted(set(keys) - set(by_key))
    if missing:
        raise DecisionError(f"not in candidate {release_id}: {missing}")
    return [
        Target(
            # The reported id too: it is an alias when the unit is keyed by another of its ids.
            unit_key=key, aliases=tuple(sorted({a for f in fs for a in (f.vuln_id, *(f.aliases or [])) if a}
                                              - {key.partition("|")[0]})),
            purl=next((f.purl for f in fs if f.purl), ""), images=tuple(sorted({f.image.repository for f in fs})),
            band=decisions.worst_band(f.band for f in fs),
            kev="KEV" in {r for f in fs for r in (f.reasons or [])},
            has_fixed_version=any(f.fixed_version for f in fs),
        )
        for key, fs in by_key.items()
    ]


def blocking_keys(release_id: int) -> list[str]:
    return sorted(set(CandidateFinding.objects.filter(image__release_id=release_id, blocking=True)
                      .values_list("unit_key", flat=True)))


def draft(release_id: int, keys: list[str] | None = None, *, status: str = "accepted", expires: str = "",
          reason: str = "") -> dict:
    """Decision entries for a candidate's units (default: its blocking ones) as YAML for the policy repository."""
    from datetime import date as _date

    from core import policy, proposals

    if status not in ("accepted", "not_affected"):
        raise ValueError("status: accepted or not_affected")
    try:
        until = _date.fromisoformat(expires) if expires else None
    except ValueError:
        raise ValueError("expires: YYYY-MM-DD") from None
    targets = targets_from_release(release_id, list(keys or blocking_keys(release_id)))
    state = policy.state()
    limits = dict(state.max_days) if state and state.max_days else {}
    entries = []
    for t in targets:
        vuln, _, package = t.unit_key.partition("|")
        f = proposals.Finding(vuln, t.purl, package, t.band, facts=[f"{t.band} in {', '.join(t.images)}"])
        entries.append(proposals.entry_yaml(f, limits=limits, status=status, expires=until,
                                            reason=reason.strip() or "TODO"))
    return {"release_id": release_id, "units": len(entries), "yaml": "decisions:\n" + "".join(entries),
            "note": "Paste into the release's component file in the policy repository, by pull request."}


def draft_stats() -> dict:
    """How often a person's answer repeats the agent's draft before it (same kind and value)."""
    kept = changed = undrafted = 0
    last_draft: dict[tuple, str] = {}
    for a in UnitAnswer.objects.order_by("created_at").only("unit_key", "kind", "value", "by_agent"):
        key = (a.unit_key, a.kind)
        if a.by_agent:
            last_draft[key] = a.value
            continue
        if key not in last_draft:
            undrafted += 1
        elif last_draft.pop(key) == a.value:
            kept += 1
        else:
            changed += 1
    reviewed = kept + changed
    return {"kept": kept, "changed": changed, "undrafted": undrafted, "open_drafts": len(last_draft),
            "kept_ratio": round(kept / reviewed, 3) if reviewed else None}

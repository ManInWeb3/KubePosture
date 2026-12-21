"""Units with their facts, answers, suggested class and decision; recording
answers and decisions. What the MCP tools call."""
from __future__ import annotations

import re

from django.conf import settings
from django.utils import timezone

from core.cve import advisories, govulncheck
from core.cve.classify import Answer, Facts, classify
from core.cve.units import Unit, get_unit
from core.models import UnitAnswer, UnitDecision

_REPO_REF = re.compile(r"^[\w.-]+/[\w.-]+@[0-9a-f]{7,40}:[^\s#]+(#L\d+(-L\d+)?)?$")
_KP_REF = re.compile(r"^kp:(finding|workload|image):\d+$")
_CONDITION_VALUES = {"yes", "no", "unknown"}
MAX_EVIDENCE = 10
MAX_QUOTE = 1000


class InputError(ValueError):
    pass


# ── Reading ──────────────────────────────────────────────────────


def latest_answers(keys) -> dict[str, dict[str, UnitAnswer]]:
    """unit key → kind → the answer in effect: the newest from a person if any,
    else the newest from an agent."""
    out: dict[str, dict[str, UnitAnswer]] = {}
    for a in UnitAnswer.objects.filter(unit_key__in=set(keys)).order_by("created_at"):
        current = out.setdefault(a.unit_key, {}).get(a.kind)
        if current is None or not a.by_agent or current.by_agent:
            out[a.unit_key][a.kind] = a
    return out


def latest_decisions(keys) -> dict[str, UnitDecision]:
    """unit key → the decision to show for it: the newest in force (core.cve.decisions.in_force),
    else its newest row (waiting for approval, or expired)."""
    from core.cve.decisions import in_force

    keys = set(keys)
    out: dict[str, UnitDecision] = {}
    for d in UnitDecision.objects.filter(unit_key__in=keys).order_by("created_at", "id"):
        out[d.unit_key] = d
    for d in sorted(in_force(), key=lambda d: (d.created_at, d.id)):
        if d.unit_key in keys:
            out[d.unit_key] = d
    return out


def _answer(a: UnitAnswer | None) -> Answer | None:
    if a is None:
        return None
    return Answer(value=a.value, by_agent=a.by_agent, has_evidence=bool(a.evidence))


def _facts(u: Unit, answers: dict, ssvc: dict, text_ids: set, gv_state: str) -> Facts:
    s = next((ssvc[i.upper()] for i in u.ids if i.upper() in ssvc), {})
    return Facts(
        band=u.band, kev=u.kev, exploitation=s.get("exploitation", ""),
        has_fixed_version=bool(u.fixed_versions), is_go=gv_state != "n/a",
        own_images_only=u.own_images_only, govulncheck=gv_state,
        has_advisory_text=bool(text_ids & (u.ids | {i.upper() for i in u.ids})),
        condition_met=_answer(answers.get("condition_met_here")),
        fix_path=_answer(answers.get("fix_path")),
        attack_condition=_answer(answers.get("attack_condition")),
    )


def assess_units(units: list[Unit]) -> list[dict]:
    """Summary + class for many units, a fixed number of queries."""
    keys = [u.key for u in units]
    ids = {i for u in units for i in u.ids}
    answers = latest_answers(keys)
    decisions = latest_decisions(keys)
    ssvc = advisories.ssvc_by_id(ids)
    text_ids = advisories.has_text_by_id(ids)
    scans = govulncheck.scans_for(i["digest"] for u in units for i in u.images)
    out = []
    for u in units:
        gv, _ = govulncheck.unit_state(u, scans)
        c = classify(_facts(u, answers.get(u.key, {}), ssvc, text_ids, gv))
        d = decisions.get(u.key)
        out.append({
            **u.summary(),
            "exploitation": next((ssvc[i.upper()].get("exploitation") for i in u.ids if i.upper() in ssvc), ""),
            "govulncheck": gv,
            **c.as_dict(),
            "answered": sorted(answers.get(u.key, {})),
            "decision": _decision_dict(d, u.band),
        })
    return out


def _answer_dict(a: UnitAnswer) -> dict:
    return {
        "kind": a.kind, "value": a.value, "text": a.text, "evidence": a.evidence,
        "author": a.author, "by_agent": a.by_agent, "at": a.created_at.isoformat(),
    }


def _decision_dict(d: UnitDecision | None, band: str | None = None) -> dict | None:
    """`band`: the unit's band now. `in_force` is what the gate and the alerts go by."""
    if d is None:
        return None
    from core.cve.decisions import outranked

    expired = bool(d.expires and d.expires < timezone.localdate())
    needs_renewal = outranked(d, band)
    return {
        "id": d.id, "status": d.status, "expires": d.expires.isoformat() if d.expires else None,
        "reason": d.reason, "by": d.decided_by, "at": d.created_at.isoformat(), "images": d.images,
        "band": d.band, "expired": expired, "pending_approval": not d.approved, "approved_by": d.approved_by,
        "needs_renewal": needs_renewal,
        "in_force": bool(d.expires) and not expired and d.approved and not needs_renewal,
    }


def assess_unit(key: str) -> dict | None:
    """Everything known about one unit."""
    u = get_unit(key)
    if u is None:
        return None
    summary = assess_units([u])[0]
    gv_state, gv_detail = govulncheck.unit_state(u)
    history = UnitAnswer.objects.filter(unit_key=u.key).order_by("-created_at")[:50]
    adv = advisories.facts(u.ids)
    return {
        **summary,
        "installed_versions": u.installed_versions,
        "cvss_vector": u.cvss_vector,
        "first_seen": u.first_seen.isoformat() if u.first_seen else None,
        "images": u.images,
        "workloads": u.workloads,
        "advisory": adv,
        "govulncheck_detail": gv_detail,
        "answers": [_answer_dict(a) for a in history],
        "decisions": [_decision_dict(d) for d in UnitDecision.objects.filter(unit_key=u.key).order_by("-created_at")[:20]],
        "finding_ids": u.finding_ids[:50],
    }


def fix_plan(units: list[Unit]) -> list[dict]:
    """Per image repository: the units a fixed version exists for, most first."""
    plan: dict[str, dict] = {}
    for u in units:
        if not u.fixed_versions:
            continue
        for img in u.images:
            p = plan.setdefault(img["repository"], {
                "image": img["repository"], "own": img["own"], "tags": set(), "units": 0,
                "by_band": {}, "packages": {},
            })
            p["tags"].add(img["ref"].rsplit(":", 1)[-1] if ":" in img["ref"] else img["ref"])
            p["units"] += 1
            p["by_band"][u.band] = p["by_band"].get(u.band, 0) + 1
            pk = p["packages"].setdefault(u.package, {"installed": set(), "fixed": set(), "units": 0})
            pk["installed"].update(u.installed_versions)
            pk["fixed"].update(u.fixed_versions)
            pk["units"] += 1
    out = []
    for p in sorted(plan.values(), key=lambda p: -p["units"]):
        out.append({
            "image": p["image"], "own": p["own"], "running_tags": sorted(p["tags"]),
            "units_with_fix": p["units"], "by_band": p["by_band"],
            "packages": sorted(
                ({"package": k, "units": v["units"], "installed": sorted(v["installed"]),
                  "fixed": sorted(v["fixed"])} for k, v in p["packages"].items()),
                key=lambda x: -x["units"],
            ),
        })
    return out


# ── Writing ──────────────────────────────────────────────────────


def actor() -> str:
    return getattr(settings, "CVE_ACTOR", "") or "unknown"


def _check_evidence(evidence) -> list[dict]:
    if evidence in (None, ""):
        return []
    if not isinstance(evidence, list) or len(evidence) > MAX_EVIDENCE:
        raise InputError(f"evidence: a list of at most {MAX_EVIDENCE} items")
    out = []
    for e in evidence:
        if not isinstance(e, dict) or not isinstance(e.get("ref"), str) or not e["ref"].strip():
            raise InputError("evidence item: {ref, quote?, kind?}")
        ref = e["ref"].strip()
        if not (ref.startswith(("https://", "http://")) or _REPO_REF.match(ref) or _KP_REF.match(ref)):
            raise InputError(
                f"evidence ref {ref!r}: a URL, owner/repo@commit:path#L10, or kp:finding:<id>"
            )
        quote = str(e.get("quote") or "")
        if len(quote) > MAX_QUOTE:
            raise InputError(f"evidence quote over {MAX_QUOTE} characters")
        out.append({"kind": str(e.get("kind") or "")[:32], "ref": ref[:512], "quote": quote})
    return out


def record_answer(key: str, kind: str, value: str, *, text: str = "", evidence=None,
                  by_agent: bool = True) -> dict:
    if kind not in UnitAnswer.Kind.values:
        raise InputError(f"kind: one of {UnitAnswer.Kind.values}")
    value = (value or "").strip()
    ev = _check_evidence(evidence)
    if kind == UnitAnswer.Kind.CONDITION_MET_HERE:
        if value not in _CONDITION_VALUES:
            raise InputError("condition_met_here: yes, no or unknown")
        if value != "unknown" and not ev:
            raise InputError("condition_met_here yes/no needs evidence; otherwise answer unknown")
    elif kind == UnitAnswer.Kind.ATTACK_CONDITION:
        if not text.strip():
            raise InputError("attack_condition: describe the condition in `text`")
        if not ev:
            raise InputError("attack_condition needs evidence: the advisory URL and a quote")
        value = value or "described"
    elif kind == UnitAnswer.Kind.FIX_PATH:
        if not value:
            raise InputError("fix_path: a version or tag, `none`, or `unknown`")
        if value not in ("unknown",) and not ev:
            raise InputError("fix_path needs evidence (release notes, changelog or a scan)")
    if len(value) > 64:
        raise InputError("value: at most 64 characters")
    u = get_unit(key)
    if u is None:
        raise InputError(f"no deployed unit {key!r}")
    who = actor()
    a = UnitAnswer.objects.create(
        unit_key=u.key, kind=kind, value=value, text=text.strip(), evidence=ev,
        author=f"agent for {who}" if by_agent else who, by_agent=by_agent,
    )
    return {"recorded": _answer_dict(a), "now": assess_units([u])[0]}


def targets_from_units(keys: list[str]) -> list:
    """decisions.Target per deployed unit key, with its class and canonical repositories."""
    from core.cve.decisions import Target
    from core.cve.repos import canonical_repo

    if not keys or len(keys) > 200:
        raise InputError("units: 1 to 200 keys")
    units = []
    for k in keys:
        u = get_unit(k)
        if u is None:
            raise InputError(f"no deployed unit {k!r}")
        units.append(u)
    assessed = {a["key"]: a for a in assess_units(units)}
    return [Target(
        unit_key=u.key, aliases=tuple(u.aliases), purl=u.purl,
        images=tuple(sorted({canonical_repo(i["repository"]) for i in u.images})), band=u.band,
        kev=u.kev, has_fixed_version=bool(u.fixed_versions), vuln_class=assessed[u.key]["class"],
    ) for u in units]


def draft(keys: list[str], status: str = "accepted", expires: str = "", reason: str = "") -> dict:
    """Decision entries for deployed units, as YAML for the policy repository (docs/supply-chain-policy.md).
    KubePosture records no decision: a person pastes them in a pull request."""
    from datetime import date

    from core import policy, proposals

    if status not in ("accepted", "not_affected"):
        raise InputError("status: accepted or not_affected (an upgrade needs no entry: upgrade)")
    try:
        until = date.fromisoformat(expires) if expires else None
    except ValueError:
        raise InputError("expires: YYYY-MM-DD") from None
    state = policy.state()
    limits = dict(state.max_days) if state and state.max_days else {}
    entries = []
    for t in targets_from_units(keys):
        vuln, _, package = t.unit_key.partition("|")
        f = proposals.Finding(vuln, t.purl, package, t.band, facts=[
            f"{t.band} in {', '.join(t.images) or 'no image'}; class {t.vuln_class or '-'}"])
        entries.append(proposals.entry_yaml(f, limits=limits, status=status, expires=until,
                                            reason=reason.strip() or "TODO"))
    return {"yaml": "decisions:\n" + "".join(entries), "units": len(entries),
            "note": "Paste into the component file of these images in the policy repository, by pull request."}

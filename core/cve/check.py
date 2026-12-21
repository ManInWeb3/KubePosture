"""`POST /api/v1/gate/check/`: may these images and charts be deployed to `env` now?

The deploy-repository check (scripts/kp_check.py): records nothing, so any gate identity may
call it. Per item: its source is listed in the policy, its quarantine is over (or `env` is in
its profile's `allowed_in`), and it brings no finding that would block there: findings of its
candidate (what the release gate scanned) and the runtime findings of the same digest, by the
release rule (core.cve.gate: band, decisions in force, the ratchet against `env`). A chart is
checked for its source and its quarantine; its images are checked as images.

    state: released | quarantined | held | unknown (never seen by KubePosture) |
           unpinned (no digest, the profile requires one) | blocked (a finding blocks)

Learning mode, or a component within its `onboarding_until`: only the quarantine stops an
item; the rest is answered as `would_block`. docs/supply-chain-policy.md.
"""
from __future__ import annotations

from datetime import datetime

from django.utils import timezone

from core import gates
from core.constants import Environment
from core.cve import quarantine
from core.cve.decisions import Matcher
from core.cve.gate import GateInputError, _str, deployed_units
from core.cve.repos import canonical_repo
from core.cve.units import alias_map, build_units
from core.models import CandidateFinding, CandidateImage

MAX_ITEMS = 500
_ENVS = {e.value for e in Environment}


def parse(body) -> dict:
    if not isinstance(body, dict):
        raise GateInputError("body: a JSON object")
    env = _str(body, "env", "", max_len=16)
    if env not in _ENVS:
        raise GateInputError(f"env: one of {sorted(_ENVS)}")
    images, charts = body.get("images") or [], body.get("charts") or []
    if not isinstance(images, list) or not isinstance(charts, list):
        raise GateInputError("images / charts: lists")
    if not images and not charts:
        raise GateInputError("images / charts: at least one item")
    if len(images) + len(charts) > MAX_ITEMS:
        raise GateInputError(f"at most {MAX_ITEMS} items")
    out = {"env": env, "images": [], "charts": []}
    for n, i in enumerate(images):
        if not isinstance(i, dict):
            raise GateInputError(f"images[{n}]: an object")
        at = f"images[{n}]."
        out["images"].append({"repository": _str(i, "repository", at), "tag": _str(i, "tag", at, required=False, max_len=128),
                              "digest": _digest(i, at)})
    for n, c in enumerate(charts):
        if not isinstance(c, dict):
            raise GateInputError(f"charts[{n}]: an object")
        at = f"charts[{n}]."
        out["charts"].append({"repo": _str(c, "repo", at), "name": _str(c, "name", at, max_len=253),
                              "version": _str(c, "version", at, max_len=128), "digest": _digest(c, at)})
    return out


def _digest(obj: dict, at: str) -> str:
    d = _str(obj, "digest", at, required=False, max_len=80)
    if d and not (d.startswith("sha256:") and len(d) == 71):
        raise GateInputError(f"{at}digest: sha256:<64 hex>")
    return d


# ── Findings of a digest ─────────────────────────────────────────


def digest_findings(repo: str, digest: str) -> list[dict]:
    """What KubePosture knows of a digest: its newest candidate's findings, and the runtime units of
    images running it (CVEs published after it was scanned; the mirror never rescans a copy)."""
    out: dict[tuple, dict] = {}
    img = (CandidateImage.objects.filter(repository=repo, digest=digest).order_by("-release__evaluated_at").first())
    if img is not None:
        for f in CandidateFinding.objects.filter(image=img):
            out[(f.vuln_id, f.pkg_name)] = {"id": f.vuln_id, "ids": {f.vuln_id, *(f.aliases or [])},
                                            "package": f.pkg_name, "purl": f.purl, "severity": f.severity,
                                            "band": f.band, "origin": f"candidate {f.origin}"}
    for u in build_units({"image": ["*/" + repo.rsplit("/", 1)[-1]]}):
        if not any(i.get("digest") == digest and canonical_repo(i["repository"]) == repo for i in u.images):
            continue
        if any((i, u.package) in out for i in u.ids):
            continue
        out[(u.vuln_id, u.package)] = {"id": u.vuln_id, "ids": u.ids, "package": u.package, "purl": u.purl,
                                       "severity": u.severity, "band": u.band, "origin": "runtime"}
    return list(out.values())


def blocking_findings(repo: str, findings: list[dict], env: str, mirror: dict, matcher: Matcher,
                      deployed: dict) -> list[dict]:
    """The release rule over findings of `repo`: band blocks, no decision covers it, not already running in `env`."""
    groups = alias_map({i for f in findings for i in f["ids"]})
    out = []
    for f in findings:
        ids = set(f["ids"]) | {i for x in f["ids"] for i in groups.get(x, ())}
        if not gates.blocks(f["band"], f["severity"], mirror):
            continue
        if matcher.match(ids, f["package"], f["purl"], repo, f["band"]) is not None:
            continue
        if mirror.get("ratchet", True) and any(u.package == f["package"] and ids & u.ids for u in deployed.get(repo, ())):
            continue
        out.append({"id": f["id"], "package": f["package"], "severity": f["severity"], "band": f["band"],
                    "origin": f["origin"]})
    return out


# ── The answer ───────────────────────────────────────────────────


def _item(kind: str, ref: str, state: str, until, *, rules, component, env: str, now: datetime,
          blocking=(), not_allowed: bool, reasons: list[str]) -> dict:
    _name, prof = rules.profile(component)
    if state == quarantine.QUARANTINED and env in (prof.get("allowed_in") or []):
        reasons.append(f"quarantined, allowed in {env} by its profile")
        quarantine_ok = True
    else:
        quarantine_ok = state not in (quarantine.QUARANTINED, quarantine.HELD)
    would_block = bool(blocking) or not_allowed or state in ("unknown", "unpinned")
    enforced = not rules.learning and not rules.onboarding(component, now.date())
    passes = quarantine_ok and not (enforced and would_block)
    if state == quarantine.RELEASED and blocking:
        state = "blocked"
    return {"kind": kind, "ref": ref, "state": state, "until": until.isoformat() if until else None,
            "verdict": "allow" if passes else "block", "would_block": would_block,
            "blocking": list(blocking), "not_allowed": not_allowed,
            "component": component.name if component else None, "reasons": reasons}


def check(req: dict, *, rules=None, now: datetime | None = None) -> dict:
    from core import policy

    now = now or timezone.now()
    rules = rules if rules is not None else policy.current()
    env = req["env"]
    matcher = Matcher()
    repos = {canonical_repo(i["repository"]) for i in req["images"]}
    deployed = deployed_units(env, repos)
    items = []
    for i in req["images"]:
        repo = canonical_repo(i["repository"])
        ref = f"{repo}:{i['tag']}" + (f"@{i['digest']}" if i["digest"] else "") if i["tag"] else (
            f"{repo}@{i['digest']}" if i["digest"] else repo)
        component = rules.component_for("image", repo)
        not_allowed = component is None
        reasons = ["source not listed in the policy"] if not_allowed else []
        _name, prof = rules.profile(component)
        if not i["digest"]:
            state = "unpinned" if prof.get("require_digest", True) else "unknown"
            reasons.append("no digest: the profile requires one" if state == "unpinned" else "no digest: not checked")
            items.append(_item("image", ref, state, None, rules=rules, component=component, env=env, now=now,
                               not_allowed=not_allowed, reasons=reasons))
            continue
        seen = quarantine.first_seen("image", repo, i["digest"])
        if seen is None:
            reasons.append("never evaluated by KubePosture")
            items.append(_item("image", ref, "unknown", None, rules=rules, component=component, env=env, now=now,
                               not_allowed=not_allowed, reasons=reasons))
            continue
        st = quarantine.state_for(first_seen=seen, digest=i["digest"], profile=rules.profile(component),
                                  entries=rules.entries.get(i["digest"], ()), now=now)
        reasons.append(st.reason)
        mirror = gates.mirror(rules.gate_overrides(component))
        blocking = blocking_findings(repo, digest_findings(repo, i["digest"]), env, mirror, matcher, deployed)
        items.append(_item("image", ref, st.state, st.until, rules=rules, component=component, env=env, now=now,
                           blocking=blocking, not_allowed=not_allowed, reasons=reasons))
    for c in req["charts"]:
        source = f"{c['repo'].rstrip('/')}/{c['name']}"
        ref = f"{source}:{c['version']}" + (f"@{c['digest']}" if c["digest"] else "")
        component = rules.component_for("chart", source)
        not_allowed = component is None
        reasons = ["source not listed in the policy"] if not_allowed else []
        key = policy._chart_key(source)
        seen = (quarantine.first_seen("chart", key, c["digest"]) if c["digest"] else None) \
            or quarantine.first_seen("chart", key, version=c["version"])
        if seen is None:
            reasons.append("never evaluated by KubePosture")
            items.append(_item("chart", ref, "unknown", None, rules=rules, component=component, env=env, now=now,
                               not_allowed=not_allowed, reasons=reasons))
            continue
        st = quarantine.state_for(first_seen=seen, digest=c["digest"], profile=rules.profile(component),
                                  entries=rules.entries.get(c["digest"], ()) if c["digest"] else (), now=now)
        reasons.append(st.reason)
        items.append(_item("chart", ref, st.state, st.until, rules=rules, component=component, env=env, now=now,
                           not_allowed=not_allowed, reasons=reasons))
    verdict = "block" if any(x["verdict"] == "block" for x in items) else "allow"
    return {"verdict": verdict, "mode": rules.mode, "policy_sha": rules.sha, "env": env, "items": items,
            "markdown": markdown(env, verdict, rules.mode, items)}


def markdown(env: str, verdict: str, mode: str, items: list[dict]) -> str:
    lines = [f"### KubePosture check → {env}: **{verdict}**" + (" (learning mode)" if mode != "enforce" else ""), "",
             "| | Item | State | Why |", "|---|---|---|---|"]
    for x in items[:200]:
        mark = "✅" if x["verdict"] == "allow" and not x["would_block"] else ("⚠️" if x["verdict"] == "allow" else "❌")
        why = list(x["reasons"])
        why += [f"{b['severity']} `{b['id']}` {b['package']} ({b['band']})" for b in x["blocking"][:5]]
        if len(x["blocking"]) > 5:
            why.append(f"… {len(x['blocking']) - 5} more")
        until = f" until {x['until'][:16].replace('T', ' ')} UTC" if x["until"] else ""
        lines.append(f"| {mark} | `{x['ref']}` | {x['state']}{until} | {'; '.join(why) or '-'} |")
    if len(items) > 200:
        lines.append(f"| | … {len(items) - 200} more | | |")
    return "\n".join(lines)

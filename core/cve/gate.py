"""The release gate: score a candidate release's findings in the target context,
match them against the decisions in force, and answer allow or block.

Context, per image, the first that applies:
  1. the target environment's workloads that run the same repository now
     (their exposure, namespace flags and active signals); the worst band wins;
  2. pod specs the pipeline rendered for the release (`workloads`), their
     signals derived here (`pod_spec_signals`);
  3. the default context of the gates configuration (`mirror.default_context`).

A finding blocks when its band is one of `mirror.block_bands` (and, for
Out-of-band, its severity reaches `mirror.oob_min_severity`) and no decision in
force covers it at that band (core.cve.decisions). docs/gate.md.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from types import SimpleNamespace

from django.conf import settings
from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from core import gates
from core.constants import Category, Environment, PriorityBand, Severity
from core.cve import quarantine
from core.cve.decisions import Matcher
from core.cve.repos import bare_purl, canonical_repo
from core.cve.units import (
    BAND_RANK,
    SEVERITY_RANK,
    Unit,
    _canonical,
    alias_map,
    build_units,
    unit_key,
)
from core.models import (
    CandidateFinding,
    CandidateImage,
    CandidateRelease,
    EpssScore,
    KevEntry,
    Workload,
    WorkloadImageObservation,
)
from core.signals import HOST_ESCAPE_SIGNALS, PRIV_ESCALATION_SIGNALS, RBAC_ELEVATION_SIGNALS
from core.urgency import SCORER_VERSION, score

MAX_IMAGES = 200
MAX_FINDINGS = 50_000
MAX_PACKAGES = 100_000
MAX_WORKLOADS = 500
_SEVERITIES = {s.value for s in Severity}
_ESCALATION = frozenset(HOST_ESCAPE_SIGNALS) | frozenset(RBAC_ELEVATION_SIGNALS) | frozenset(PRIV_ESCALATION_SIGNALS)


class GateInputError(ValueError):
    """A refused request. `detail` is written for the caller and is what the API returns."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail


# ── Input ────────────────────────────────────────────────────────


def _str(obj: dict, key: str, at: str, *, required: bool = True, max_len: int = 512) -> str:
    value = obj.get(key)
    if value is None:
        value = ""
    if not isinstance(value, str) or len(value) > max_len:
        raise GateInputError(f"{at}{key}: a string of at most {max_len} characters")
    value = value.strip()
    if required and not value:
        raise GateInputError(f"{at}{key}: required")
    return value


def _bool(obj: dict, key: str) -> bool:
    value = obj.get(key, False)
    if not isinstance(value, bool):
        raise GateInputError(f"{key}: true or false")
    return value


def _run_url(obj: dict) -> str:
    """Shown as a link in the UI, so nothing but https."""
    url = _str(obj, "run_url", "", required=False)
    if url and not url.startswith("https://"):
        raise GateInputError("run_url: an https:// address")
    return url


def _severity(f: dict, at: str) -> str:
    """None is `unknown`; a value the scorer does not know is refused, since it would score as the lowest."""
    value = f.get("severity")
    if value is None or value == "":
        return Severity.UNKNOWN.value
    sev = value.strip().lower() if isinstance(value, str) else ""
    if sev not in _SEVERITIES:
        raise GateInputError(f"{at}severity: one of {sorted(_SEVERITIES)}")
    return sev


def parse_request(body) -> dict:
    if not isinstance(body, dict):
        raise GateInputError("body: a JSON object")
    req = {
        "source": _str(body, "source", ""),
        "kind": _str(body, "kind", ""),
        "version": _str(body, "version", "", max_len=128),
        "dry_run": _bool(body, "dry_run"),
        "break_glass": _bool(body, "break_glass"),
        "run_url": _run_url(body),
        "images": [],
        "workloads": [],
    }
    if req["kind"] not in ("chart", "image"):
        raise GateInputError("kind: chart or image")
    if len(_name(req)) > 253:
        raise GateInputError("source: its name (the chart, or the image repository) is at most 253 characters")
    images = body.get("images")
    if not isinstance(images, list) or not images or len(images) > MAX_IMAGES:
        raise GateInputError(f"images: a list of 1 to {MAX_IMAGES}")
    total_f = total_p = 0
    for n, img in enumerate(images):
        at = f"images[{n}]."
        if not isinstance(img, dict):
            raise GateInputError(f"images[{n}]: an object")
        findings = img.get("findings") or []
        packages = img.get("packages") or []
        if not isinstance(findings, list) or not isinstance(packages, list):
            raise GateInputError(f"{at}findings / packages: lists")
        total_f += len(findings)
        total_p += len(packages)
        parsed = []
        for m, f in enumerate(findings):
            fat = f"{at}findings[{m}]."
            if not isinstance(f, dict):
                raise GateInputError(f"{fat[:-1]}: an object")
            parsed.append({
                "id": _str(f, "id", fat, max_len=128),
                "package": _str(f, "package", fat, required=False, max_len=256),
                "installed": _str(f, "installed", fat, required=False, max_len=128),
                "fixed": _str(f, "fixed", fat, required=False, max_len=256)[:128],
                "purl": bare_purl(_str(f, "purl", fat, required=False)),
                "severity": _severity(f, fat),
            })
        req["images"].append({
            "repository": _str(img, "repository", at),
            "tag": _str(img, "tag", at, max_len=128),
            "digest": _str(img, "digest", at, required=False, max_len=80),
            "findings": parsed,
            "packages": [
                {"name": str(p.get("name") or "")[:256], "version": str(p.get("version") or "")[:128],
                 "purl": str(p.get("purl") or "")[:512]}
                for p in packages if isinstance(p, dict)
            ],
        })
    if total_f > MAX_FINDINGS or total_p > MAX_PACKAGES:
        raise GateInputError(f"at most {MAX_FINDINGS} findings and {MAX_PACKAGES} packages in all")
    workloads = body.get("workloads") or []
    if not isinstance(workloads, list) or len(workloads) > MAX_WORKLOADS:
        raise GateInputError(f"workloads: a list of at most {MAX_WORKLOADS}")
    for w in workloads:
        if isinstance(w, dict) and isinstance(w.get("pod_spec"), dict):
            req["workloads"].append({
                "kind": str(w.get("kind") or "")[:32], "name": str(w.get("name") or "")[:253],
                "images": [str(i)[:512] for i in (w.get("images") or []) if isinstance(i, str)][:50],
                "pod_spec": w["pod_spec"],
            })
    return req


# ── Rendered pod specs (iteration 7) ─────────────────────────────


def pod_spec_signals(spec: dict) -> set[str]:
    """Signals a pod spec shows, with the ids trivy-operator's config audit uses
    (core.signals), so they weigh in score() as the runtime ones do."""
    out: set[str] = set()
    if not isinstance(spec, dict):
        return out
    if spec.get("hostIPC"):
        out.add("ksv:KSV-0008")
    if spec.get("hostNetwork"):
        out.add("ksv:KSV-0009")
    if spec.get("hostPID"):
        out.add("ksv:KSV-0010")
    if any(isinstance(v, dict) and v.get("hostPath") for v in _list(spec.get("volumes"))):
        out.add("ksv:KSV-0023")
    for c in [*_list(spec.get("initContainers")), *_list(spec.get("containers"))]:
        if not isinstance(c, dict):
            continue
        sc = c.get("securityContext")
        sc = sc if isinstance(sc, dict) else {}
        if sc.get("allowPrivilegeEscalation") is not False:
            out.add("ksv:KSV-0001")
        if sc.get("privileged"):
            out.add("ksv:KSV-0017")
        caps = sc.get("capabilities")
        if "SYS_ADMIN" in _list(caps.get("add") if isinstance(caps, dict) else None):
            out.add("ksv:KSV-0005")
    return out


def _list(value) -> list:
    return value if isinstance(value, list) else []


# ── Context ──────────────────────────────────────────────────────


class _Signals:
    def __init__(self, ids) -> None:
        self._rows = [SimpleNamespace(signal_id=i, currently_active=True) for i in sorted(ids)]

    def all(self):
        return self._rows


def _stub_workload(env: str, *, exposed: bool, sensitive: bool, signals) -> SimpleNamespace:
    cluster = SimpleNamespace(environment=env)
    namespace = SimpleNamespace(internet_exposed=exposed, contains_sensitive_data=sensitive)
    return SimpleNamespace(publicly_exposed=exposed, namespace=namespace, cluster=cluster, signals=_Signals(signals))


@dataclass
class Context:
    label: str
    workloads: list = field(default_factory=list)


def _target_workloads(target: str, repos: set[str]) -> dict[str, list]:
    """canonical repo → workloads of the target environment running it now."""
    ids: dict[str, set[int]] = defaultdict(set)
    rows = WorkloadImageObservation.objects.filter(
        currently_deployed=True, workload__cluster__environment=target,
    ).values_list("workload_id", "image__registry", "image__repository")
    for wid, registry, repository in rows.iterator(chunk_size=5000):
        repo = canonical_repo(f"{registry}/{repository}".strip("/"))
        if repo in repos:
            ids[repo].add(wid)
    all_ids = {i for s in ids.values() for i in s}
    loaded = {
        w.id: w for w in Workload.objects.filter(id__in=all_ids)
        .select_related("namespace", "cluster").prefetch_related("signals")
    }
    return {repo: [loaded[i] for i in sorted(s) if i in loaded] for repo, s in ids.items()}


def _distinct(workloads: list) -> list:
    """One workload per scoring signature: score() reads the environment, the exposure, the
    namespace's sensitive flag and the active escalation signals, nothing else of a workload."""
    seen: dict[tuple, object] = {}
    for wl in workloads:
        ns = wl.namespace
        seen.setdefault((
            wl.cluster.environment,
            bool(wl.publicly_exposed or (ns is not None and ns.internet_exposed)),
            bool(ns is not None and ns.contains_sensitive_data),
            frozenset(s.signal_id for s in wl.signals.all() if s.currently_active) & _ESCALATION,
        ), wl)
    return list(seen.values())


def _contexts(req: dict, cfg: dict) -> dict[str, Context]:
    target = cfg["mirror"]["target"]
    repos = {canonical_repo(i["repository"]) for i in req["images"]}
    running = _target_workloads(target, repos)
    default = cfg["mirror"]["default_context"]
    out = {}
    for repo in repos:
        if running.get(repo):
            out[repo] = Context(f"{target} workloads: {len(running[repo])}", _distinct(running[repo]))
            continue
        rendered = [w for w in req["workloads"] if any(canonical_repo(i) == repo for i in w["images"])]
        if rendered:
            out[repo] = Context(f"rendered pod spec: {len(rendered)}", [
                _stub_workload(target, exposed=bool(default.get("exposed")), sensitive=bool(default.get("sensitive")),
                               signals=pod_spec_signals(w["pod_spec"]) | set(default.get("signals") or []))
                for w in rendered
            ])
            continue
        out[repo] = Context(f"default {target} context", [_stub_workload(
            target, exposed=bool(default.get("exposed")), sensitive=bool(default.get("sensitive")),
            signals=set(default.get("signals") or []),
        )])
    return out


# ── Scoring ──────────────────────────────────────────────────────


def _band(stub_finding: SimpleNamespace, ctx: Context) -> tuple[str, tuple[str, ...]]:
    best = (PriorityBand.DEFER.value, ("default",))
    for wl in ctx.workloads:
        stub_finding.workload = wl
        stub_finding.cluster = wl.cluster
        res = score(stub_finding)
        if BAND_RANK.get(res.band, 0) > BAND_RANK.get(best[0], 0):
            best = (res.band, res.reasons)
    return best


def _decision_ref(d) -> dict:
    return {"id": d.id, "status": d.status, "band": d.band,
            "expires": d.expires.isoformat() if d.expires else None, "by": d.decided_by}


def _known(units, group: set[str], package: str) -> bool:
    """The ratchet: the target environment already runs this unit on the same repository."""
    return any(u.package == package and group & set(u.ids) for u in units)


def _subject(req: dict) -> tuple[str, str]:
    """What a request's component is found by: its chart, or its image repository."""
    return ("chart", req["source"]) if req["kind"] == "chart" else ("image", canonical_repo(req["source"]))


def _not_allowed(req: dict, rules) -> list[dict]:
    out = []
    if req["kind"] == "chart" and not rules.allowed("chart", req["source"]):
        out.append({"kind": "chart", "source": req["source"]})
    for repo in sorted({canonical_repo(i["repository"]) for i in req["images"]}):
        if not rules.allowed("image", repo):
            out.append({"kind": "image", "source": repo})
    return out


_Q_RANK = {"released": 0, "quarantined": 1, "held": 2}


def _quarantine(req: dict, rules, component, now) -> dict:
    """The release's quarantine: its images' worst state (held > quarantined > released), the latest `until`."""
    profile = rules.profile(component)
    seen = quarantine.first_seen_many("image", {(canonical_repo(i["repository"]), i["digest"]) for i in req["images"]})
    worst = None
    for img in req["images"]:
        repo = canonical_repo(img["repository"])
        st = quarantine.state_for(first_seen=seen.get((repo, img["digest"])), digest=img["digest"], profile=profile,
                                  entries=rules.entries.get(img["digest"], ()), now=now)
        if worst is None or (_Q_RANK[st.state], st.until or now) > (_Q_RANK[worst.state], worst.until or now):
            worst = st
    return worst.public()


def evaluate(req: dict, *, full: bool = True, rules=None, now=None) -> dict:
    """Scores and matches; writes nothing. → the response body without `release`.
    `full`: with `closes`, the target environment's open units (not for a caller that may only dry-run).

    The rule (docs/supply-chain-policy.md): a finding would block when its band blocks, no decision
    covers it, and (ratchet) the target environment does not already run it on that repository;
    a source would block when no component of the policy lists it. Only `enforce` blocks;
    learning, and a component within its `onboarding_until`, answer allow with `would_block`."""
    from core import policy

    now = now or timezone.now()
    rules = rules if rules is not None else policy.current()
    component = rules.component_for(*_subject(req))
    cfg = gates.config()
    mirror = gates.mirror(rules.gate_overrides(component))
    target = cfg["mirror"]["target"]
    contexts = _contexts(req, cfg)
    deployed = deployed_units(target, set(contexts)) if mirror.get("ratchet", True) else {}
    all_ids = {f["id"] for img in req["images"] for f in img["findings"]}
    groups = alias_map(all_ids)
    expanded = {i for g in groups.values() for i in g} | all_ids
    kev = set(KevEntry.objects.filter(vuln_id__in=expanded).values_list("vuln_id", flat=True))
    epss = dict(EpssScore.objects.filter(vuln_id__in=expanded).values_list("vuln_id", "percentile"))
    matcher = Matcher()
    images_out, would_block = [], []
    for img in req["images"]:
        repo = canonical_repo(img["repository"])
        ctx = contexts[repo]
        seen: dict[tuple, dict] = {}
        for f in img["findings"]:
            key = (f["id"], f["package"], f["installed"])
            if key in seen:
                continue
            group = set(groups.get(f["id"], frozenset({f["id"]})))
            canonical = _canonical(group)
            stub = SimpleNamespace(
                category=Category.VULNERABILITY.value, kev_listed=bool(group & kev), severity=f["severity"],
                epss_percentile=max((epss[i] for i in group if i in epss), default=None),
                fixed_version=f["fixed"], workload_id=-1, workload=None, cluster=None,
            )
            band, reasons = _band(stub, ctx)
            decision, stale = matcher.lookup(group, f["package"], f["purl"], repo, band)
            known = _known(deployed.get(repo, ()), group | {f["id"]}, f["package"])
            is_blocking = gates.blocks(band, f["severity"], mirror) and decision is None and not known
            row = {
                "id": f["id"], "aliases": sorted(group - {f["id"]}), "package": f["package"], "purl": f["purl"],
                "installed": f["installed"], "fixed": f["fixed"], "severity": f["severity"], "band": band,
                "reasons": list(reasons), "unit": unit_key(canonical, f["package"]), "kev": stub.kev_listed,
                "blocking": is_blocking,
                # Already running in the target: tracked by its SLA there, not by this gate.
                "known_in_target": known,
                "decision": None if decision is None else _decision_ref(decision),
                # Made at a lower band than the finding has now: it needs a new decision at this one.
                "needs_renewal": None if stale is None else _decision_ref(stale),
                "_decision": decision,
            }
            seen[key] = row
            if is_blocking:
                would_block.append({"repository": repo, "id": f["id"], "package": f["package"], "purl": f["purl"],
                                    "severity": f["severity"], "band": band, "unit": row["unit"],
                                    "needs_renewal": row["needs_renewal"]})
        rows = sorted(seen.values(), key=lambda r: (-BAND_RANK.get(r["band"], 0),
                                                    -SEVERITY_RANK.get(r["severity"], 0), r["id"]))
        images_out.append({"repository": repo, "tag": img["tag"], "digest": img["digest"], "context": ctx.label,
                           "findings": rows, "_packages": img["packages"]})
    not_allowed = _not_allowed(req, rules)
    onboarding = rules.onboarding(component, timezone.localdate())
    enforced = not rules.learning and not onboarding
    blocked = enforced and bool(would_block or not_allowed)
    result = {
        "verdict": "block" if blocked else "allow",
        "mode": rules.mode,
        "policy_sha": rules.sha,
        "component": component.name if component else None,
        "onboarding_until": component.onboarding_until.isoformat() if onboarding else None,
        "config_hash": gates.config_hash(cfg),
        "scorer_version": SCORER_VERSION,
        "dry_run": req["dry_run"],
        "images": images_out,
        "blocking": would_block if enforced else [],
        "would_block": would_block,
        "not_allowed": not_allowed,
        "quarantine": _quarantine(req, rules, component, now),
        "_now": now,
    }
    if full:
        result["closes"] = closes(images_out, target)
    return result


def deployed_units(env: str, repos) -> dict[str, list[Unit]]:
    """canonical repository → the units deployed in `env` on it, in one pass for all `repos`.
    The query narrows by the last path segment (a deployed image may spell its registry another
    way, or run from a mirror); the canonical name decides."""
    repos = set(repos)
    out: dict[str, list[Unit]] = defaultdict(list)
    if not repos:
        return out
    globs = sorted({"*/" + r.rsplit("/", 1)[-1] for r in repos})
    for u in build_units({"environment": env, "image": globs}):
        for repo in {canonical_repo(i["repository"]) for i in u.images} & repos:
            out[repo].append(u)
    return out


def closes(images: list[dict], target: str) -> list[dict]:
    """Deployed units of the target environment, on the candidate's repositories, the candidate does not have."""
    out = []
    units = deployed_units(target, {img["repository"] for img in images})
    for img in images:
        repo = img["repository"]
        present = {(i, r["package"]) for r in img["findings"] for i in {r["id"], *r["aliases"]}}
        for u in units.get(repo, []):
            if any((i, u.package) in present for i in u.ids):
                continue
            out.append({"unit": u.key, "band": u.band, "repository": repo,
                        "clusters": sorted({w["cluster"] for w in u.workloads})})
    return out


# ── Recording ────────────────────────────────────────────────────


def release_url(release: CandidateRelease) -> str:
    base = (getattr(settings, "KUBEPOSTURE_PUBLIC_URL", "") or "").rstrip("/")
    return f"{base}/gates/candidates/{release.id}/" if base else f"/gates/candidates/{release.id}/"


def release_dict(r: CandidateRelease) -> dict:
    return {"id": r.id, "source": r.source, "version": r.version, "state": r.state, "verdict": r.verdict,
            "due_at": r.due_at.isoformat() if r.due_at else None, "url": release_url(r),
            "break_glass": r.break_glass}


def _name(req: dict) -> str:
    if req["kind"] == "chart":
        return req["source"].rstrip("/").rsplit("/", 1)[-1]
    return canonical_repo(req["source"])


def _in_mirror(release: CandidateRelease) -> str:
    """Where a release that was pushed sits now; it does not leave the mirror by being judged again."""
    return CandidateRelease.State.TAGGED if release.tagged_at else CandidateRelease.State.QUARANTINE


def _sight(req: dict, result: dict, now) -> None:
    """The ledger: each digest of the request, and the chart by version; first sighting kept."""
    from core.models import Artifact

    for img in result["images"]:
        if img["digest"]:
            quarantine.sight("image", img["repository"], digest=img["digest"], version=img["tag"],
                             via=Artifact.Via.GATE, where=req["source"], now=now)
    if req["kind"] == "chart":
        from core.policy import _chart_key

        quarantine.sight("chart", _chart_key(req["source"]), version=req["version"], via=Artifact.Via.GATE,
                         where=req["source"], now=now)


def record(req: dict, result: dict, *, identity: str) -> CandidateRelease:
    now = result.get("_now") or timezone.now()
    blocked = result["verdict"] == "block"
    with transaction.atomic():
        release, _ = CandidateRelease.objects.select_for_update().get_or_create(
            source=req["source"], version=req["version"],
            defaults={"state": CandidateRelease.State.BLOCKED, "evaluated_at": now},
        )
        if blocked:
            release.state = CandidateRelease.State.BLOCKED
        else:
            release.state = _in_mirror(release) if release.pushed_at else CandidateRelease.State.ALLOWED
        if not blocked:
            release.blocked_since = None
        elif release.blocked_since is None:
            release.blocked_since = now
        release.kind, release.name, release.verdict = req["kind"], _name(req), result["verdict"]
        release.break_glass, release.run_url, release.identity = req["break_glass"], req["run_url"], identity
        release.config_hash, release.scorer_version = result["config_hash"], result["scorer_version"]
        release.evaluated_at = now
        q = result.get("quarantine") or {}
        if not release.tagged_at:
            release.due_at = parse_datetime(q["until"]) if q.get("until") else (None if q.get("state") == "released" else release.due_at)
        release.save()
        _sight(req, result, now)
        from core.learning import learn_gate

        learn_gate(req, now=now)
        # Keyed by repository, not digest: a pipeline that sends no digest must not reset the dates.
        first_seen = {
            (fs["image__repository"], fs["vuln_id"], fs["pkg_name"]): fs["first_seen"]
            for fs in CandidateFinding.objects.filter(image__release=release)
            .values("image__repository", "vuln_id", "pkg_name", "first_seen")
        }
        release.images.all().delete()
        for img in result["images"]:
            ci = CandidateImage.objects.create(
                release=release, repository=img["repository"], tag=img["tag"], digest=img["digest"],
                packages=img["_packages"], context=img["context"][:128],
            )
            CandidateFinding.objects.bulk_create([
                CandidateFinding(
                    image=ci, vuln_id=r["id"], aliases=r["aliases"], unit_key=r["unit"], pkg_name=r["package"],
                    purl=r["purl"], installed_version=r["installed"], fixed_version=r["fixed"],
                    severity=r["severity"], band=r["band"], reasons=r["reasons"], blocking=r["blocking"],
                    decision=r["_decision"],
                    first_seen=first_seen.get((img["repository"], r["id"], r["package"]), now),
                    last_seen=now,
                )
                for r in img["findings"]
            ], batch_size=2000)
    return release


def public(result: dict) -> dict:
    """The response body: internal keys dropped."""
    images = [
        {k: v for k, v in img.items() if not k.startswith("_")} | {
            "findings": [{k: v for k, v in r.items() if not k.startswith("_")} for r in img["findings"]],
        }
        for img in result["images"]
    ]
    return {**{k: v for k, v in result.items() if not k.startswith("_")}, "images": images}


def pushed(body: dict) -> CandidateRelease:
    if not isinstance(body, dict):
        raise GateInputError("body: a JSON object")
    source, version = _str(body, "source", ""), _str(body, "version", "", max_len=128)
    state = _str(body, "state", "")
    if state not in (CandidateRelease.State.QUARANTINE, CandidateRelease.State.TAGGED):
        raise GateInputError("state: quarantine or tagged")
    due_at = None
    if body.get("due_at"):
        due_at = parse_datetime(str(body["due_at"]))
        if due_at is None or timezone.is_naive(due_at):
            raise GateInputError("due_at: an ISO-8601 datetime with a timezone")
    release = CandidateRelease.objects.filter(source=source, version=version).first()
    if release is None:
        raise CandidateRelease.DoesNotExist(f"{source} {version}")
    now = timezone.now()
    release.state, release.blocked_since = state, None
    release.pushed_at = release.pushed_at or now
    if state == CandidateRelease.State.TAGGED:
        release.tagged_at, release.due_at = now, None
    else:
        # KubePosture counts the quarantine (core.cve.quarantine); a caller's date only fills a gap.
        release.due_at = release.due_at or due_at
    run_url = _run_url(body)
    if run_url:
        release.run_url = run_url
    release.save(update_fields=["state", "blocked_since", "pushed_at", "tagged_at", "due_at", "run_url"])
    return release


# ── Report (promotion pull requests) ─────────────────────────────


def report(name: str, version: str, env: str, *, rules=None) -> dict:
    """What promoting `name` `version` to `env` closes there, what it brings that is new since it was
    mirrored, and the verdict by the release rule against `env` (core.cve.check): its findings (the
    candidate's and the runtime ones of its digests) new to `env`, with no decision in force now.
    A version KubePosture never evaluated: `verdict: unknown`, the caller decides."""
    from core import policy
    from core.cve.check import blocking_findings, digest_findings

    if env not in {e.value for e in Environment}:
        raise GateInputError(f"env: one of {sorted(e.value for e in Environment)}")
    rules = rules if rules is not None else policy.current()
    release = (CandidateRelease.objects.filter(name=name, version=version).order_by("-evaluated_at").first()
               or CandidateRelease.objects.filter(name=canonical_repo(name), version=version).first())
    if release is None:
        return {"found": False, "release": None, "verdict": "unknown", "mode": rules.mode, "blocking": [],
                "markdown": f"KubePosture holds no gate verdict for `{name}` `{version}`."}
    component = rules.component_for("chart" if release.kind == "chart" else "image",
                                    release.source if release.kind == "chart" else release.name)
    mirror = gates.mirror(rules.gate_overrides(component))
    lines = [f"### KubePosture: `{release.name}` `{version}` → {env}", "",
             f"Gate: **{release.verdict}** ({release.state}), last evaluated {release.evaluated_at:%Y-%m-%d %H:%M} UTC."]
    closing, new, blocking = [], [], []
    images = list(release.images.defer("packages"))
    units = deployed_units(env, {img.repository for img in images})
    matcher = Matcher()
    for img in images:
        present = set()
        rows = []
        for f in img.findings.all():
            for i in {f.vuln_id, *(f.aliases or [])}:
                present.add((i, f.pkg_name))
            if f.first_seen > (release.pushed_at or release.evaluated_at):
                new.append(f"- {f.severity} `{f.vuln_id}` {f.pkg_name} in `{img.repository}` ({f.band}, {f.origin})")
            rows.append({"id": f.vuln_id, "ids": {f.vuln_id, *(f.aliases or [])}, "package": f.pkg_name,
                         "purl": f.purl, "severity": f.severity, "band": f.band, "origin": f"candidate {f.origin}"})
        if img.digest:
            known = {(r["id"], r["package"]) for r in rows}
            rows += [r for r in digest_findings(img.repository, img.digest)
                     if r["origin"] == "runtime" and (r["id"], r["package"]) not in known]
        for b in blocking_findings(img.repository, rows, env, mirror, matcher, units):
            blocking.append({"repository": img.repository, **b})
        for u in units.get(img.repository, []):
            if not any((i, u.package) in present for i in u.ids):
                closing.append(f"- `{u.key}` ({u.band}) on {', '.join(sorted({w['cluster'] for w in u.workloads}))}")
    enforced = not rules.learning and not rules.onboarding(component, timezone.localdate())
    verdict = "block" if blocking and enforced else "allow"
    lines += ["", f"**Closes in {env}:** {len(closing)}", *closing[:50]]
    if len(closing) > 50:
        lines.append(f"- … {len(closing) - 50} more")
    lines += ["", f"**New since it was mirrored:** {len(new)}", *new[:50]]
    title = f"Blocks promotion to {env}" if enforced else f"Would block promotion to {env} ({rules.mode} mode)"
    lines += ["", f"**{title}:** {len(blocking)}"]
    lines += [f"- {b['severity']} `{b['id']}` {b['package']} in `{b['repository']}` ({b['band']}, {b['origin']})"
              for b in blocking[:50]]
    if blocking:
        lines.append("Accept or fix each in the policy repository; the paste-ready entries are on the candidate page.")
    lines += ["", f"[Candidate in KubePosture]({release_url(release)})"]
    return {"found": True, "release": release_dict(release), "verdict": verdict, "mode": rules.mode,
            "blocking": blocking if enforced else [], "would_block": blocking, "markdown": "\n".join(lines)}

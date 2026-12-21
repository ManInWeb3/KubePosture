"""What the Gates pages show of the policy: sources, quarantine, proposals, and paste-ready YAML.

Read-only: every change is a pull request to the policy repository (docs/supply-chain-policy.md).
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from core import learning, policy, proposals
from core.cve import quarantine
from core.cve.decisions import Matcher
from core.cve.repos import canonical_repo
from core.models import Artifact, CandidateFinding, UnitDecision, WorkloadImageObservation

MAX_ROWS = 500


def summary() -> dict:
    row = policy.state()
    return {
        "configured": policy.configured(), "url": getattr(settings, "POLICY_REPO_URL", ""),
        "ref": getattr(settings, "POLICY_REPO_REF", "main"), "mode": policy.mode(),
        "sha": row.sha if row else "", "synced_at": row.synced_at if row else None,
        "checked_at": row.checked_at if row else None, "error": row.error if row else "",
        "empty": bool(row and row.empty), "profiles": (row.profiles if row and row.profiles else policy.Rules().profiles),
        "default_profile": row.default_profile if row else "third-party",
    }


def _running() -> list[tuple]:
    """(cluster, environment, namespace, kind, workload, repository, digest, ref) of what runs now."""
    rows = (WorkloadImageObservation.objects.filter(currently_deployed=True)
            .values_list("workload__cluster__name", "workload__cluster__environment", "workload__namespace__name",
                         "workload__kind", "workload__name", "image__registry", "image__repository",
                         "image__digest", "image__ref"))
    return [(c, e, ns, k, w, canonical_repo(f"{reg}/{repo}".strip("/") or ref), d, ref)
            for c, e, ns, k, w, reg, repo, d, ref in rows.iterator(chunk_size=5000)]


# ── Sources ──────────────────────────────────────────────────────


def sources_page() -> dict:
    rules = policy.current()
    running = _running()
    where: dict[str, set] = defaultdict(set)
    unlisted: dict[str, set] = defaultdict(set)
    for cluster, _env, _ns, _kind, _wl, repo, _digest, _ref in running:
        comp = rules.component_for("image", repo)
        if comp is None:
            unlisted[repo].add(cluster)
        else:
            where[comp.name].add(cluster)
    decisions_by: dict[str, int] = defaultdict(int)
    for path in UnitDecision.objects.filter(source=UnitDecision.Source.GIT).values_list("source_path", flat=True):
        decisions_by[path.partition(": ")[0]] += 1
    components = [{
        "name": c.name, "purpose": c.purpose, "owner": c.owner, "profile": c.profile, "path": c.path,
        "onboarding_until": c.onboarding_until,
        "charts": [s.pattern for s in c.sources.all() if s.kind == "chart"],
        "images": [s.pattern for s in c.sources.all() if s.kind == "image"],
        "clusters": sorted(where.get(c.name, ())), "decisions": decisions_by.get(c.path, 0),
    } for c in rules.components]
    learned = learning.learned(listed=rules)
    files = proposals.learned_files(learned, existing={c["path"] for c in components})
    return {
        "components": components,
        "learned": [{"tool": t, "path": f"components/{t}.yaml", "yaml": files.get(f"components/{t}.yaml", b"").decode(),
                     "rows": [r for rows in kinds.values() for r in rows]} for t, kinds in sorted(learned.items())],
        "unlisted": [{"repository": r, "clusters": sorted(cs)} for r, cs in sorted(unlisted.items())][:MAX_ROWS],
    }


# ── Quarantine ───────────────────────────────────────────────────


def quarantine_page(now=None) -> dict:
    now = now or timezone.now()
    rules = policy.current()
    longest = max((int(p.get("cooldown_days") or 0) for p in rules.profiles.values()), default=0)
    held = set(rules.entries)
    candidates = Artifact.objects.filter(kind="image").exclude(digest="")
    candidates = candidates.filter(first_seen__gte=now - timedelta(days=longest)) | candidates.filter(digest__in=held)
    running = _running()
    runs: dict[str, list] = defaultdict(list)
    by_tag = []
    for cluster, env, ns, kind, wl, repo, digest, ref in running:
        runs[digest].append({"cluster": cluster, "environment": env, "namespace": ns, "workload": f"{kind}/{wl}"})
        if ref and "@sha256:" not in ref:
            by_tag.append({"cluster": cluster, "namespace": ns, "workload": f"{kind}/{wl}", "ref": ref, "digest": digest})
    quarantined, unreleased = [], []
    for art in candidates.order_by("-first_seen")[:MAX_ROWS]:
        comp = rules.component_for("image", art.repository)
        st = quarantine.state_for(first_seen=art.first_seen, digest=art.digest, profile=rules.profile(comp),
                                  entries=rules.entries.get(art.digest, ()), now=now)
        if st.state == quarantine.RELEASED:
            continue
        allowed_in = rules.profile(comp)[1].get("allowed_in") or []
        row = {"repository": art.repository, "digest": art.digest, "version": art.version, "state": st.state,
               "until": st.until, "reason": st.reason, "profile": st.profile, "first_seen": art.first_seen,
               "component": comp.name if comp else None, "running": runs.get(art.digest, []),
               "release_yaml": proposals.quarantine_yaml("release", art.digest),
               "hold_yaml": proposals.quarantine_yaml("hold", art.digest)}
        quarantined.append(row)
        for r in row["running"]:
            if r["environment"] not in allowed_in:
                unreleased.append({**r, "repository": art.repository, "digest": art.digest, "state": st.state})
    return {"quarantined": quarantined, "unreleased": unreleased, "by_tag": by_tag[:MAX_ROWS],
            "by_tag_total": len(by_tag)}


def running_counts() -> dict[str, dict[str, int]]:
    """cluster → {unreleased, by_tag}: the metrics' values."""
    page = quarantine_page()
    out: dict[str, dict[str, int]] = defaultdict(lambda: {"unreleased": 0, "by_tag": 0})
    for r in page["unreleased"]:
        out[r["cluster"]]["unreleased"] += 1
    for r in page["by_tag"]:
        out[r["cluster"]]["by_tag"] += 1
    return dict(out)


# ── Proposals and candidate YAML ─────────────────────────────────


def _limits() -> dict:
    row = policy.state()
    return dict(row.max_days) if row and row.max_days else {}


def candidate_yaml(release_id: int) -> dict:
    """The paste-ready entries for a candidate's undecided blocking findings, and where to paste them."""
    from core.models import CandidateRelease

    rel = CandidateRelease.objects.filter(pk=release_id).first()
    if rel is None:
        return {"yaml": "", "path": "", "findings": 0}
    rules = policy.current()
    comp = (rules.component_for("chart", rel.source) if rel.kind == "chart"
            else rules.component_for("image", canonical_repo(rel.source)))
    matcher = Matcher()
    found: dict[tuple, proposals.Finding] = {}
    for f in CandidateFinding.objects.filter(image__release=rel, blocking=True).select_related("image"):
        if matcher.match({f.vuln_id, *(f.aliases or [])}, f.pkg_name, f.purl, f.image.repository, f.band):
            continue
        key = (f.vuln_id, f.purl or f.pkg_name)
        if key not in found:
            found[key] = proposals.Finding(f.vuln_id, f.purl, f.pkg_name, f.band, f.severity)
        found[key].facts.append(f"{f.severity} {f.pkg_name} {f.installed_version} in {f.image.repository}"
                                + (f", fixed in {f.fixed_version}" if f.fixed_version else ", no fix yet"))
    text = proposals.decisions_yaml(list(found.values()), limits=_limits()) if found else ""
    return {"yaml": text, "findings": len(found), "component": comp.name if comp else None,
            "path": comp.path if comp else "", "repo_url": getattr(settings, "POLICY_REPO_URL", "")}


def proposals_page(now=None) -> dict:
    now = now or timezone.now()
    today = timezone.localdate()
    rules = policy.current()
    limits = _limits()
    paths = {c.name: c.path for c in rules.components}
    blocking = [{"component": name, "path": paths.get(name, ""), "findings": fs,
                 "yaml": proposals.decisions_yaml(fs, limits=limits)}
                for name, fs in sorted(proposals.blocking_findings(rules, now=now).items())]
    expiring = list(UnitDecision.objects.filter(source=UnitDecision.Source.GIT, expires__gte=today,
                                                expires__lte=today + timedelta(days=proposals.RENEW_DAYS))
                    .order_by("expires"))
    return {"blocking": blocking, "expiring": expiring, "repo_url": getattr(settings, "POLICY_REPO_URL", "")}

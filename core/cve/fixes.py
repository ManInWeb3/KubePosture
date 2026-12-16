"""Where a unit's fix is, and when it reaches the target environment.

For each unit (one vulnerability in one package, as deployed), per image
repository it runs from, the furthest place a version without it has got to:

  in_pipeline  an image of the same repository without the finding runs in an
               environment before the unit's own on the promotion path, and
               started there after the unit's image did: it is on its way
  in_mirror    a release the gate allowed (pushed or about to be) does not have
               it, and runs nowhere yet
  blocked      a release does not have it, but the gate holds the release for
               other findings: decide those to let it through
  upstream     a fixed version exists, no release KubePosture has seen carries it
  none         nothing fixes it yet

A release counts only when its lack of the finding means something: it is not
the version the unit runs, and either it was judged after the unit was first
seen (its scan knew the vulnerability), or its package list does not hold the
unit's package, or holds it at a fixed version. A mirror never scans a copy
again, so a release judged before a vulnerability was published has no row for
it whether it is affected or not.

ETA: when the version could reach the last environment of its promotion path,
counting the soaks still ahead (core.gates.promotion_path). Deadline: first seen
plus the band's SLA. Late: the ETA is after the deadline, or the deadline has
passed with no ETA. An ETA in the past means the soaks are over and only the
promotion itself is left.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta

from django.utils import timezone

from core import gates
from core.constants import Category
from core.cve.repos import bare_purl, canonical_repo
from core.cve.units import Unit
from core.models import CandidateFinding, CandidateImage, Finding, WorkloadImageObservation
from core.osv_ranges import parse_version

_RANK = {"in_pipeline": 4, "in_mirror": 3, "blocked": 2, "upstream": 1, "none": 0}


def _runtime_images(repos: set[str]) -> dict[str, list[dict]]:
    """canonical repo → images currently running anywhere: {id, digest, tag, env, since}."""
    out: dict[str, dict[tuple, dict]] = defaultdict(dict)
    rows = (
        WorkloadImageObservation.objects.filter(currently_deployed=True)
        .values_list("image_id", "image__digest", "image__ref", "image__registry", "image__repository",
                     "workload__cluster__environment", "first_seen_at")
    )
    for image_id, digest, ref, registry, repository, env, since in rows.iterator(chunk_size=5000):
        repo = canonical_repo(f"{registry}/{repository}".strip("/"))
        if repo not in repos:
            continue
        key = (image_id, env)
        cur = out[repo].get(key)
        if cur is None or since < cur["since"]:
            out[repo][key] = {
                "id": image_id, "digest": digest, "env": env or "dev", "since": since,
                "tag": ref.rsplit(":", 1)[-1] if ":" in (ref or "").rsplit("/", 1)[-1] else "",
            }
    return {repo: list(v.values()) for repo, v in out.items()}


def _image_vulns(image_ids: set[int]) -> dict[int, set[tuple[str, str]]]:
    """image id → {(vuln_id, pkg_name)} it has; an image with no vulnerability finding at all
    is left out (never scanned, or clean: either way it proves nothing)."""
    out: dict[int, set] = defaultdict(set)
    if not image_ids:
        return out
    for image_id, vuln_id, pkg in Finding.objects.filter(
        image_id__in=image_ids, category=Category.VULNERABILITY.value,
    ).values_list("image_id", "vuln_id", "pkg_name").iterator(chunk_size=5000):
        out[image_id].add((vuln_id, pkg))
    return out


def _candidates(repos: set[str]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = defaultdict(list)
    images = list(CandidateImage.objects.filter(repository__in=repos).defer("packages").select_related("release"))
    found: dict[int, set] = defaultdict(set)
    for image_id, vuln_id, aliases, pkg in CandidateFinding.objects.filter(
        image_id__in=[i.id for i in images],
    ).values_list("image_id", "vuln_id", "aliases", "pkg_name"):
        for i in {vuln_id, *(aliases or [])}:
            found[image_id].add((i, pkg))
    for img in images:
        r = img.release
        out[img.repository].append({
            "release_id": r.id, "source": r.source, "version": r.version, "state": r.state, "tag": img.tag,
            "digest": img.digest, "image_id": img.id, "evaluated_at": r.evaluated_at,
            "due_at": r.due_at, "since": r.tagged_at or r.pushed_at or r.evaluated_at, "found": found[img.id],
        })
    return out


class _Packages:
    """Package lists of candidate images, read one at a time and only when a release's lack of a
    finding has to be proven (they are large)."""

    def __init__(self) -> None:
        self._cache: dict[int, tuple[dict, dict]] = {}

    def versions(self, image_id: int, unit: Unit) -> set[str] | None:
        """Versions the image holds of the unit's package; None when it sent no package list."""
        if image_id not in self._cache:
            packages = CandidateImage.objects.filter(pk=image_id).values_list("packages", flat=True).first() or []
            by_name: dict[str, set] = defaultdict(set)
            by_purl: dict[str, set] = defaultdict(set)
            for p in packages:
                if isinstance(p, dict):
                    by_name[p.get("name") or ""].add(p.get("version") or "")
                    by_purl[bare_purl(p.get("purl") or "")].add(p.get("version") or "")
            self._cache[image_id] = (by_name, by_purl) if packages else (None, None)
        by_name, by_purl = self._cache[image_id]
        if by_name is None:
            return None
        return set(by_name.get(unit.package, set())) | (set(by_purl.get(unit.purl, set())) if unit.purl else set())


def _is_fixed(version: str, unit: Unit) -> bool:
    """The same string as a fixed version, or a semver at or above the highest one."""
    if not version or not unit.fixed_versions:
        return False
    if version in unit.fixed_versions:
        return True
    mine, fixes = parse_version(version), [parse_version(v) for v in unit.fixed_versions]
    return mine is not None and all(fixes) and mine >= max(fixes)


def _proves_fix(c: dict, unit: Unit, packages: _Packages) -> bool:
    """A candidate without the finding: does that say it is not affected?"""
    if unit.first_seen and c["evaluated_at"] >= unit.first_seen:
        return True
    held = packages.versions(c["image_id"], unit)
    return held is not None and all(_is_fixed(v, unit) for v in held)


def _has(found: set, unit: Unit) -> bool:
    return any((i, unit.package) in found for i in unit.ids)


def _eta(location: dict, repo: str, now: datetime) -> datetime | None:
    steps = gates.promotion_path(repo)
    soaks = [s["soak"] or timedelta(0) for s in steps[:-1]]
    if location["where"] == "in_pipeline":
        envs = [s["env"] for s in steps]
        if location["env"] not in envs:
            return None
        idx = envs.index(location["env"])
        if idx == len(envs) - 1:
            return location["since"]
        return location["since"] + sum(soaks[idx:], timedelta(0))
    if location["where"] == "in_mirror":
        start = location.get("due_at") or location.get("since") or now
        return start + sum(soaks, timedelta(0))
    return None


def fix_locations(units: list[Unit], *, now: datetime | None = None) -> dict[str, dict]:
    """unit key → {where, version, env, eta, deadline, late, overdue, pending, by_image: [...]}."""
    now = now or timezone.now()
    repos = {canonical_repo(i["repository"]) for u in units for i in u.images}
    runtime = _runtime_images(repos)
    vulns = _image_vulns({img["id"] for imgs in runtime.values() for img in imgs})
    cands = _candidates(repos)
    packages = _Packages()
    out = {}
    for u in units:
        deployed = {i["digest"] for i in u.images}
        by_image = []
        for repo in sorted({canonical_repo(i["repository"]) for i in u.images}):
            best = {"repository": repo, "where": "upstream" if u.fixed_versions else "none",
                    "version": (u.fixed_versions or [""])[0], "env": "", "since": None}
            order = {s["env"]: n for n, s in enumerate(gates.promotion_path(repo))}
            mine = [img for img in runtime.get(repo, []) if img["digest"] in deployed]
            running = {img["tag"] for img in mine if img["tag"]}
            started = min((img["since"] for img in mine), default=None)
            # The furthest environment the unit runs in: the fix has to get there.
            target = max((order.get(w["environment"], -1) for w in u.workloads), default=-1)
            for img in runtime.get(repo, []):
                if img["digest"] in deployed or img["id"] not in vulns or _has(vulns[img["id"]], u):
                    continue
                # On its way means: earlier on the path than the unit, and newer than what the unit runs.
                if order.get(img["env"], -1) >= target or (started and img["since"] <= started):
                    continue
                cand = {"repository": repo, "where": "in_pipeline", "version": img["tag"], "env": img["env"],
                        "since": img["since"]}
                if _RANK["in_pipeline"] > _RANK[best["where"]] or (
                    best["where"] == "in_pipeline" and order.get(img["env"], -1) > order.get(best["env"], -1)
                ):
                    best = cand
            for c in cands.get(repo, []):
                if _has(c["found"], u) or c["tag"] in running or (c["digest"] and c["digest"] in deployed):
                    continue
                where = "blocked" if c["state"] == "blocked" else "in_mirror" if c["state"] in (
                    "quarantine", "tagged", "allowed") else ""
                if where and _RANK[where] > _RANK[best["where"]] and _proves_fix(c, u, packages):
                    best = {"repository": repo, "where": where, "version": c["version"], "env": "",
                            "since": c["since"], "due_at": c["due_at"], "release_id": c["release_id"],
                            "state": c["state"]}
            best["eta"] = _eta(best, repo, now)
            by_image.append(best)
        # The unit is fixed when every repository's fix has arrived: the latest ETA counts.
        worst = min(by_image, key=lambda b: (_RANK[b["where"]], -(b["eta"].timestamp() if b["eta"] else 0)))
        etas = [b["eta"] for b in by_image]
        eta = max(etas) if etas and all(etas) else None
        limit = gates.sla(u.band)
        deadline = u.first_seen + limit if u.first_seen and limit else None
        out[u.key] = {
            "where": worst["where"], "version": worst["version"], "env": worst.get("env", ""),
            "eta": eta, "pending": bool(eta and eta <= now), "deadline": deadline,
            "overdue": bool(deadline and deadline < now),
            # Past the deadline with no ETA is late too: nothing says the fix is coming.
            "late": bool(deadline and (eta > deadline if eta else deadline < now)),
            "by_image": [{k: v for k, v in b.items() if k != "since"} for b in by_image],
        }
    return out


def as_json(loc: dict) -> dict:
    def iso(v):
        return v.isoformat() if hasattr(v, "isoformat") else v

    return {k: ([{kk: iso(vv) for kk, vv in b.items()} for b in v] if k == "by_image" else iso(v))
            for k, v in loc.items()}

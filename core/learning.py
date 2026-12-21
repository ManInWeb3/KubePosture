"""Learning: which tools run where they come from, for the policy repository's first commit.

After each inventory import (core.services.ingest) and each recorded gate request:
- images: the upstream repository of every image running (core.cve.repos.canonical_repo),
  grouped into a tool by the pod label `app.kubernetes.io/name`, then `app.kubernetes.io/instance`,
  then the workload name; each digest is also a sighting in the quarantine ledger;
- charts: Argo CD `Application`s and Flux `HelmRelease`s (with their `HelmRepository` /
  `OCIRepository`) the importer sends (`learn.gitops`), joined to the images by destination
  namespace + `app.kubernetes.io/instance`; the gate's chart requests; and where neither knows
  the repository, the `helm.sh/chart` label, by name only (written `charts: [TODO]`).

`LearnedSource` is never a permission: it only feeds `init_policy_repo`, the "Learned sources"
proposal and the Sources page. docs/supply-chain-policy.md.
"""
from __future__ import annotations

import logging
import re
from collections import defaultdict

from django.db import transaction
from django.utils import timezone

from core.cve import quarantine
from core.cve.repos import canonical_repo
from core.models import Artifact, LearnedSource, WorkloadImageObservation

log = logging.getLogger("core.learning")

GITOPS_KINDS = ("Application", "HelmRelease", "HelmRepository", "OCIRepository")
_TOOL = re.compile(r"[^a-z0-9._-]+")
_CHART_LABEL_VERSION = re.compile(r"-v?\d+(\.\d+)*([.+-][0-9A-Za-z.+-]*)?$")


def tool_name(value: str) -> str:
    """A component file name: lower case, [a-z0-9._-], at most 63 characters."""
    name = _TOOL.sub("-", (value or "").strip().lower()).strip("-._")
    return name[:63] or "unnamed"


def tool_for(labels: dict, workload_name: str) -> str:
    labels = labels or {}
    return tool_name(labels.get("app.kubernetes.io/name") or labels.get("app.kubernetes.io/instance") or workload_name)


def chart_from_label(value: str) -> str:
    """`helm.sh/chart: cert-manager-v1.16.2` → cert-manager."""
    return _CHART_LABEL_VERSION.sub("", (value or "").strip())


def _join(base: str, chart: str) -> str:
    return f"{base.rstrip('/')}/{chart}" if chart else base.rstrip("/")


def gitops_charts(items: list[dict]) -> list[dict]:
    """[{chart, version, namespace, release}] from Argo CD and Flux objects; unknown shapes are skipped."""
    repos: dict[tuple[str, str, str], str] = {}
    for it in items:
        if it.get("kind") in ("HelmRepository", "OCIRepository"):
            meta = it.get("metadata") or {}
            url = ((it.get("spec") or {}).get("url") or "").strip()
            if url:
                repos[(it["kind"], meta.get("namespace") or "", meta.get("name") or "")] = url
    out = []
    for it in items:
        meta, spec = it.get("metadata") or {}, it.get("spec") or {}
        if it.get("kind") == "Application":
            dest = (spec.get("destination") or {}).get("namespace") or ""
            sources = list(spec.get("sources") or []) or ([spec["source"]] if spec.get("source") else [])
            for s in sources:
                if not isinstance(s, dict) or not s.get("chart") or not s.get("repoURL"):
                    continue
                release = ((s.get("helm") or {}).get("releaseName")) or meta.get("name") or ""
                out.append({"chart": _join(s["repoURL"], s["chart"]), "version": str(s.get("targetRevision") or ""),
                            "namespace": dest, "release": release, "name": s["chart"]})
        elif it.get("kind") == "HelmRelease":
            ns = meta.get("namespace") or ""
            target = spec.get("targetNamespace") or ns
            release = spec.get("releaseName") or meta.get("name") or ""
            history = ((it.get("status") or {}).get("history") or [{}])[0] or {}
            chart_spec = ((spec.get("chart") or {}).get("spec")) or {}
            ref = chart_spec.get("sourceRef") or spec.get("chartRef") or {}
            url = repos.get((ref.get("kind") or "", ref.get("namespace") or ns, ref.get("name") or ""))
            if not url:
                continue
            name = chart_spec.get("chart") or ""
            if ref.get("kind") == "HelmRepository" and not name:
                continue
            out.append({"chart": _join(url, name) if ref.get("kind") == "HelmRepository" else url,
                        "version": str(history.get("chartVersion") or chart_spec.get("version") or ""),
                        "namespace": target, "release": release,
                        "name": name or url.rstrip("/").rsplit("/", 1)[-1]})
    return out


def _upsert(found: dict[tuple[str, str, str], tuple[str, set[str]]], now) -> int:
    """found: (tool, kind, pattern) → (via, clusters). → new rows."""
    if not found:
        return 0
    with transaction.atomic():
        existing = {(r.tool, r.kind, r.pattern): r for r in LearnedSource.objects.select_for_update().filter(
            tool__in={k[0] for k in found}, pattern__in={k[2] for k in found})}
        new, changed = [], []
        for key, (via, clusters) in found.items():
            row = existing.get(key)
            if row is None:
                new.append(LearnedSource(tool=key[0], kind=key[1], pattern=key[2][:512], via=via,
                                         clusters=sorted(clusters), first_seen=now, last_seen=now))
                continue
            row.last_seen = now
            row.clusters = sorted(set(row.clusters or []) | clusters)
            # A repository learned from a chart label only is improved by a better source.
            if row.via == LearnedSource.Via.LABEL and via != LearnedSource.Via.LABEL:
                row.via = via
            changed.append(row)
        LearnedSource.objects.bulk_create(new, ignore_conflicts=True)
        LearnedSource.objects.bulk_update(changed, ["last_seen", "clusters", "via"])
    return len(new)


def learn_import(cluster, workloads, gitops_items: list[dict], *, since, now=None) -> dict:
    """After an inventory envelope: its running images (the observations this import touched, from
    `since`, its start: the reap marks them deployed only at the end) and its GitOps chart sources."""
    now = now or timezone.now()
    ids = [w.id for w in workloads]
    found: dict = {}
    sightings = []
    by_release: dict[tuple[str, str], str] = {}
    labelled: dict[str, str] = {}
    rows = (WorkloadImageObservation.objects.filter(workload_id__in=ids, last_seen_at__gte=since)
            .values_list("workload__name", "workload__labels", "workload__namespace__name",
                         "image__registry", "image__repository", "image__digest", "image__ref"))
    for wname, labels, ns, registry, repository, digest, ref in rows.iterator(chunk_size=2000):
        repo = canonical_repo(f"{registry}/{repository}".strip("/") or ref)
        tool = tool_for(labels, wname)
        found[(tool, "image", repo)] = (LearnedSource.Via.IMPORT, {cluster.name})
        tag = ref.split("@", 1)[0].rpartition("/")[2].partition(":")[2] if ref else ""
        sightings.append((repo, digest, tag))
        labels = labels or {}
        if labels.get("app.kubernetes.io/instance"):
            by_release.setdefault((ns, labels["app.kubernetes.io/instance"]), tool)
        if labels.get("helm.sh/chart"):
            labelled.setdefault(tool, chart_from_label(labels["helm.sh/chart"]))
    charts = gitops_charts(gitops_items)
    known_tools = set()
    for c in charts:
        tool = by_release.get((c["namespace"], c["release"])) or tool_name(c["name"])
        known_tools.add(tool)
        found[(tool, "chart", c["chart"])] = (LearnedSource.Via.GITOPS, {cluster.name})
        if c["version"]:
            from core.policy import _chart_key

            quarantine.sight("chart", _chart_key(c["chart"]), version=c["version"], via=Artifact.Via.IMPORT,
                             where=cluster.name, now=now)
    for tool, chart in labelled.items():
        if tool not in known_tools and chart:
            found.setdefault((tool, "chart", chart), (LearnedSource.Via.LABEL, {cluster.name}))
    new_digests = quarantine.sight_images(sightings, via=Artifact.Via.IMPORT, where=cluster.name, now=now)
    new_sources = _upsert(found, now)
    return {"sources": len(found), "new_sources": new_sources, "new_digests": new_digests, "charts": len(charts)}


def learn_gate(req: dict, *, now=None) -> int:
    """A recorded gate request: its chart (or image) and image repositories, under the release's tool."""
    now = now or timezone.now()
    if req["kind"] == "chart":
        tool = tool_name(req["source"].rstrip("/").rsplit("/", 1)[-1])
    else:
        tool = tool_name(canonical_repo(req["source"]).rsplit("/", 1)[-1])
    found: dict = {}
    if req["kind"] == "chart":
        found[(tool, "chart", req["source"].rstrip("/"))] = (LearnedSource.Via.GATE, set())
    for img in req["images"]:
        found[(tool, "image", canonical_repo(img["repository"]))] = (LearnedSource.Via.GATE, set())
    return _upsert(found, now)


def learned(*, listed=None) -> dict[str, dict[str, list[LearnedSource]]]:
    """tool → kind → rows; `listed`: a Rules (core.policy) whose listed sources are left out."""
    out: dict = defaultdict(lambda: defaultdict(list))
    for row in LearnedSource.objects.all():
        if listed is not None and row.via != LearnedSource.Via.LABEL and listed.allowed(row.kind, row.pattern):
            continue
        out[row.tool][row.kind].append(row)
    return {t: dict(k) for t, k in out.items()}

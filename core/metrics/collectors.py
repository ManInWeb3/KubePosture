"""Custom Prometheus collector for KubePosture business gauges.

All gauges are wrapped in a TTL cache (see ``core.metrics.registry``)
so the scrape rate decouples from the DB-query rate.
"""
from __future__ import annotations

from django.db.models import Count, Min, Q
from django.utils import timezone
from prometheus_client.core import GaugeMetricFamily

from core.constants import ImportMarkState, IngestQueueStatus
from core.models import (
    Cluster,
    ImportMark,
    IngestQueue,
    Namespace,
    OsvAdvisory,
    SbomComponent,
    Workload,
)
from core.services.inventory import default_finding_qs, restrict_to_currently_deployed_images

from .registry import cached, cve_ttl_seconds, queue_ttl_seconds


def _findings_live():
    """What the findings page lists: open findings on currently-deployed
    images (plus image-less ones). A finding on an image the workload has
    rolled away from is not open any more, even while its `last_seen` is
    still ahead of the cluster's inventory anchor."""
    return restrict_to_currently_deployed_images(default_finding_qs(include_muted=False))


def _findings_open():
    rows = (
        _findings_live()
        .values("cluster__name", "workload__namespace__name", "effective_priority")
        .annotate(n=Count("id"))
    )
    return [
        (
            r["cluster__name"] or "",
            r["workload__namespace__name"] or "_cluster_scoped",
            r["effective_priority"],
            r["n"],
        )
        for r in rows
    ]


def _findings_by_category():
    rows = (
        _findings_live()
        .values("cluster__name", "category", "source")
        .annotate(n=Count("id"))
    )
    return [
        (r["cluster__name"] or "", r["category"], r["source"], r["n"])
        for r in rows
    ]


def _workloads_total():
    rows = (
        Workload.objects.filter(deployed=True)
        .values("cluster__name", "namespace__name", "kind")
        .annotate(n=Count("id"))
    )
    return [
        (r["cluster__name"], r["namespace__name"], r["kind"], r["n"]) for r in rows
    ]


def _workloads_publicly_exposed():
    rows = (
        Workload.objects.filter(deployed=True, publicly_exposed=True)
        .values("cluster__name", "namespace__name")
        .annotate(n=Count("id"))
    )
    return [(r["cluster__name"], r["namespace__name"], r["n"]) for r in rows]


def _namespaces_total():
    rows = (
        Namespace.objects.filter(active=True)
        .values("cluster__name", "internet_exposed")
        .annotate(n=Count("id"))
    )
    return [
        (r["cluster__name"], "true" if r["internet_exposed"] else "false", r["n"])
        for r in rows
    ]


def _clusters_total():
    rows = Cluster.objects.values("environment").annotate(n=Count("id"))
    return [(r["environment"], r["n"]) for r in rows]


def _ingest_queue_depth():
    """Every status, 0 when empty — an absent row used to mean an absent
    series, so the drained queue showed up as gaps instead of 0."""
    counts = dict.fromkeys(IngestQueueStatus.values, 0)
    for r in IngestQueue.objects.values("status").annotate(n=Count("id")):
        counts[r["status"]] = r["n"]
    return list(counts.items())


def _ingest_queue_oldest_age_seconds():
    """Age of the oldest row per status. The queue only holds in-flight
    work now (rows are deleted at reap), so a growing `pending` age means
    the worker isn't keeping up or an import can't be claimed."""
    now = timezone.now()
    ages = dict.fromkeys(IngestQueueStatus.values, 0.0)  # empty status → 0, not absent
    for r in IngestQueue.objects.values("status").annotate(oldest=Min("created_at")):
        ages[r["status"]] = (now - r["oldest"]).total_seconds()
    return list(ages.items())


def _import_scan_coverage_ratio():
    """matched / expected from the newest committed, non-discarded mark
    per (cluster, kind) that reported a coverage denominator."""
    rows = (
        ImportMark.objects
        .filter(
            coverage_expected__gt=0,
            state__in=[ImportMarkState.DRAINING.value, ImportMarkState.REAPED.value],
            discard_reason="",
        )
        .order_by("cluster__name", "kind", "-started_at")
        .distinct("cluster__name", "kind")
        .values_list("cluster__name", "kind", "coverage_expected", "coverage_matched")
    )
    return [
        (cluster, kind, (matched or 0) / expected)
        for cluster, kind, expected, matched in rows
    ]


def _inventory_age_seconds():
    now = timezone.now()
    return [
        (c.name, (now - c.last_complete_inventory_at).total_seconds())
        for c in Cluster.objects.only("name", "last_complete_inventory_at")
        if c.last_complete_inventory_at is not None
    ]


def _sbom_components_total():
    """Rows of the SBOM inventory by purl type (every image, not only the
    deployed ones): the size of what the OSV matcher walks."""
    rows = SbomComponent.objects.values("ecosystem").annotate(n=Count("id"))
    return [(r["ecosystem"] or "", r["n"]) for r in rows]


def _osv_advisories_total():
    rows = (
        OsvAdvisory.objects.values("ecosystem")
        .annotate(n=Count("osv_id"), withdrawn=Count("osv_id", filter=Q(withdrawn_at__isnull=False)))
    )
    out = []
    for r in rows:
        out.append((r["ecosystem"], "false", r["n"] - r["withdrawn"]))
        out.append((r["ecosystem"], "true", r["withdrawn"]))
    return out


_URGENT_BANDS = ("immediate", "out_of_band")


def _cve_units():
    """Deployed Immediate / OOB units per cluster, by decision and fix location.

    decision: decided (a decision in force covers every image the unit runs from),
    pending (one waits for approval), none. fix: where the fix is (core.cve.fixes).
    late: its ETA is after the band's deadline, or the deadline has passed with no fix in sight.
    """
    from core.cve.decisions import Matcher, pending
    from core.cve.fixes import fix_locations
    from core.cve.repos import canonical_repo, repo_matches
    from core.cve.units import build_units

    units = build_units({"band": list(_URGENT_BANDS)})
    if not units:
        return []
    matcher = Matcher()
    waiting: dict[str, list] = {}
    for d in pending({u.key for u in units}):
        waiting.setdefault(d.unit_key, []).append(d)
    fixes = fix_locations(units)
    counts: dict[tuple, int] = {}
    for u in units:
        repos = {canonical_repo(i["repository"]) for i in u.images}
        # At the unit's band now: a decision made when it scored lower no longer counts.
        decided = bool(repos) and all(matcher.match(u.ids, u.package, u.purl, r, u.band) for r in repos)
        is_pending = any(repo_matches(d.images, r) for d in waiting.get(u.key, []) for r in repos)
        decision = "decided" if decided else "pending" if is_pending else "none"
        loc = fixes.get(u.key, {})
        for cluster in sorted({w["cluster"] for w in u.workloads}):
            key = (u.band, cluster, decision, loc.get("where", "none"), "true" if loc.get("late") else "false")
            counts[key] = counts.get(key, 0) + 1
    return [(*k, n) for k, n in sorted(counts.items())]


def _cve_decisions_expiring():
    """Decisions in force that expire within 7 days, by band at decision time."""
    from datetime import timedelta

    from core.cve.decisions import in_force

    soon = timezone.localdate() + timedelta(days=7)
    counts: dict[str, int] = {}
    for d in in_force():
        if d.expires <= soon:
            counts[d.band or "unknown"] = counts.get(d.band or "unknown", 0) + 1
    return sorted(counts.items())


def _gate_candidates():
    from core.models import CandidateRelease

    return list(CandidateRelease.objects.values_list("state").annotate(n=Count("id")).order_by("state"))


def _gate_blocked_oldest_seconds():
    from core.models import CandidateRelease

    oldest = CandidateRelease.objects.filter(state="blocked").aggregate(m=Min("blocked_since"))["m"]
    return (timezone.now() - oldest).total_seconds() if oldest else 0.0


def _gate_break_glass():
    """1 while releases evaluated in the last 26 h came through the mirror's break-glass mode."""
    from datetime import timedelta

    from core.models import CandidateRelease

    since = timezone.now() - timedelta(hours=26)
    return 1.0 if CandidateRelease.objects.filter(break_glass=True, evaluated_at__gte=since).exists() else 0.0


def _gate_learning():
    from core import policy

    return 0.0 if policy.mode() == "enforce" else 1.0


def _policy_sync_age_seconds():
    """Seconds since the last sync that applied a commit; -1 when none ever did."""
    from core import policy

    row = policy.state()
    return (timezone.now() - row.synced_at).total_seconds() if row and row.synced_at else -1.0


def _policy_sync_failing():
    from core import policy

    row = policy.state()
    return 1.0 if row and row.error else 0.0


def _quarantine_running():
    from core.policy_pages import running_counts

    return sorted(running_counts().items())


_METRIC_DESCRIPTORS = (
    ("kubeposture_findings_open",
     "Open findings (excludes accepted / false-positive overlays).",
     ["cluster", "namespace", "effective_priority"]),
    ("kubeposture_findings_open_by_category",
     "Open findings grouped by category and source.",
     ["cluster", "category", "source"]),
    ("kubeposture_workloads_total",
     "Currently deployed workloads.",
     ["cluster", "namespace", "kind"]),
    ("kubeposture_workloads_publicly_exposed",
     "Deployed workloads backed by external Ingress or non-internal LoadBalancer.",
     ["cluster", "namespace"]),
    ("kubeposture_namespaces_total",
     "Active namespaces, sliced by exposure rollup.",
     ["cluster", "internet_exposed"]),
    ("kubeposture_clusters_total",
     "Registered clusters by environment.",
     ["environment"]),
    ("kubeposture_ingest_queue_depth",
     "Items in the ingest queue, by status.",
     ["status"]),
    ("kubeposture_ingest_queue_oldest_age_seconds",
     "Age of the oldest ingest queue item, by status.",
     ["status"]),
    ("kubeposture_import_scan_coverage_ratio",
     "Importer-reported scan coverage (matched / expected) of the latest committed import, per cluster and kind.",
     ["cluster", "kind"]),
    ("kubeposture_last_inventory_age_seconds",
     "Seconds since the most recent complete inventory cycle, per cluster.",
     ["cluster"]),
    ("kubeposture_sbom_components_total",
     "SBOM component rows by purl type (all images).",
     ["ecosystem"]),
    ("kubeposture_osv_advisories_total",
     "OSV vulnerability advisories held, by OSV ecosystem and withdrawn flag.",
     ["ecosystem", "withdrawn"]),
    ("kubeposture_cve_units",
     "Deployed Immediate / OOB vulnerability units, by decision, fix location and lateness.",
     ["band", "cluster", "decision", "fix", "late"]),
    ("kubeposture_cve_decisions_expiring",
     "Decisions in force that expire within 7 days, by band.",
     ["band"]),
    ("kubeposture_gate_candidates",
     "Candidate releases the mirror gate has seen, by state.",
     ["state"]),
    ("kubeposture_gate_candidates_blocked_oldest_seconds",
     "Age of the oldest blocked candidate release (0 when none).",
     []),
    ("kubeposture_gate_break_glass",
     "1 when a release evaluated in the last 26 h came through break-glass.",
     []),
    ("kubeposture_gate_learning",
     "1 while the gate is in learning mode (nothing blocks), 0 in enforce.",
     []),
    ("kubeposture_policy_sync_age_seconds",
     "Seconds since the policy repository was last applied (-1: never).",
     []),
    ("kubeposture_policy_sync_failing",
     "1 when the last policy sync kept the previous state because the repository failed.",
     []),
    ("kubeposture_quarantine_running_unreleased",
     "Workloads running a quarantined or held digest outside its profile's allowed_in, per cluster.",
     ["cluster"]),
    ("kubeposture_quarantine_running_by_tag",
     "Workloads whose image reference has no digest, per cluster.",
     ["cluster"]),
)


class KubePostureCollector:
    """Yields KubePosture business gauges; safe to register on any registry."""

    def describe(self):
        # Without describe(), REGISTRY.register() falls back to calling collect()
        # for name discovery — which would hit the DB at URL-config time, before
        # migrations have run. Yield empty families so registration only learns
        # the names.
        for name, doc, labels in _METRIC_DESCRIPTORS:
            yield GaugeMetricFamily(name, doc, labels=labels)

    def collect(self):
        g = GaugeMetricFamily(
            "kubeposture_findings_open",
            "Open findings (excludes accepted / false-positive overlays).",
            labels=["cluster", "namespace", "effective_priority"],
        )
        for cluster, namespace, priority, n in cached("findings_open", _findings_open):
            g.add_metric([cluster, namespace, priority], n)
        yield g

        g = GaugeMetricFamily(
            "kubeposture_findings_open_by_category",
            "Open findings grouped by category and source.",
            labels=["cluster", "category", "source"],
        )
        for cluster, category, source, n in cached(
            "findings_by_category", _findings_by_category
        ):
            g.add_metric([cluster, category, source], n)
        yield g

        g = GaugeMetricFamily(
            "kubeposture_workloads_total",
            "Currently deployed workloads.",
            labels=["cluster", "namespace", "kind"],
        )
        for cluster, namespace, kind, n in cached("workloads_total", _workloads_total):
            g.add_metric([cluster, namespace, kind], n)
        yield g

        g = GaugeMetricFamily(
            "kubeposture_workloads_publicly_exposed",
            "Deployed workloads backed by external Ingress or non-internal LoadBalancer.",
            labels=["cluster", "namespace"],
        )
        for cluster, namespace, n in cached(
            "workloads_publicly_exposed", _workloads_publicly_exposed
        ):
            g.add_metric([cluster, namespace], n)
        yield g

        g = GaugeMetricFamily(
            "kubeposture_namespaces_total",
            "Active namespaces, sliced by exposure rollup.",
            labels=["cluster", "internet_exposed"],
        )
        for cluster, exposed, n in cached("namespaces_total", _namespaces_total):
            g.add_metric([cluster, exposed], n)
        yield g

        g = GaugeMetricFamily(
            "kubeposture_clusters_total",
            "Registered clusters by environment.",
            labels=["environment"],
        )
        for env, n in cached("clusters_total", _clusters_total):
            g.add_metric([env], n)
        yield g

        g = GaugeMetricFamily(
            "kubeposture_ingest_queue_depth",
            "Items in the ingest queue, by status.",
            labels=["status"],
        )
        for status, n in cached("ingest_queue_depth", _ingest_queue_depth, ttl=queue_ttl_seconds()):
            g.add_metric([status], n)
        yield g

        g = GaugeMetricFamily(
            "kubeposture_ingest_queue_oldest_age_seconds",
            "Age of the oldest ingest queue item, by status.",
            labels=["status"],
        )
        for status, age in cached("ingest_queue_oldest_age", _ingest_queue_oldest_age_seconds, ttl=queue_ttl_seconds()):
            g.add_metric([status], age)
        yield g

        g = GaugeMetricFamily(
            "kubeposture_import_scan_coverage_ratio",
            "Importer-reported scan coverage (matched / expected) of the latest committed import, per cluster and kind.",
            labels=["cluster", "kind"],
        )
        for cluster, kind, ratio in cached("import_scan_coverage", _import_scan_coverage_ratio):
            g.add_metric([cluster, kind], ratio)
        yield g

        g = GaugeMetricFamily(
            "kubeposture_last_inventory_age_seconds",
            "Seconds since the most recent complete inventory cycle, per cluster.",
            labels=["cluster"],
        )
        for cluster, age in cached("inventory_age_seconds", _inventory_age_seconds):
            g.add_metric([cluster], age)
        yield g

        g = GaugeMetricFamily(
            "kubeposture_sbom_components_total",
            "SBOM component rows by purl type (all images).",
            labels=["ecosystem"],
        )
        for ecosystem, n in cached("sbom_components_total", _sbom_components_total):
            g.add_metric([ecosystem], n)
        yield g

        g = GaugeMetricFamily(
            "kubeposture_osv_advisories_total",
            "OSV vulnerability advisories held, by OSV ecosystem and withdrawn flag.",
            labels=["ecosystem", "withdrawn"],
        )
        for ecosystem, withdrawn, n in cached("osv_advisories_total", _osv_advisories_total):
            g.add_metric([ecosystem, withdrawn], n)
        yield g

        ttl = cve_ttl_seconds()
        g = _family("kubeposture_cve_units")
        for band, cluster, decision, fix, late, n in cached("cve_units", _cve_units, ttl=ttl):
            g.add_metric([band, cluster, decision, fix, late], n)
        yield g

        g = _family("kubeposture_cve_decisions_expiring")
        for band, n in cached("cve_decisions_expiring", _cve_decisions_expiring):
            g.add_metric([band], n)
        yield g

        g = _family("kubeposture_gate_candidates")
        for state, n in cached("gate_candidates", _gate_candidates, ttl=queue_ttl_seconds()):
            g.add_metric([state], n)
        yield g

        g = _family("kubeposture_gate_candidates_blocked_oldest_seconds")
        g.add_metric([], cached("gate_blocked_oldest", _gate_blocked_oldest_seconds, ttl=queue_ttl_seconds()))
        yield g

        g = _family("kubeposture_gate_break_glass")
        g.add_metric([], cached("gate_break_glass", _gate_break_glass, ttl=queue_ttl_seconds()))
        yield g

        g = _family("kubeposture_gate_learning")
        g.add_metric([], cached("gate_learning", _gate_learning, ttl=queue_ttl_seconds()))
        yield g

        g = _family("kubeposture_policy_sync_age_seconds")
        g.add_metric([], cached("policy_sync_age", _policy_sync_age_seconds, ttl=queue_ttl_seconds()))
        yield g

        g = _family("kubeposture_policy_sync_failing")
        g.add_metric([], cached("policy_sync_failing", _policy_sync_failing, ttl=queue_ttl_seconds()))
        yield g

        running = cached("quarantine_running", _quarantine_running, ttl=cve_ttl_seconds())
        g = _family("kubeposture_quarantine_running_unreleased")
        for cluster, n in running:
            g.add_metric([cluster], n["unreleased"])
        yield g
        g = _family("kubeposture_quarantine_running_by_tag")
        for cluster, n in running:
            g.add_metric([cluster], n["by_tag"])
        yield g


def _family(name: str) -> GaugeMetricFamily:
    for n, doc, labels in _METRIC_DESCRIPTORS:
        if n == name:
            return GaugeMetricFamily(n, doc, labels=labels)
    raise KeyError(name)

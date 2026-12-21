"""Urgency scorer — pure decision tree for Finding.effective_priority.

`score(finding)` is the editable function (decision tree per
docs/urgency-decision-tree.md). `recompute_ids(ids)` is the chunked
bulk fan-out path used by the reaper, enrichment and the admin /
management-command triggers; `apply_score` is the in-memory variant
ingest uses while it upserts a Finding anyway.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from django.db import transaction

from core.constants import Category, Environment, PriorityBand, Severity
from core.models import Finding
from core.signals import (
    HOST_ESCAPE_SIGNALS,
    PRIV_ESCALATION_SIGNALS,
    RBAC_ELEVATION_SIGNALS,
)

# Bump whenever score() changes what it returns: every gate verdict carries it, so a
# verdict that changed with the scorer can be told apart from one that changed with the data.
SCORER_VERSION = "urgency-v2"

# The allowPrivilegeEscalation signals (unset = the Kubernetes default).
ALLOW_PRIV_ESC_SIGNALS = frozenset({"kyverno:disallow-privilege-escalation", "ksv:KSV-0001"})


@dataclass(frozen=True)
class PriorityResult:
    band: str  # PriorityBand value
    reasons: tuple[str, ...]


# ── Defaults / null-safety helpers ────────────────────────────────

def _epss(finding: Finding) -> float:
    return float(finding.epss_percentile or 0.0)


def _is_exposed(workload, namespace) -> bool:
    """SSVC exposure check: True when the workload is `open`
    (internet-reachable via external LB / non-internal Ingress, or its
    namespace's rollup of the same). False does NOT mean isolated —
    under v1 it means `controlled` (cluster-network-reachable, no
    NetPol-enforced isolation). The decision tree's non-exposed
    branches treat False as controlled, not small. A future revision
    that detects deny-all NetPol + no listening port can introduce a
    `small` lane below this.
    """
    if workload is None:
        return False
    if workload.publicly_exposed:
        return True
    if namespace is not None and namespace.internet_exposed:
        return True
    return False


def _active_signal_ids(workload) -> set[str]:
    """All signal_ids on this workload with currently_active=true."""
    if workload is None:
        return set()
    # signals is a related manager prefetched by callers.
    return {s.signal_id for s in workload.signals.all() if s.currently_active}


# ── The editable scoring function ─────────────────────────────────

def score(finding: Finding) -> PriorityResult:
    """v1 decision tree. Pure: no DB I/O beyond preloaded relations."""
    # Supply-chain IoC matches short-circuit to Immediate. Placed before
    # KEV so the reason chip reads "supply-chain" if both flags ever
    # combine on the same row.
    if finding.category == Category.SUPPLY_CHAIN.value:
        return PriorityResult(PriorityBand.IMMEDIATE.value, ("supply-chain",))
    # KEV short-circuits to Immediate.
    if finding.kev_listed:
        return PriorityResult(PriorityBand.IMMEDIATE.value, ("KEV",))

    severity = finding.severity
    epss = _epss(finding)

    # Cluster-scoped finding (e.g. ClusterRole RBAC) — no workload.
    # Cluster-scoped findings cap at OutOfBand in v1; the absence of
    # a workload context means we can't reason about exposure or
    # escalation, so we deliberately don't promote to Immediate.
    if finding.workload_id is None:
        env = (finding.cluster.environment or Environment.DEV.value) if finding.cluster else Environment.DEV.value
        if severity == Severity.CRITICAL.value:
            return PriorityResult(
                PriorityBand.OUT_OF_BAND.value,
                ("critical", "cluster-scoped", env),
            )
        if severity == Severity.HIGH.value and env == Environment.PROD.value:
            return PriorityResult(
                PriorityBand.OUT_OF_BAND.value,
                ("high", "cluster-scoped", "prod"),
            )
        return PriorityResult(PriorityBand.SCHEDULED.value, ("cluster-scoped",))

    workload = finding.workload
    namespace = workload.namespace
    cluster = workload.cluster
    env = cluster.environment or Environment.DEV.value

    is_exposed = _is_exposed(workload, namespace)
    signal_ids = _active_signal_ids(workload)

    has_host_escape = bool(signal_ids & HOST_ESCAPE_SIGNALS)
    has_rbac_elevation = bool(signal_ids & RBAC_ELEVATION_SIGNALS)
    # allowPrivilegeEscalation unset is the Kubernetes default, so on its
    # own it marks nearly every workload: it counts only with exposure.
    # Other privilege-escalation signals (risky capabilities) count alone.
    has_priv_escalation = bool((signal_ids & PRIV_ESCALATION_SIGNALS) - ALLOW_PRIV_ESC_SIGNALS) \
        or (is_exposed and bool(signal_ids & ALLOW_PRIV_ESC_SIGNALS))
    has_escalation = has_host_escape or has_rbac_elevation or has_priv_escalation

    # Highest band — Immediate
    if severity in (Severity.CRITICAL.value, Severity.HIGH.value) and epss >= 0.9 \
            and is_exposed and env == Environment.PROD.value:
        return PriorityResult(
            PriorityBand.IMMEDIATE.value,
            ("severity", "EPSS>=0.9", "exposed", "prod"),
        )

    if severity == Severity.CRITICAL.value and is_exposed and env == Environment.PROD.value:
        return PriorityResult(
            PriorityBand.IMMEDIATE.value,
            ("critical", "exposed", "prod"),
        )

    # Critical in a sensitive-data namespace is OOB regardless of env.
    # Placed ahead of the EPSS / critical-prod / high-exposed lanes so
    # the sensitive-ns reason wins over the generic prod/EPSS reasons
    # at the same band, and so non-prod critical+sensitive cases don't
    # fall through to SCHEDULED.
    if severity == Severity.CRITICAL.value \
            and namespace is not None and namespace.contains_sensitive_data:
        return PriorityResult(
            PriorityBand.OUT_OF_BAND.value,
            ("critical", "sensitive-ns"),
        )

    # Out-of-cycle
    if severity in (Severity.CRITICAL.value, Severity.HIGH.value) \
            and env == Environment.PROD.value and has_escalation:
        return PriorityResult(
            PriorityBand.OUT_OF_BAND.value,
            ("severity", "prod", "escalation-signal"),
        )

    if epss >= 0.9 and env == Environment.PROD.value:
        return PriorityResult(
            PriorityBand.OUT_OF_BAND.value,
            ("EPSS>=0.9", "prod"),
        )

    # EPSS>=0.9 outside prod still warrants SCHEDULED for C/H findings —
    # active in-the-wild exploitation isn't bounded by environment.
    if epss >= 0.9 and severity in (Severity.CRITICAL.value, Severity.HIGH.value):
        return PriorityResult(
            PriorityBand.SCHEDULED.value,
            ("EPSS>=0.9", env),
        )

    if severity == Severity.CRITICAL.value and env == Environment.PROD.value:
        return PriorityResult(
            PriorityBand.OUT_OF_BAND.value,
            ("critical", "prod"),
        )

    if severity == Severity.HIGH.value and is_exposed and env == Environment.PROD.value:
        return PriorityResult(
            PriorityBand.OUT_OF_BAND.value,
            ("high", "exposed", "prod"),
        )

    # Sensitive-namespace bump. HIGH is bumped unconditionally; MEDIUM
    # only when there's no fix available — a fixable medium in a
    # sensitive namespace is on the normal patch track, an unfixed one
    # warrants extra eyes. Critical+sensitive-ns is handled higher up
    # as OOB.
    if namespace is not None and namespace.contains_sensitive_data:
        if severity == Severity.HIGH.value:
            return PriorityResult(
                PriorityBand.SCHEDULED.value,
                ("severity", "sensitive-ns"),
            )
        if severity == Severity.MEDIUM.value and not finding.fixed_version:
            return PriorityResult(
                PriorityBand.SCHEDULED.value,
                ("severity", "sensitive-ns", "no-fix"),
            )

    if severity in (Severity.CRITICAL.value, Severity.HIGH.value) \
            and (is_exposed or has_escalation):
        return PriorityResult(
            PriorityBand.SCHEDULED.value,
            ("severity", "exposed-or-escalation"),
        )

    if severity == Severity.CRITICAL.value and env != Environment.PROD.value:
        return PriorityResult(
            PriorityBand.SCHEDULED.value,
            ("critical", "non-prod"),
        )

    if severity == Severity.HIGH.value and env == Environment.PROD.value:
        return PriorityResult(
            PriorityBand.SCHEDULED.value,
            ("high", "prod"),
        )

    # Medium-severity finding on a prod workload that has an active
    # escalation signal: a real pivot path in production, treated on
    # par with high-severity prod findings. Without escalation the
    # default Defer below applies.
    if severity == Severity.MEDIUM.value and env == Environment.PROD.value and has_escalation:
        return PriorityResult(
            PriorityBand.OUT_OF_BAND.value,
            ("medium", "prod", "escalation-signal"),
        )

    return PriorityResult(PriorityBand.DEFER.value, ("default",))


# ── Public API ────────────────────────────────────────────────────

_FINDING_RELATIONS = (
    "workload__namespace",
    "workload__cluster",
    "cluster",
    "image",
)


#: Findings loaded (with relations + workload signals) per pass. Bounds worker
#: memory regardless of cluster size — a whole-cluster pass OOMKilled workers.
RECOMPUTE_CHUNK_SIZE = 5000


def recompute_ids(ids: Iterable[int]) -> tuple[int, int]:
    """Bulk recompute by id, `RECOMPUTE_CHUNK_SIZE` at a time: each chunk is
    one query pass loading relations, score() in memory, one bulk_update.
    Pass a `values_list("id", flat=True).iterator(chunk_size=...)` to
    stream ids too, so memory stays flat however large the set.

    Returns `(scanned, updated)`.
    """
    scanned = updated = 0
    chunk: list[int] = []
    for pk in ids:
        chunk.append(pk)
        if len(chunk) >= RECOMPUTE_CHUNK_SIZE:
            scanned += len(chunk)
            updated += _recompute_chunk(chunk)
            chunk = []
    if chunk:
        scanned += len(chunk)
        updated += _recompute_chunk(chunk)
    return scanned, updated


def finding_ids(qs) -> Iterable[int]:
    """Stream a Finding queryset's ids for `recompute_ids`."""
    return qs.order_by().values_list("id", flat=True).iterator(chunk_size=RECOMPUTE_CHUNK_SIZE)


def _recompute_chunk(pks: list[int]) -> int:
    loaded = list(
        Finding.objects
        .filter(pk__in=pks)
        .select_related(*_FINDING_RELATIONS)
        .prefetch_related("workload__signals")
    )
    changed: list[Finding] = []
    for f in loaded:
        new_band = score(f).band
        if f.effective_priority != new_band:
            f.effective_priority = new_band
            changed.append(f)
    if changed:
        with transaction.atomic():
            Finding.objects.bulk_update(changed, ["effective_priority"])
    return len(changed)


def apply_score(finding: Finding) -> Finding:
    """Compute + assign in-memory (no save). Caller controls persistence —
    used by ingest where the Finding is being upserted anyway.
    """
    result = score(finding)
    finding.effective_priority = result.band
    return finding

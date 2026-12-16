"""DB hygiene — prune stale rows from operational tables.

One function per target. Each is pure-ORM, returns a `PruneResult`, and
honours `dry_run` (count without delete).

Targets and rationale:

- **IngestQueue** — DONE/FAILED items are never re-read; default 14 days.
- **ImportMark** — REAPED state is audit-only; default 90 days.
- **ScanInconsistency** — per the model's docstring, "rows older than
  30 days are pruned by a maintenance job"; default 30 days.
- **Finding** — soft-resolved findings not observed for a long window:
  workload undeployed (or NULL), OR the finding's own image is no
  longer the (workload, image) pair's currently-deployed one; default
  180 days.
- **SbomComponent** — components on images that haven't been observed
  recently AND aren't currently deployed anywhere; default 90 days.
- **CandidateRelease** — releases the gate judged that never reached the
  mirror (blocked or allowed) and were not judged again; default 120 days.
  With their images and findings. Releases in the mirror are kept.

`Image` is intentionally NOT pruned (append-only by design per
[image.py](../models/image.py)). `FindingAction` and `WorkloadSignal`
are also out of scope — see plan.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from django.db.models import Exists, OuterRef, Q
from django.utils import timezone

from core.constants import ImportMarkState, IngestQueueStatus
from core.models import (
    CandidateRelease,
    Finding,
    Image,
    ImportMark,
    IngestQueue,
    SbomComponent,
    ScanInconsistency,
    WorkloadImageObservation,
)


@dataclass(frozen=True)
class PruneResult:
    target: str
    scanned: int          # rows matching the predicate
    deleted: int          # rows actually deleted (== scanned, or 0 in dry-run)


def _cutoff(days: int):
    return timezone.now() - timedelta(days=days)


#: Rows per DELETE for tables Django cannot fast-delete. `Finding` has an
#: incoming CASCADE FK (`FindingAction.finding`), so `qs.delete()` collects
#: every matching Finding instance (incl. its `details` JSON) in Python
#: before issuing the deletes — a whole-cluster delete in a web request.
DELETE_CHUNK_SIZE = 5000


def delete_in_chunks(qs, *, chunk_size: int | None = None) -> dict[str, int]:
    """Delete `qs` by primary-key slices so memory stays flat however many
    rows match. Returns the per-model counts summed over every chunk, in
    the same `{"app.Model": n}` shape as `QuerySet.delete()`. Safe only
    because no `pre_delete` / `post_delete` receivers exist for these
    models — the cascade collector is still used per chunk."""
    chunk_size = chunk_size or DELETE_CHUNK_SIZE  # read at call time (tests patch it)
    totals: dict[str, int] = {}
    model = qs.model
    base = qs.order_by()
    while True:
        pks = list(base.values_list("pk", flat=True)[:chunk_size])
        if not pks:
            return totals
        _n, per_model = model._base_manager.filter(pk__in=pks).delete()
        for label, n in per_model.items():
            totals[label] = totals.get(label, 0) + n


def prune_ingest_queue(*, days: int = 14, dry_run: bool = False) -> PruneResult:
    """DONE/FAILED queue items older than `days` are safe to delete —
    the worker never re-reads them, and the audit value beyond two
    weeks is low.
    """
    qs = IngestQueue.objects.filter(
        status__in=[IngestQueueStatus.DONE.value, IngestQueueStatus.FAILED.value],
        processed_at__isnull=False,
        processed_at__lt=_cutoff(days),
    )
    n = qs.count()
    if not dry_run and n:
        qs.delete()
    return PruneResult("ingest_queue", n, 0 if dry_run else n)


def prune_import_marks(*, days: int = 90, dry_run: bool = False) -> PruneResult:
    """REAPED marks are an audit log of completed imports. No
    operational code paths read them after reap.
    """
    qs = ImportMark.objects.filter(
        state=ImportMarkState.REAPED.value,
        completed_at__isnull=False,
        completed_at__lt=_cutoff(days),
    )
    n = qs.count()
    if not dry_run and n:
        qs.delete()
    return PruneResult("import_marks", n, 0 if dry_run else n)


def prune_scan_inconsistencies(*, days: int = 30, dry_run: bool = False) -> PruneResult:
    """Per the model docstring at scan_inconsistency.py:9 — "rows older
    than 30 days are pruned by a maintenance job". This is that job.
    """
    qs = ScanInconsistency.objects.filter(last_observed_at__lt=_cutoff(days))
    n = qs.count()
    if not dry_run and n:
        qs.delete()
    return PruneResult("scan_inconsistencies", n, 0 if dry_run else n)


def prune_stale_findings(*, days: int = 180, dry_run: bool = False) -> PruneResult:
    """Hard-delete Findings that have `last_seen` older than `days`, AND
    are no longer relevant by either of:
      - their workload is undeployed (or no workload — cluster-scoped), OR
      - the finding is bound to a specific image (e.g. a vulnerability),
        and that exact (workload, image) pair is no longer currently
        deployed — the workload may still be deployed and healthy, just
        running a different image now (the common "redeployed with a
        fixed image" case). A Finding is scored against the specific
        image it was found on, not the workload in the abstract, so once
        that image is gone from the workload the CVE is gone with it
        regardless of whether the workload itself still exists.

    Both branches still require `last_seen` to have gone stale for
    `days` first — a fast rollout shouldn't instantly hard-delete a
    Finding; give it a grace window in case the same image comes back.
    This only controls storage cleanup: default-view visibility already
    excludes both cases immediately, at read time, via
    `restrict_to_currently_deployed_images` / `base_finding_filter`
    (see core/services/inventory.py) — deletion just catches up later.
    """
    image_no_longer_deployed = Finding.objects.filter(
        image_id__isnull=False,
    ).annotate(
        _image_still_deployed=Exists(
            WorkloadImageObservation.objects.filter(
                workload_id=OuterRef("workload_id"),
                image_id=OuterRef("image_id"),
                currently_deployed=True,
            )
        ),
    ).filter(_image_still_deployed=False)

    qs = Finding.objects.filter(last_seen__lt=_cutoff(days)).filter(
        Q(workload__deployed=False)
        | Q(workload__isnull=True)
        | Q(pk__in=image_no_longer_deployed.values("pk"))
    )
    n = qs.count()
    if not dry_run and n:
        delete_in_chunks(qs)
    return PruneResult("findings", n, 0 if dry_run else n)


def prune_stale_sbom_components(*, days: int = 90, dry_run: bool = False) -> PruneResult:
    """Delete SbomComponent rows attached to images that:
      - haven't been observed (`Image.last_seen_at`) in `days`, AND
      - have **no** WorkloadImageObservation with `currently_deployed=True`.

    Image rows themselves are NOT deleted (append-only by model
    contract). Components on images that come back online later will
    be re-created by the next Trivy SbomReport ingest.
    """
    cutoff = _cutoff(days)
    stale_images = Image.objects.filter(last_seen_at__lt=cutoff).annotate(
        has_current=Exists(
            WorkloadImageObservation.objects.filter(
                image=OuterRef("pk"), currently_deployed=True,
            )
        ),
    ).filter(has_current=False)
    qs = SbomComponent.objects.filter(image__in=stale_images)
    n = qs.count()
    if not dry_run and n:
        qs.delete()
    return PruneResult("sbom_components", n, 0 if dry_run else n)


def prune_candidate_releases(*, days: int = 120, dry_run: bool = False) -> PruneResult:
    """Delete CandidateRelease rows (images and findings cascade) that are not in
    the mirror and were last evaluated more than `days` ago."""
    qs = CandidateRelease.objects.filter(
        state__in=[CandidateRelease.State.BLOCKED, CandidateRelease.State.ALLOWED],
        evaluated_at__lt=_cutoff(days),
    )
    n = qs.count()
    if not dry_run and n:
        delete_in_chunks(qs, chunk_size=50)
    return PruneResult("candidate_releases", n, 0 if dry_run else n)

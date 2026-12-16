"""OSV re-match of candidate releases: a CVE published after a release was
scanned reaches it without a rescan (a mirror never scans a copy again).

The packages a pipeline sent with each image (`CandidateImage.packages`) are
matched against the OSV advisories KubePosture holds, as the runtime OSV lane
matches SBOMs (core.services.osv_vuln_matcher). A match the pipeline's scan did
not report becomes a `CandidateFinding` of origin `osv`, scored and matched to
decisions as the gate would. Runs after each OSV feed refresh.

Covers releases judged in the last 120 days and the ecosystems the OSV lane
supports (language packages, not OS packages). A new finding is listed on the
release and counts in fix locations and reports; it does not change the
release's state, which only the gate sets.
"""
from __future__ import annotations

import logging
from datetime import timedelta
from types import SimpleNamespace

from django.db import transaction
from django.utils import timezone

from core import gates
from core.cve.decisions import Matcher
from core.cve.gate import _band, _contexts
from core.cve.repos import bare_purl
from core.cve.units import _canonical, unit_key
from core.models import CandidateFinding, CandidateImage, CandidateRelease, EpssScore, KevEntry
from core.purl import normalize_purl, parse_purl_name_version
from core.services.osv_vuln_matcher import (
    SUPPORTED_PURL_TYPES,
    _affected_rows,
    _matches_for_image,
    package_name,
)

log = logging.getLogger("core.gate.osv")


def _components(packages: list[dict]) -> list[SimpleNamespace]:
    out = []
    for p in packages:
        purl = normalize_purl(p.get("purl") or "")
        if not purl.startswith("pkg:"):
            continue
        ptype = purl[4:].split("/", 1)[0]
        if ptype not in SUPPORTED_PURL_TYPES:
            continue
        name, version = parse_purl_name_version(purl)
        out.append(SimpleNamespace(purl=purl, name=p.get("name") or name, version=version or p.get("version") or "",
                                   ecosystem=ptype))
    return out


def candidate_ecosystems(*, max_age_days: int = 120) -> set[str]:
    """purl types of the packages recent candidate releases carry."""
    since = timezone.now() - timedelta(days=max_age_days)
    out: set[str] = set()
    rows = CandidateImage.objects.filter(release__evaluated_at__gte=since).values_list("packages", flat=True)
    for packages in rows.iterator(chunk_size=50):
        for p in packages or []:
            purl = (p.get("purl") or "") if isinstance(p, dict) else ""
            if purl.startswith("pkg:"):
                out.add(purl[4:].split("/", 1)[0].lower())
    return out


def rematch(*, max_age_days: int = 120) -> int:
    """New OSV findings recorded across recent candidates; returns how many.
    One release at a time, each in its own transaction: one that fails is logged and skipped."""
    since = timezone.now() - timedelta(days=max_age_days)
    ids = list(CandidateRelease.objects.filter(evaluated_at__gte=since).values_list("id", flat=True))
    matcher = Matcher()
    cfg = gates.config()
    created = 0
    for release_id in ids:
        try:
            with transaction.atomic():
                created += _rematch_release(release_id, matcher, cfg)
        except Exception:  # noqa: BLE001 - the other releases still get their turn
            log.exception("gate.osv_rematch_failed", extra={"release": release_id})
    return created


def _rematch_release(release_id: int, matcher: Matcher, cfg: dict) -> int:
    # Locked: gate.record() replaces a release's images under the same lock.
    release = CandidateRelease.objects.select_for_update().filter(pk=release_id).first()
    if release is None:
        return 0
    images = list(release.images.prefetch_related("findings"))
    comps = {img.id: _components(img.packages or []) for img in images}
    keys = {(c.ecosystem, package_name(c.ecosystem, parse_purl_name_version(c.purl)[0])) for cs in comps.values()
            for c in cs}
    if not keys:
        return 0
    affected = _affected_rows(keys)
    matches = {img.id: list(_matches_for_image(comps[img.id], affected)) for img in images}
    all_ids = {i for ms in matches.values() for m in ms for i in m["_ids"]}
    if not all_ids:
        return 0
    kev = set(KevEntry.objects.filter(vuln_id__in=all_ids).values_list("vuln_id", flat=True))
    epss = dict(EpssScore.objects.filter(vuln_id__in=all_ids).values_list("vuln_id", "percentile"))
    contexts = _contexts({"images": [{"repository": i.repository} for i in images], "workloads": []}, cfg)
    now = timezone.now()
    new_rows = []
    for img in images:
        have = {(i, f.pkg_name) for f in img.findings.all() for i in {f.vuln_id, *(f.aliases or [])}}
        for m in matches[img.id]:
            ids = set(m["_ids"])
            pkg = m["pkg_name"][:256]
            if any((i, pkg) in have for i in ids):
                continue
            stub = SimpleNamespace(
                category="vulnerability", kev_listed=bool(ids & kev), severity=m["severity"],
                epss_percentile=max((epss[i] for i in ids if i in epss), default=None),
                fixed_version=m["fixed_version"], workload_id=-1, workload=None, cluster=None,
            )
            band, reasons = _band(stub, contexts[img.repository])
            purl = bare_purl(m["details"]["purl"])[:512]
            decision = matcher.match(ids, pkg, purl, img.repository, band)
            new_rows.append(CandidateFinding(
                image=img, vuln_id=m["vuln_id"][:128], aliases=sorted(ids - {m["vuln_id"]}),
                unit_key=unit_key(_canonical(ids), pkg)[:420], pkg_name=pkg, purl=purl,
                installed_version=m["installed_version"][:128], fixed_version=m["fixed_version"][:128],
                severity=m["severity"], band=band, reasons=list(reasons),
                blocking=gates.blocks(band, m["severity"]) and decision is None, decision=decision,
                origin=CandidateFinding.Origin.OSV, first_seen=now, last_seen=now,
            ))
            have |= {(i, pkg) for i in ids}
    if new_rows:
        CandidateFinding.objects.bulk_create(new_rows, batch_size=1000)
        log.info("gate.osv_rematch", extra={"release": release.id, "new": len(new_rows)})
    return len(new_rows)

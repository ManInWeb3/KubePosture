"""Advisory records fetched per id, and the facts read from them.

Sources (only vulnerability ids are sent):
- OSV: https://api.osv.dev/v1/vulns/<id> (GHSA, GO, PYSEC… and their details;
  Go entries name the vulnerable functions).
- CVE List: the CVE record from github.com/CVEProject/cvelistV5 (the CNA's
  description, CWE, CVSS, references, and CISA's ADP container with the SSVC
  decision points Exploitation, Automatable and Technical Impact).
"""
from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from django.utils import timezone

from core.models import AdvisoryRecord

log = logging.getLogger(__name__)

OSV_URL = "https://api.osv.dev/v1/vulns/{id}"
CVE_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{id}.json"
_TIMEOUT = 30
_USER_AGENT = "kubeposture-cve/1.0"
_MAX_BYTES = 8 * 1024 * 1024


def _cve_url(cve_id: str) -> str | None:
    parts = cve_id.upper().split("-")
    if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit():
        return None
    return CVE_URL.format(year=parts[1], bucket=int(parts[2]) // 1000, id=cve_id.upper())


def _get_json(url: str) -> tuple[str, dict, str]:
    """(status, data, error) for one GET."""
    for attempt in range(3):
        try:
            with urlopen(Request(url, headers={"User-Agent": _USER_AGENT}), timeout=_TIMEOUT) as resp:
                body = resp.read(_MAX_BYTES + 1)
            if len(body) > _MAX_BYTES:
                return AdvisoryRecord.Status.ERROR, {}, "response too large"
            return AdvisoryRecord.Status.OK, json.loads(body), ""
        except HTTPError as e:
            if e.code == 404:
                return AdvisoryRecord.Status.NOT_FOUND, {}, ""
            err = f"HTTP {e.code}"
            if e.code < 500 and e.code != 429:
                break
        except (URLError, TimeoutError, OSError, ValueError) as e:
            err = f"{type(e).__name__}: {e}"[:256]
    return AdvisoryRecord.Status.ERROR, {}, err


def _targets(ids) -> list[tuple[str, str, str]]:
    out = []
    for i in sorted(set(ids)):
        out.append((AdvisoryRecord.Source.OSV, i, OSV_URL.format(id=i)))
        if i.upper().startswith("CVE-"):
            url = _cve_url(i)
            if url:
                out.append((AdvisoryRecord.Source.CVE, i.upper(), url))
    return out


def fetch(ids, *, max_age_days: int = 7, workers: int = 8) -> dict[str, int]:
    """Fetch the records of `ids` not fetched within `max_age_days`
    (errors are retried every run). Returns counts by status."""
    targets = _targets(ids)
    fresh = set(
        AdvisoryRecord.objects.filter(
            fetched_at__gte=timezone.now() - timedelta(days=max_age_days),
        ).exclude(status=AdvisoryRecord.Status.ERROR).values_list("source", "record_id")
    )
    todo = [t for t in targets if (t[0], t[1]) not in fresh]
    counts = {"skipped_fresh": len(targets) - len(todo)}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda t: (t, _get_json(t[2])), todo))
    for (source, record_id, _url), (status, data, error) in results:
        AdvisoryRecord.objects.update_or_create(
            source=source, record_id=record_id,
            defaults={"status": status, "data": data, "error": error},
        )
        counts[status] = counts.get(status, 0) + 1
    return counts


# ── Facts ────────────────────────────────────────────────────────


def _cna_description(cve: dict) -> str:
    descs = ((cve.get("containers") or {}).get("cna") or {}).get("descriptions") or []
    for d in descs:
        if str(d.get("lang", "")).lower().startswith("en") and d.get("value"):
            return d["value"]
    return descs[0].get("value", "") if descs else ""


def _cwes(cve: dict) -> list[str]:
    containers = cve.get("containers") or {}
    blocks = [containers.get("cna") or {}, *(containers.get("adp") or [])]
    out = []
    for b in blocks:
        for pt in b.get("problemTypes") or []:
            for d in pt.get("descriptions") or []:
                cwe = d.get("cweId") or ""
                if cwe and cwe not in out:
                    out.append(cwe)
    return out


def _cvss_vectors(cve: dict) -> list[str]:
    containers = cve.get("containers") or {}
    out = []
    for b in [containers.get("cna") or {}, *(containers.get("adp") or [])]:
        for m in b.get("metrics") or []:
            for k, v in m.items():
                if k.startswith("cvss") and isinstance(v, dict) and v.get("vectorString"):
                    if v["vectorString"] not in out:
                        out.append(v["vectorString"])
    return out


def _ssvc(cve: dict) -> dict:
    """CISA ADP SSVC options: {"exploitation": none|poc|active, "automatable": yes|no,
    "technical_impact": partial|total}; {} when CISA has not rated it."""
    for adp in (cve.get("containers") or {}).get("adp") or []:
        for m in adp.get("metrics") or []:
            other = m.get("other") or {}
            if other.get("type") != "ssvc":
                continue
            out = {}
            for opt in (other.get("content") or {}).get("options") or []:
                for k, v in opt.items():
                    out[k.lower().replace(" ", "_")] = str(v).lower()
            return out
    return {}


def _go_symbols(osv: dict) -> list[dict]:
    out = []
    for a in osv.get("affected") or []:
        for imp in (a.get("ecosystem_specific") or {}).get("imports") or []:
            if imp.get("path"):
                out.append({"package": imp["path"], "symbols": list(imp.get("symbols") or [])})
    return out


def facts(ids) -> dict:
    """What the stored records say about one vulnerability (all its ids)."""
    ids = {i for i in ids if i}
    recs = list(AdvisoryRecord.objects.filter(record_id__in=ids | {i.upper() for i in ids}))
    ok = [r for r in recs if r.status == AdvisoryRecord.Status.OK]
    out = {
        "description": "", "details": [], "cwe": [], "cvss_vectors": [], "ssvc": {},
        "vulnerable_functions": [], "references": [], "withdrawn": False, "rejected": False,
        "fetched": sorted({f"{r.source}:{r.record_id}:{r.status}" for r in recs}),
    }
    for r in ok:
        d = r.data
        if r.source == AdvisoryRecord.Source.CVE:
            out["description"] = out["description"] or _cna_description(d)
            out["cwe"] += [c for c in _cwes(d) if c not in out["cwe"]]
            out["cvss_vectors"] += [v for v in _cvss_vectors(d) if v not in out["cvss_vectors"]]
            out["ssvc"] = out["ssvc"] or _ssvc(d)
            out["rejected"] = out["rejected"] or (d.get("cveMetadata") or {}).get("state") == "REJECTED"
            for ref in ((d.get("containers") or {}).get("cna") or {}).get("references") or []:
                if ref.get("url") and ref["url"] not in out["references"]:
                    out["references"].append(ref["url"])
        else:
            text = d.get("details") or d.get("summary") or ""
            if text:
                out["details"].append({"id": r.record_id, "summary": d.get("summary", ""), "text": text})
            out["vulnerable_functions"] += _go_symbols(d)
            out["withdrawn"] = out["withdrawn"] or bool(d.get("withdrawn"))
            for ref in d.get("references") or []:
                if ref.get("url") and ref["url"] not in out["references"]:
                    out["references"].append(ref["url"])
    out["references"] = out["references"][:25]
    return out


def ssvc_by_id(ids) -> dict[str, dict]:
    """CVE id → SSVC options, for many ids at once (list views)."""
    out = {}
    for rid, data in AdvisoryRecord.objects.filter(
        source=AdvisoryRecord.Source.CVE, status=AdvisoryRecord.Status.OK,
        record_id__in={i.upper() for i in ids if i},
    ).values_list("record_id", "data"):
        s = _ssvc(data)
        if s:
            out[rid] = s
    return out


def has_text_by_id(ids) -> set[str]:
    """Ids with a fetched record that carries a description."""
    out = set()
    for rid, source, data in AdvisoryRecord.objects.filter(
        status=AdvisoryRecord.Status.OK, record_id__in=set(ids) | {i.upper() for i in ids if i},
    ).values_list("record_id", "source", "data"):
        if (source == AdvisoryRecord.Source.CVE and _cna_description(data)) or (
            source == AdvisoryRecord.Source.OSV and (data.get("details") or data.get("summary"))
        ):
            out.add(rid)
    return out

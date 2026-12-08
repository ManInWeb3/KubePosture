"""Units: one vulnerability (all its aliases) in one package, across every
currently deployed image that has it.

Findings come from `default_finding_qs` + `restrict_to_currently_deployed_images`
(what the UI shows), vulnerability category only. Aliases (CVE-/GHSA-/GO-…) are
merged through `OsvAdvisory.aliases`; the canonical id is the smallest CVE id in
the group, else the smallest id.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from django.conf import settings
from django.db.models import F, Q, Value
from django.db.models.functions import Concat

from core.constants import Category, PriorityBand, Severity
from core.models import OsvAdvisory, SbomComponent
from core.services.inventory import default_finding_qs, restrict_to_currently_deployed_images

SEVERITY_RANK = {
    Severity.CRITICAL.value: 5, Severity.HIGH.value: 4, Severity.MEDIUM.value: 3,
    Severity.LOW.value: 2, Severity.INFO.value: 1, Severity.UNKNOWN.value: 0,
}
BAND_RANK = {
    PriorityBand.IMMEDIATE.value: 4, PriorityBand.OUT_OF_BAND.value: 3,
    PriorityBand.SCHEDULED.value: 2, PriorityBand.DEFER.value: 1,
}

SCOPE_FIELDS = {
    "cluster": "Cluster name.",
    "environment": "prod | staging | dev.",
    "namespace": "Namespace name.",
    "workload": "Workload name; `Kind/name` to also match the kind.",
    "image": "registry/repository, globs allowed (`*`), or a sha256: digest.",
    "severity": "One severity or a list: critical, high, medium, low.",
    "band": "One band or a list: immediate, out_of_band, scheduled, defer.",
    "vuln_id": "A CVE-/GHSA-/GO- id; its aliases match too.",
    "package": "Package name as the scanner reports it.",
    "kev": "true: only KEV-listed.",
    "fixable": "true: only with a fixed version; false: only without.",
}


class ScopeError(ValueError):
    pass


def _as_list(value) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        return [str(v).strip().lower() for v in value if str(v).strip()]
    return [s.strip().lower() for s in str(value).split(",") if s.strip()]


def _as_bool(name: str, value) -> bool:
    if isinstance(value, bool):
        return value
    if str(value).lower() in ("true", "1", "yes"):
        return True
    if str(value).lower() in ("false", "0", "no"):
        return False
    raise ScopeError(f"{name}: expected true or false, got {value!r}")


def check_scope(scope: dict | None) -> dict:
    """Strict: unknown keys and values are refused, not ignored."""
    scope = {k: v for k, v in (scope or {}).items() if v not in (None, "", [])}
    unknown = sorted(set(scope) - set(SCOPE_FIELDS))
    if unknown:
        raise ScopeError(f"unknown scope fields {unknown}; allowed: {sorted(SCOPE_FIELDS)}")
    if "severity" in scope:
        bad = [s for s in _as_list(scope["severity"]) if s not in SEVERITY_RANK]
        if bad:
            raise ScopeError(f"severity: unknown {bad}")
    if "band" in scope:
        bad = [b for b in _as_list(scope["band"]) if b not in BAND_RANK]
        if bad:
            raise ScopeError(f"band: unknown {bad}")
    for name in ("kev", "fixable"):
        if name in scope:
            scope[name] = _as_bool(name, scope[name])
    return scope


def _glob_regex(pattern: str) -> str:
    """`*` any run of characters, `?` one; everything else literal (Postgres ARE)."""
    return "^" + "".join(
        ".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern
    ) + "$"


def scoped_findings(scope: dict | None):
    """Deployed vulnerability findings with an image, narrowed by `scope`
    (all fields except `vuln_id`, which is matched after alias merging)."""
    scope = check_scope(scope)
    qs = restrict_to_currently_deployed_images(default_finding_qs()).filter(
        category=Category.VULNERABILITY.value, image__isnull=False,
    ).exclude(vuln_id="")
    if "cluster" in scope:
        qs = qs.filter(cluster__name=scope["cluster"])
    if "environment" in scope:
        qs = qs.filter(cluster__environment__in=_as_list(scope["environment"]))
    if "namespace" in scope:
        qs = qs.filter(workload__namespace__name=scope["namespace"])
    if "workload" in scope:
        kind, _, name = str(scope["workload"]).rpartition("/")
        qs = qs.filter(workload__name=name)
        if kind:
            qs = qs.filter(workload__kind__iexact=kind)
    if "image" in scope:
        img = str(scope["image"])
        if img.startswith("sha256:"):
            qs = qs.filter(image__digest=img)
        else:
            qs = qs.annotate(_img=Concat(F("image__registry"), Value("/"), F("image__repository")))
            qs = qs.filter(_img__regex=_glob_regex(img))
    if "severity" in scope:
        qs = qs.filter(severity__in=_as_list(scope["severity"]))
    if "band" in scope:
        qs = qs.filter(effective_priority__in=_as_list(scope["band"]))
    if "package" in scope:
        qs = qs.filter(pkg_name=scope["package"])
    if "kev" in scope:
        qs = qs.filter(kev_listed=scope["kev"])
    if "fixable" in scope:
        qs = qs.exclude(fixed_version="") if scope["fixable"] else qs.filter(fixed_version="")
    return qs, scope


# ── Aliases ──────────────────────────────────────────────────────


def _canonical(ids: set[str]) -> str:
    cves = sorted(i for i in ids if i.upper().startswith("CVE-"))
    return cves[0] if cves else sorted(ids)[0]


def alias_map(ids: set[str]) -> dict[str, frozenset[str]]:
    """id → every id of the same vulnerability (itself included), from the
    OSV advisories KubePosture holds. Ids without an advisory map to themselves."""
    ids = {i for i in ids if i}
    groups: dict[str, set[str]] = {i: {i} for i in ids}
    if not ids:
        return {}
    rows = OsvAdvisory.objects.filter(
        Q(osv_id__in=ids) | Q(pk__in=OsvAdvisory.objects.extra(where=["aliases ?| %s"], params=[list(ids)]).values("pk"))
    ).values_list("osv_id", "aliases")
    for osv_id, aliases in rows:
        members = {osv_id, *(aliases or [])}
        merged = set(members)
        for m in members:
            if m in groups:
                merged |= groups[m]
        for m in merged:
            groups[m] = merged
    return {i: frozenset(groups[i]) for i in ids}


# ── Units ────────────────────────────────────────────────────────


def unit_key(vuln_id: str, package: str) -> str:
    return f"{vuln_id}|{package}"


def split_key(key: str) -> tuple[str, str]:
    vuln_id, sep, package = key.partition("|")
    if not sep or not vuln_id or not package:
        raise ScopeError(f"not a unit key: {key!r} (expected '<vuln id>|<package>')")
    return vuln_id, package


def is_own_image(repository: str) -> bool:
    return any(repository.startswith(p) for p in settings.CVE_OWN_IMAGE_PREFIXES)


def _bare_purl(purl: str) -> str:
    """pkg:type/ns/name@version?qualifiers → pkg:type/ns/name"""
    purl = purl.split("?", 1)[0].split("#", 1)[0]
    at = purl.rfind("@")
    return purl[:at] if at > purl.find("/") else purl


@dataclass
class Unit:
    key: str
    vuln_id: str
    aliases: list[str]
    package: str
    purl: str = ""
    purl_type: str = ""
    severity: str = Severity.UNKNOWN.value
    band: str = PriorityBand.DEFER.value
    cvss_vector: str = ""
    epss: float | None = None
    kev: bool = False
    installed_versions: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    findings: int = 0
    first_seen: Any = None
    images: list[dict] = field(default_factory=list)
    workloads: list[dict] = field(default_factory=list)
    finding_ids: list[int] = field(default_factory=list)

    @property
    def ids(self) -> set[str]:
        return {self.vuln_id, *self.aliases}

    @property
    def environments(self) -> list[str]:
        return sorted({w["environment"] for w in self.workloads})

    @property
    def exposed(self) -> bool:
        return any(w["exposed"] for w in self.workloads)

    @property
    def own_images_only(self) -> bool:
        return bool(self.images) and all(i["own"] for i in self.images)

    def summary(self) -> dict:
        return {
            "key": self.key, "vuln_id": self.vuln_id, "aliases": self.aliases, "package": self.package,
            "purl": self.purl, "severity": self.severity, "band": self.band, "kev": self.kev,
            "epss": self.epss, "fixed_versions": self.fixed_versions, "findings": self.findings,
            "images": len(self.images), "workloads": len(self.workloads),
            "environments": self.environments, "exposed": self.exposed,
            "own_images_only": self.own_images_only,
        }


_ROW_FIELDS = (
    "id", "vuln_id", "pkg_name", "installed_version", "fixed_version", "severity",
    "effective_priority", "cvss_vector", "epss_score", "kev_listed", "first_seen",
    "image_id", "image__digest", "image__registry", "image__repository", "image__ref",
    "details__target", "workload_id", "workload__kind", "workload__name",
    "workload__namespace__name", "workload__publicly_exposed",
    "workload__namespace__internet_exposed", "cluster__name", "cluster__environment",
)


def build_units(scope: dict | None = None) -> list[Unit]:
    """Every unit in `scope`, most urgent first (band, KEV, severity, EPSS)."""
    qs, scope = scoped_findings(scope)
    rows = list(qs.values(*_ROW_FIELDS))
    aliases = alias_map({r["vuln_id"] for r in rows})
    if "vuln_id" in scope:
        wanted = alias_map({scope["vuln_id"]}).get(scope["vuln_id"], frozenset({scope["vuln_id"]}))
        rows = [r for r in rows if aliases.get(r["vuln_id"], {r["vuln_id"]}) & wanted or r["vuln_id"] in wanted]

    units: dict[str, Unit] = {}
    images_seen: dict[str, dict[str, dict]] = {}
    workloads_seen: dict[str, set] = {}
    for r in rows:
        group = aliases.get(r["vuln_id"], frozenset({r["vuln_id"]}))
        canonical = _canonical(set(group))
        key = unit_key(canonical, r["pkg_name"])
        u = units.get(key)
        if u is None:
            u = units[key] = Unit(
                key=key, vuln_id=canonical, aliases=sorted(set(group) - {canonical}), package=r["pkg_name"],
            )
            images_seen[key], workloads_seen[key] = {}, set()
        u.findings += 1
        u.finding_ids.append(r["id"])
        if SEVERITY_RANK.get(r["severity"], 0) > SEVERITY_RANK.get(u.severity, 0):
            u.severity = r["severity"]
        if BAND_RANK.get(r["effective_priority"], 0) > BAND_RANK.get(u.band, 0):
            u.band = r["effective_priority"]
        u.cvss_vector = u.cvss_vector or r["cvss_vector"]
        if r["epss_score"] is not None:
            u.epss = max(u.epss or 0.0, r["epss_score"])
        u.kev = u.kev or r["kev_listed"]
        if r["installed_version"] and r["installed_version"] not in u.installed_versions:
            u.installed_versions.append(r["installed_version"])
        if r["fixed_version"] and r["fixed_version"] not in u.fixed_versions:
            u.fixed_versions.append(r["fixed_version"])
        if u.first_seen is None or r["first_seen"] < u.first_seen:
            u.first_seen = r["first_seen"]
        repo = f'{r["image__registry"]}/{r["image__repository"]}'.strip("/")
        img = images_seen[key].setdefault(r["image__digest"], {
            "repository": repo, "digest": r["image__digest"], "ref": r["image__ref"],
            "own": is_own_image(repo), "targets": [], "_id": r["image_id"],
            "installed": set(),
        })
        if r["details__target"] and r["details__target"] not in img["targets"]:
            img["targets"].append(r["details__target"])
        img["installed"].add(r["installed_version"])
        wl = (r["cluster__name"], r["workload__namespace__name"], r["workload__kind"], r["workload__name"])
        if wl not in workloads_seen[key]:
            workloads_seen[key].add(wl)
            u.workloads.append({
                "cluster": r["cluster__name"], "environment": r["cluster__environment"],
                "namespace": r["workload__namespace__name"], "kind": r["workload__kind"],
                "name": r["workload__name"],
                "exposed": bool(r["workload__publicly_exposed"] or r["workload__namespace__internet_exposed"]),
            })
    for key, u in units.items():
        u.images = list(images_seen[key].values())
        u.installed_versions.sort()
        u.fixed_versions.sort()
    _attach_purls(list(units.values()))
    for u in units.values():
        for img in u.images:
            img.pop("_id", None)
            img.pop("installed", None)
    return sorted(units.values(), key=lambda u: (
        -BAND_RANK.get(u.band, 0), not u.kev, -SEVERITY_RANK.get(u.severity, 0), -(u.epss or 0), u.key,
    ))


def _attach_purls(units: list[Unit]) -> None:
    """purl without version, from the SBOM component of the same name and
    version in one of the unit's images."""
    image_ids = {i["_id"] for u in units for i in u.images}
    names = {u.package for u in units}
    if not image_ids:
        return
    by_key: dict[tuple, str] = {}
    for image_id, name, version, purl in SbomComponent.objects.filter(
        image_id__in=image_ids, name__in=names,
    ).values_list("image_id", "name", "version", "purl"):
        by_key.setdefault((image_id, name, version), purl)
        by_key.setdefault((image_id, name, None), purl)
    for u in units:
        for img in u.images:
            purl = next((by_key[(img["_id"], u.package, v)] for v in img["installed"]
                         if (img["_id"], u.package, v) in by_key), "") or by_key.get((img["_id"], u.package, None), "")
            if purl:
                u.purl = _bare_purl(purl)
                u.purl_type = purl[4:].split("/", 1)[0] if purl.startswith("pkg:") else ""
                break


def get_unit(key: str) -> Unit | None:
    vuln_id, package = split_key(key)
    for u in build_units({"vuln_id": vuln_id, "package": package}):
        if u.key == key or u.package == package:
            return u
    return None


_ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|GO-\d{4}-\d{4,}|[A-Z]+-[\w.-]+)$")


def is_vuln_id(value: str) -> bool:
    return bool(_ID_RE.match(value or ""))

"""The supply-chain policy repository: its files, read and checked.

The policy repository holds the whole release rule (docs/supply-chain-policy.md):
which sources are allowed, which bands block, and which findings are accepted.
Pure: no database, no network. `manage.py check_policy` runs it in the
repository's own CI; the sync reads the same files through `load_tree`.

    policy.yaml                  gate mode and overrides, limits per band
    global.yaml                  decisions for every image (rare)
    components/<name>.yaml       one tool: purpose, owner, charts, images, decisions

policy.yaml:

    gate:
      mode: learning               # learning | enforce
      block_bands: [immediate, out_of_band]   # optional: overrides the chart's gates.mirror
      oob_min_severity: high                  # optional, same
      ratchet: true                           # optional, same
    onboarding: {max_days: 30}
    decisions:
      max_days: {immediate: 14, out_of_band: 30, scheduled: 90, defer: 180}
      approvals: {immediate: 2, out_of_band: 1, scheduled: 1, defer: 1}
    default_profile: third-party
    profiles:                      # quarantine: how long a new digest waits after KubePosture first saw it
      third-party: {cooldown_days: 3, allowed_in: [], require_digest: true}
      internal: {cooldown_days: 0, gate: {block_bands: [immediate]}}   # gate: overrides for its components

A component file:

    purpose: TLS certificates
    owner: platform
    charts: [https://charts.jetstack.io/cert-manager]
    images: [quay.io/jetstack/cert-manager-*]
    onboarding_until: 2027-01-31   # optional
    decisions:
      - id: CVE-2026-0001
        package: pkg:golang/example.com/lib     # a purl without version; `purl` is read the same
        images: [quay.io/jetstack/cert-manager-controller]   # optional: every image of the decision's scope
        status: accepted                        # accepted | not_affected
        band: out_of_band
        expires: 2027-01-15
        reason: not reachable, the controller makes no outbound TLS with it
        owner: security
        ticket: SEC-12                          # optional
        # not_affected only: justification (a VEX justification) and evidence
    profile: third-party           # optional: default_profile
    release:                       # optional: out of quarantine before its cooldown ends
      - {digest: "sha256:…", reason: built by our CI from a reviewed tag, owner: platform}
    hold:                          # optional: kept in quarantine past its cooldown, until a date
      - {digest: "sha256:…", until: 2027-01-10, reason: upstream account compromised, owner: security}

`TODO` stands for what a person has yet to write (the files kP learns and proposes
carry it); it passes while `gate.mode` is learning and fails in enforce.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

import yaml

from core.purl import normalize_purl, parse_purl_name_version, purl_ecosystem

BANDS = ("immediate", "out_of_band", "scheduled", "defer")
SEVERITIES = ("critical", "high", "medium", "low")
MODES = ("learning", "enforce")
STATUSES = ("accepted", "not_affected")
# CycloneDX / OpenVEX justifications for not_affected.
JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)

DEFAULTS: dict = {
    "gate": {"mode": "learning"},
    "onboarding": {"max_days": 30},
    "decisions": {
        "max_days": {"immediate": 14, "out_of_band": 30, "scheduled": 90, "defer": 180},
        "approvals": {"immediate": 2, "out_of_band": 1, "scheduled": 1, "defer": 1},
    },
    "default_profile": "third-party",
    "profiles": {
        "third-party": {"cooldown_days": 3, "allowed_in": [], "require_digest": True},
        "internal": {"cooldown_days": 0, "allowed_in": [], "require_digest": True},
    },
}
ENVIRONMENTS = ("prod", "staging", "dev")
PROFILE_KEYS = ("cooldown_days", "allowed_in", "require_digest", "gate")
MAX_COOLDOWN_DAYS = 90
# The gate keys policy.yaml may set; all but mode override the chart's gates.mirror.
GATE_KEYS = ("mode", "block_bands", "oob_min_severity", "ratchet")
MAX_DAYS_LIMIT = 365
MAX_APPROVALS = 5
MIN_REASON = 20
MAX_FILE_BYTES = 1024 * 1024
MAX_FILES = 2000

COMPONENT_KEYS = ("purpose", "owner", "charts", "images", "onboarding_until", "profile", "decisions", "release", "hold")
RELEASE_KEYS = ("digest", "reason", "owner")
HOLD_KEYS = ("digest", "until", "reason", "owner")
DECISION_KEYS = ("id", "package", "purl", "images", "status", "band", "expires", "reason", "owner",
                 "ticket", "justification", "evidence")

_TODO = re.compile(r"\bTODO\b")
_COMPONENT_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_VULN_ID = re.compile(r"^[A-Za-z][A-Za-z0-9._:-]{2,63}$")
_SCHEMES = ("https://", "http://", "oci://")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class PolicyFileError(ValueError):
    """The repository could not be read. `problems` lists every one, as `path: message`."""

    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class Decision:
    path: str
    index: int
    id: str
    package: str
    images: tuple[str, ...]
    status: str
    band: str
    expires: date
    reason: str
    owner: str
    ticket: str = ""
    justification: str = ""
    evidence: str = ""

    @property
    def key(self) -> tuple:
        """What a decision is about; two entries with the same key contradict each other."""
        return (self.id, self.package, self.images)

    @property
    def where(self) -> str:
        return f"{self.path}: decisions[{self.index}]"

    def content(self) -> tuple:
        """Everything but where it sits: an entry moved within its file is not a change."""
        return (self.key, self.status, self.band, self.expires, self.reason, self.owner, self.ticket,
                self.justification, self.evidence)


@dataclass(frozen=True)
class Entry:
    """A `release` (out of quarantine early) or `hold` (kept in it until `until`) of one digest."""
    kind: str           # release | hold
    path: str
    index: int
    digest: str
    reason: str
    owner: str
    until: date | None = None

    @property
    def where(self) -> str:
        return f"{self.path}: {self.kind}[{self.index}]"


@dataclass(frozen=True)
class Component:
    name: str
    path: str
    purpose: str
    owner: str
    charts: tuple[str, ...]
    images: tuple[str, ...]
    onboarding_until: date | None
    decisions: tuple[Decision, ...]
    profile: str = ""                   # empty: the policy's default_profile
    releases: tuple[Entry, ...] = ()
    holds: tuple[Entry, ...] = ()


@dataclass(frozen=True)
class Profile:
    name: str
    cooldown_days: int
    allowed_in: tuple[str, ...]          # environments where a quarantined digest may still be deployed
    require_digest: bool                 # a reference without @sha256: is `unpinned`
    gate: dict                           # overrides of the gate keys for its components


@dataclass(frozen=True)
class Policy:
    mode: str
    gate: dict          # the overrides of the chart's gates.mirror that policy.yaml sets, mode excluded
    onboarding_max_days: int
    max_days: dict      # band (or not_affected) -> days
    approvals: dict     # band -> approvals
    profiles: dict = field(default_factory=dict)    # name -> Profile
    default_profile: str = "third-party"


@dataclass(frozen=True)
class PolicyTree:
    policy: Policy
    components: tuple[Component, ...]
    global_decisions: tuple[Decision, ...]

    def decisions(self) -> list[Decision]:
        return [*self.global_decisions, *(d for c in self.components for d in c.decisions)]


@dataclass
class Report:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


# ── YAML ─────────────────────────────────────────────────────────


class _StrictLoader(yaml.SafeLoader):
    """safe_load, but a key written twice in one mapping is an error, not the last one winning."""


def _mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, f"key {key!r} written twice", key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def _read(path: Path, rel: str, problems: list[str]):
    if path.stat().st_size > MAX_FILE_BYTES:
        problems.append(f"{rel}: larger than {MAX_FILE_BYTES // 1024} KiB")
        return None
    try:
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictLoader)  # noqa: S506 - a SafeLoader
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        problems.append(f"{rel}: not valid YAML: {' '.join(str(exc).split())}")
        return None
    if doc is None:
        return {}
    if not isinstance(doc, dict):
        problems.append(f"{rel}: a mapping at the top")
        return None
    return doc


# ── Fields ───────────────────────────────────────────────────────


def _unknown(doc: dict, allowed, where: str, problems: list[str]) -> None:
    extra = sorted(str(k) for k in set(doc) - set(allowed))
    if extra:
        problems.append(f"{where}: unknown keys {extra}; allowed: {list(allowed)}")


def _text(value, where: str, problems: list[str], *, required: bool = True) -> str:
    if value is None or value == "":
        if required:
            problems.append(f"{where}: required")
        return ""
    if not isinstance(value, str):
        problems.append(f"{where}: a string")
        return ""
    return value.strip()


def _date(value, where: str, problems: list[str], *, required: bool = True) -> date | None:
    if value is None:
        if required:
            problems.append(f"{where}: required, YYYY-MM-DD")
        return None
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError:
        problems.append(f"{where}: YYYY-MM-DD")
        return None


def _get(doc: dict, key: str, default):
    """doc[key], the default when absent or null; an empty list stays a list, to be refused."""
    value = doc.get(key)
    return default if value is None else value


def _list(value, where: str, problems: list[str]) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        problems.append(f"{where}: a list")
        return []
    return value


def _image_pattern(value, where: str, problems: list[str]) -> str:
    """A repository or a glob of repositories: no tag, no digest."""
    if not isinstance(value, str) or not value.strip() or any(c.isspace() for c in value.strip()):
        problems.append(f"{where}: a repository or a glob, no spaces")
        return ""
    value = value.strip()
    if value == "TODO":
        return value
    if "@" in value or ":" in value.rpartition("/")[2]:
        problems.append(f"{where}: {value!r}: a repository, without tag or digest")
        return ""
    return value


def _chart_pattern(value, where: str, problems: list[str]) -> str:
    """<repository URL>/<chart>: https://, http:// or oci://, or a registry path; globs allowed."""
    if not isinstance(value, str) or not value.strip() or any(c.isspace() for c in value.strip()):
        problems.append(f"{where}: a chart, no spaces")
        return ""
    value = value.strip()
    if value == "TODO":
        return value
    rest = next((value[len(s):] for s in _SCHEMES if value.startswith(s)), None)
    if rest is None:
        if "://" in value:
            problems.append(f"{where}: {value!r}: https://, http:// or oci://")
            return ""
        rest = value  # a registry path, as Argo CD writes an OCI repository: ghcr.io/org/charts/name
        if "." not in rest.partition("/")[0]:
            problems.append(f"{where}: {value!r}: <repository URL>/<chart>, or a registry path such as ghcr.io/org/charts/name")
            return ""
    host, slash, path = rest.partition("/")
    if not host or not slash or not path:
        problems.append(f"{where}: {value!r}: <repository URL>/<chart>")
        return ""
    return value


def _package(value, where: str, problems: list[str]) -> str:
    """A purl without version, qualifiers or subpath; `%40` is read as `@`."""
    if not isinstance(value, str) or not value.strip():
        problems.append(f"{where}: required, a purl such as pkg:golang/example.com/lib")
        return ""
    purl = normalize_purl(value.strip())
    name, version = parse_purl_name_version(purl)
    if not purl.startswith("pkg:") or not purl_ecosystem(purl) or "/" not in purl[4:] or not name:
        problems.append(f"{where}: {value!r}: a purl, pkg:<type>/<name>")
        return ""
    if version:
        problems.append(f"{where}: {value!r}: without @version (a decision holds for every version)")
        return ""
    if "?" in purl or "#" in purl:
        problems.append(f"{where}: {value!r}: without qualifiers or subpath")
        return ""
    return purl


# ── Files ────────────────────────────────────────────────────────


def _policy(doc: dict | None, problems: list[str]) -> Policy:
    rel = "policy.yaml"
    doc = doc or {}
    _unknown(doc, DEFAULTS, rel, problems)
    cfg = copy.deepcopy(DEFAULTS)
    gate = _get(doc, "gate", {})
    if not isinstance(gate, dict):
        problems.append(f"{rel}: gate: a mapping")
        gate = {}
    _unknown(gate, GATE_KEYS, f"{rel}: gate", problems)
    mode = gate.get("mode", "learning")
    if mode not in MODES:
        problems.append(f"{rel}: gate.mode: one of {list(MODES)}")
        mode = "learning"
    overrides = _gate_overrides(gate, f"{rel}: gate", problems)

    onboarding = _get(doc, "onboarding", {})
    if not isinstance(onboarding, dict):
        problems.append(f"{rel}: onboarding: a mapping")
        onboarding = {}
    _unknown(onboarding, DEFAULTS["onboarding"], f"{rel}: onboarding", problems)
    if "max_days" in onboarding:
        v = onboarding["max_days"]
        if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= MAX_DAYS_LIMIT:
            problems.append(f"{rel}: onboarding.max_days: 1 to {MAX_DAYS_LIMIT}")
        else:
            cfg["onboarding"]["max_days"] = v

    decisions = _get(doc, "decisions", {})
    if not isinstance(decisions, dict):
        problems.append(f"{rel}: decisions: a mapping")
        decisions = {}
    _unknown(decisions, DEFAULTS["decisions"], f"{rel}: decisions", problems)
    for key, keys, top in (("max_days", (*BANDS, "not_affected"), MAX_DAYS_LIMIT), ("approvals", BANDS, MAX_APPROVALS)):
        part = _get(decisions, key, {})
        if not isinstance(part, dict):
            problems.append(f"{rel}: decisions.{key}: a mapping")
            continue
        for k, v in part.items():
            if k not in keys:
                problems.append(f"{rel}: decisions.{key}.{k}: not one of {list(keys)}")
            elif isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= top:
                problems.append(f"{rel}: decisions.{key}.{k}: 1 to {top}")
            else:
                cfg["decisions"][key][k] = v
    profiles = _profiles(doc, rel, problems)
    default_profile = _get(doc, "default_profile", DEFAULTS["default_profile"])
    if not isinstance(default_profile, str) or default_profile not in profiles:
        problems.append(f"{rel}: default_profile: one of profiles {sorted(profiles)}")
        default_profile = next(iter(sorted(profiles)), DEFAULTS["default_profile"])
    return Policy(mode=mode, gate=overrides, onboarding_max_days=cfg["onboarding"]["max_days"],
                  max_days=cfg["decisions"]["max_days"], approvals=cfg["decisions"]["approvals"],
                  profiles=profiles, default_profile=default_profile)


def _gate_overrides(gate: dict, where: str, problems: list[str]) -> dict:
    """The keys that override the chart's gates.mirror: block_bands, oob_min_severity, ratchet."""
    overrides: dict = {}
    if "block_bands" in gate:
        bands = gate["block_bands"]
        if not isinstance(bands, list) or any(b not in BANDS for b in bands):
            problems.append(f"{where}.block_bands: a list of {list(BANDS)}")
        else:
            overrides["block_bands"] = list(bands)
    if "oob_min_severity" in gate:
        sev = gate["oob_min_severity"]
        if sev not in ("", *SEVERITIES):
            problems.append(f"{where}.oob_min_severity: one of {list(SEVERITIES)}, or empty")
        else:
            overrides["oob_min_severity"] = sev
    if "ratchet" in gate:
        if not isinstance(gate["ratchet"], bool):
            problems.append(f"{where}.ratchet: true or false")
        else:
            overrides["ratchet"] = gate["ratchet"]
    return overrides


def _profiles(doc: dict, rel: str, problems: list[str]) -> dict:
    raw = _get(doc, "profiles", None)
    if raw is None:
        raw = DEFAULTS["profiles"]
    if not isinstance(raw, dict) or not raw:
        problems.append(f"{rel}: profiles: a mapping of name to {{cooldown_days, allowed_in, require_digest, gate}}")
        raw = DEFAULTS["profiles"]
    out = {}
    for name, p in raw.items():
        where = f"{rel}: profiles.{name}"
        if not isinstance(name, str) or not _COMPONENT_NAME.match(name):
            problems.append(f"{where}: a name is lowercase letters, digits, '.', '_' or '-'")
            continue
        if not isinstance(p, dict):
            problems.append(f"{where}: a mapping")
            continue
        _unknown(p, PROFILE_KEYS, where, problems)
        days = p.get("cooldown_days", 0)
        if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= MAX_COOLDOWN_DAYS:
            problems.append(f"{where}.cooldown_days: 0 to {MAX_COOLDOWN_DAYS}")
            days = 0
        allowed = _get(p, "allowed_in", [])
        if not isinstance(allowed, list) or any(e not in ENVIRONMENTS for e in allowed):
            problems.append(f"{where}.allowed_in: a list of {list(ENVIRONMENTS)}")
            allowed = []
        pin = p.get("require_digest", True)
        if not isinstance(pin, bool):
            problems.append(f"{where}.require_digest: true or false")
            pin = True
        gate = _get(p, "gate", {})
        if not isinstance(gate, dict):
            problems.append(f"{where}.gate: a mapping")
            gate = {}
        _unknown(gate, GATE_KEYS[1:], f"{where}.gate", problems)
        out[name] = Profile(name=name, cooldown_days=days, allowed_in=tuple(allowed), require_digest=pin,
                            gate=_gate_overrides(gate, f"{where}.gate", problems))
    return out


def _decision(e, rel: str, n: int, problems: list[str]) -> Decision | None:
    where = f"{rel}: decisions[{n}]"
    if not isinstance(e, dict):
        problems.append(f"{where}: a mapping")
        return None
    before = len(problems)
    _unknown(e, DECISION_KEYS, where, problems)
    vuln = _text(e.get("id"), f"{where}.id", problems)
    if vuln and not _VULN_ID.match(vuln):
        problems.append(f"{where}.id: {vuln!r}: an advisory ID such as CVE-2026-0001 or GHSA-xxxx-xxxx-xxxx")
    if "package" in e and "purl" in e and e["package"] != e["purl"]:
        problems.append(f"{where}: package and purl differ; write one")
    package = _package(e.get("package", e.get("purl")), f"{where}.package", problems)
    images = []
    for i, img in enumerate(_list(e.get("images"), f"{where}.images", problems)):
        p = _image_pattern(img, f"{where}.images[{i}]", problems)
        if p == "TODO":
            problems.append(f"{where}.images[{i}]: name the repositories, or leave images out for every one")
        elif p:
            images.append(p)
    status = e.get("status")
    if status not in STATUSES:
        problems.append(f"{where}.status: one of {list(STATUSES)}")
    band = e.get("band")
    if band not in BANDS:
        problems.append(f"{where}.band: one of {list(BANDS)}")
    expires = _date(e.get("expires"), f"{where}.expires", problems)
    reason = _text(e.get("reason"), f"{where}.reason", problems)
    owner = _text(e.get("owner"), f"{where}.owner", problems)
    ticket = _text(e.get("ticket"), f"{where}.ticket", problems, required=False)
    justification = _text(e.get("justification"), f"{where}.justification", problems, required=False)
    evidence = _text(e.get("evidence"), f"{where}.evidence", problems, required=False)
    if status == "not_affected":
        if not justification:
            problems.append(f"{where}.justification: required with not_affected, one of {list(JUSTIFICATIONS)}")
        elif justification not in JUSTIFICATIONS:
            problems.append(f"{where}.justification: one of {list(JUSTIFICATIONS)}")
        if not evidence:
            problems.append(f"{where}.evidence: required with not_affected: what shows it (a link, a tool's output)")
    elif status == "accepted" and (justification or evidence):
        problems.append(f"{where}: justification and evidence go with not_affected only")
    if len(problems) > before:
        return None
    return Decision(path=rel, index=n, id=vuln, package=package, images=tuple(sorted(set(images))),
                    status=status, band=band, expires=expires, reason=reason, owner=owner, ticket=ticket,
                    justification=justification, evidence=evidence)


def _decisions(doc: dict, rel: str, problems: list[str]) -> tuple[Decision, ...]:
    out = []
    for n, e in enumerate(_list(doc.get("decisions"), f"{rel}: decisions", problems)):
        d = _decision(e, rel, n, problems)
        if d:
            out.append(d)
    return tuple(out)


def _component(name: str, rel: str, doc: dict, problems: list[str]) -> Component:
    _unknown(doc, COMPONENT_KEYS, rel, problems)
    charts, images = [], []
    for i, c in enumerate(_list(doc.get("charts"), f"{rel}: charts", problems)):
        p = _chart_pattern(c, f"{rel}: charts[{i}]", problems)
        if p in charts:
            problems.append(f"{rel}: charts[{i}]: {p!r} listed twice")
        elif p:
            charts.append(p)
    for i, img in enumerate(_list(doc.get("images"), f"{rel}: images", problems)):
        p = _image_pattern(img, f"{rel}: images[{i}]", problems)
        if p in images:
            problems.append(f"{rel}: images[{i}]: {p!r} listed twice")
        elif p:
            images.append(p)
    if not charts and not images:
        problems.append(f"{rel}: list at least one of charts and images (TODO while learning)")
    return Component(
        name=name, path=rel,
        purpose=_text(doc.get("purpose"), f"{rel}: purpose", problems),
        owner=_text(doc.get("owner"), f"{rel}: owner", problems),
        charts=tuple(charts), images=tuple(images),
        onboarding_until=_date(doc.get("onboarding_until"), f"{rel}: onboarding_until", problems, required=False),
        decisions=_decisions(doc, rel, problems),
        profile=_text(doc.get("profile"), f"{rel}: profile", problems, required=False),
        releases=_entries(doc, "release", rel, problems),
        holds=_entries(doc, "hold", rel, problems),
    )


def _entries(doc: dict, kind: str, rel: str, problems: list[str]) -> tuple[Entry, ...]:
    out = []
    for n, e in enumerate(_list(doc.get(kind), f"{rel}: {kind}", problems)):
        where = f"{rel}: {kind}[{n}]"
        if not isinstance(e, dict):
            problems.append(f"{where}: a mapping")
            continue
        before = len(problems)
        _unknown(e, HOLD_KEYS if kind == "hold" else RELEASE_KEYS, where, problems)
        digest = _text(e.get("digest"), f"{where}.digest", problems)
        if digest and not _DIGEST.match(digest):
            problems.append(f"{where}.digest: sha256: and 64 lowercase hex digits")
        reason = _text(e.get("reason"), f"{where}.reason", problems)
        owner = _text(e.get("owner"), f"{where}.owner", problems, required=kind == "release")
        until = _date(e.get("until"), f"{where}.until", problems) if kind == "hold" else None
        if len(problems) == before:
            out.append(Entry(kind=kind, path=rel, index=n, digest=digest, reason=reason, owner=owner, until=until))
    return tuple(out)


def load_tree(root: str | Path) -> PolicyTree:
    """Read a checkout of the policy repository. Raises PolicyFileError listing every problem
    of form; the rules that depend on the date and the mode are `check`'s."""
    root = Path(root)
    if not root.is_dir():
        raise PolicyFileError([f"{root}: not a directory"])
    problems: list[str] = []
    for wrong, right in (("policy.yml", "policy.yaml"), ("global.yml", "global.yaml")):
        if (root / wrong).exists():
            problems.append(f"{wrong}: name it {right}")
    policy_path = root / "policy.yaml"
    policy = _policy(_read(policy_path, "policy.yaml", problems) if policy_path.is_file() else {}, problems)

    global_decisions: tuple[Decision, ...] = ()
    global_path = root / "global.yaml"
    if global_path.is_file():
        doc = _read(global_path, "global.yaml", problems)
        if doc is not None:
            _unknown(doc, ("decisions",), "global.yaml", problems)
            global_decisions = _decisions(doc, "global.yaml", problems)

    components = []
    cdir = root / "components"
    if cdir.exists() and not cdir.is_dir():
        problems.append("components: a directory")
    elif cdir.is_dir():
        entries = sorted(cdir.iterdir())
        if len(entries) > MAX_FILES:
            raise PolicyFileError([f"components/: more than {MAX_FILES} files"])
        for path in entries:
            rel = f"components/{path.name}"
            if path.name in (".gitkeep", ".keep"):
                continue
            if path.is_dir() or path.suffix != ".yaml":
                problems.append(f"{rel}: only <component>.yaml files belong here")
                continue
            if not _COMPONENT_NAME.match(path.stem):
                problems.append(f"{rel}: a component name is lowercase letters, digits, '.', '_' or '-'")
                continue
            doc = _read(path, rel, problems)
            if doc is not None:
                components.append(_component(path.stem, rel, doc, problems))

    tree = PolicyTree(policy=policy, components=tuple(components), global_decisions=global_decisions)
    seen: dict[tuple, str] = {}
    for d in tree.decisions():
        if d.key in seen:
            problems.append(f"{d.where}: the same finding, package and images as {seen[d.key]}")
        else:
            seen[d.key] = d.where
    entries: dict[tuple, str] = {}
    for c in tree.components:
        if c.profile and c.profile not in policy.profiles:
            problems.append(f"{c.path}: profile: {c.profile!r} is not one of policy.yaml's profiles {sorted(policy.profiles)}")
        for e in (*c.releases, *c.holds):
            if (e.kind, e.digest) in entries:
                problems.append(f"{e.where}: {e.digest} is also in {entries[(e.kind, e.digest)]}")
            else:
                entries[(e.kind, e.digest)] = e.where
    owners: dict[tuple, str] = {}
    for c in tree.components:
        for kind, patterns in (("charts", c.charts), ("images", c.images)):
            for p in patterns:
                if p == "TODO":
                    continue
                if (kind, p) in owners:
                    problems.append(f"{c.path}: {kind}: {p!r} is also listed by {owners[(kind, p)]}")
                else:
                    owners[(kind, p)] = c.path
    if problems:
        raise PolicyFileError(problems)
    return tree


# ── Rules ────────────────────────────────────────────────────────


def limits(tree: PolicyTree, base: PolicyTree | None = None) -> Policy:
    """The limits a change is checked against: the stricter of the change's and its base's, so a
    pull request cannot loosen a limit and use the looser one at once."""
    p = tree.policy
    if base is None:
        return p
    b = base.policy
    return Policy(
        mode=p.mode, gate=p.gate,
        onboarding_max_days=min(p.onboarding_max_days, b.onboarding_max_days),
        max_days={k: min(v, b.max_days.get(k, v)) for k, v in p.max_days.items()},
        approvals={k: max(v, b.approvals.get(k, v)) for k, v in p.approvals.items()},
        profiles=p.profiles, default_profile=p.default_profile,
    )


def _max_days(policy: Policy, d: Decision) -> int:
    days = policy.max_days[d.band]
    if d.status == "not_affected" and "not_affected" in policy.max_days:
        days = min(days, policy.max_days["not_affected"])
    return days


def changed(tree: PolicyTree, base: PolicyTree | None) -> list[Decision]:
    """The decisions a change adds or alters (all of them without a base)."""
    if base is None:
        return tree.decisions()
    before = {(d.path, d.key): d.content() for d in base.decisions()}
    return [d for d in tree.decisions() if before.get((d.path, d.key)) != d.content()]


def check(tree: PolicyTree, *, today: date, base: PolicyTree | None = None, approvals: int | None = None) -> Report:
    """The rules that depend on the date and the mode. `approvals`: how many people approved the change;
    each decision it adds or alters needs its band's `decisions.approvals`."""
    report = Report()
    policy = limits(tree, base)
    enforce = tree.policy.mode == "enforce"

    def todo(where: str, value: str) -> None:
        if enforce and _TODO.search(value or ""):
            report.errors.append(f"{where}: TODO: write it before gate.mode is enforce")

    for c in tree.components:
        todo(f"{c.path}: purpose", c.purpose)
        todo(f"{c.path}: owner", c.owner)
        for i, p in enumerate(c.charts):
            todo(f"{c.path}: charts[{i}]", p)
        for i, p in enumerate(c.images):
            todo(f"{c.path}: images[{i}]", p)
        if c.onboarding_until:
            if c.onboarding_until > today + timedelta(days=policy.onboarding_max_days):
                report.errors.append(f"{c.path}: onboarding_until: at most {policy.onboarding_max_days} days ahead "
                                     f"({today + timedelta(days=policy.onboarding_max_days)})")
            elif c.onboarding_until < today:
                report.warnings.append(f"{c.path}: onboarding_until {c.onboarding_until} has passed; remove it")
        for e in (*c.releases, *c.holds):
            todo(f"{e.where}.reason", e.reason)
            todo(f"{e.where}.owner", e.owner)
            if not _TODO.search(e.reason) and len(e.reason) < MIN_REASON:
                report.errors.append(f"{e.where}.reason: at least {MIN_REASON} characters, in words a reviewer understands")
            if e.until and e.until < today:
                report.warnings.append(f"{e.where}: ended {e.until}; remove it")

    for d in tree.decisions():
        todo(f"{d.where}.reason", d.reason)
        todo(f"{d.where}.owner", d.owner)
        todo(f"{d.where}.evidence", d.evidence)
        if not _TODO.search(d.reason) and len(d.reason) < MIN_REASON:
            report.errors.append(f"{d.where}.reason: at least {MIN_REASON} characters, in words a reviewer understands")
        days = _max_days(policy, d)
        if d.expires > today + timedelta(days=days):
            report.errors.append(f"{d.where}.expires: at most {days} days ahead for {d.status} at {d.band} "
                                 f"({today + timedelta(days=days)})")
        elif d.expires < today:
            report.warnings.append(f"{d.where}: expired {d.expires}; renew it or remove it")

    if approvals is not None:
        for d in changed(tree, base):
            need = policy.approvals[d.band]
            if approvals < need:
                report.errors.append(f"{d.where}: a decision at {d.band} needs {need} approvals, this change has {approvals}")
    return report

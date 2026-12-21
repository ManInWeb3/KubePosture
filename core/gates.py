"""The gates configuration: one place for what the gate blocks, how long a
decision may last and who makes it, the SLAs, and the promotion soaks the fix
ETA counts with. Declared as YAML (`GATES_CONFIG_FILE`, a ConfigMap in the
chart), shown read-only on the Gates page and at `GET /api/v1/gate/config`
with its hash. Never edited in the UI: a change is a change to the file.

    mirror:
      target: prod                      # environment findings are scored in
      block_bands: [immediate, out_of_band]
      oob_min_severity: ""              # e.g. high: a medium Out-of-band does not block
      ratchet: true                     # only findings new to the target environment block
      default_context: {exposed: false, sensitive: false, signals: []}
    decisions:
      max_days: {immediate: 7, out_of_band: 30, not_affected: 90}   # default {}: the class limits only
      approvers: {immediate: 2}                                     # default {}: one person
      roles: [SecEngineer, admin]       # groups whose members may decide and approve
    sla: {immediate: 2d, out_of_band: 7d, scheduled: 30d, defer: 90d}
    promotion:
      default: platform
      groups:
        platform: [{env: dev, soak: 24h}, {env: staging, soak: 24h}, {env: prod}]
      match: [{images: ["docker.io/org/*"], group: platform}]
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import threading
from datetime import timedelta

import yaml
from django.conf import settings

from core.constants import Environment, PriorityBand, Severity

DEFAULTS: dict = {
    "mirror": {
        "target": Environment.PROD.value,
        "block_bands": [PriorityBand.IMMEDIATE.value, PriorityBand.OUT_OF_BAND.value],
        "oob_min_severity": "",
        "ratchet": True,
        "default_context": {"exposed": False, "sensitive": False, "signals": []},
    },
    # No caps beyond the class limits (core.cve.classify) and one person, unless configured.
    "decisions": {
        "max_days": {},
        "approvers": {},
        "roles": ["SecEngineer", "admin"],
    },
    "sla": {"immediate": "2d", "out_of_band": "7d", "scheduled": "30d", "defer": "90d"},
    "promotion": {
        "default": "default",
        "groups": {
            "default": [
                {"env": "dev", "soak": "24h"},
                {"env": "staging", "soak": "24h"},
                {"env": "prod"},
            ],
        },
        "match": [],
    },
}

_BANDS = {b.value for b in PriorityBand}
_ENVS = {e.value for e in Environment}
_SEVERITIES = {s.value for s in Severity}
_DURATION = re.compile(r"^(\d+)([mhd])$")


class GatesConfigError(ValueError):
    pass


def parse_duration(value) -> timedelta:
    m = _DURATION.match(str(value).strip())
    if not m:
        raise GatesConfigError(f"duration {value!r}: <number>m, h or d")
    n, unit = int(m.group(1)), m.group(2)
    return timedelta(minutes=n) if unit == "m" else timedelta(hours=n) if unit == "h" else timedelta(days=n)


def _merge(base: dict, over: dict, at: str = "") -> dict:
    out = copy.deepcopy(base)
    for key, value in (over or {}).items():
        if key not in base:
            raise GatesConfigError(f"{at}{key}: unknown key; allowed: {sorted(base)}")
        if type(value) is not type(base[key]):
            raise GatesConfigError(f"{at}{key}: expected a {_KIND[type(base[key])]}")
        if isinstance(value, dict) and key not in ("groups", "max_days", "approvers"):
            out[key] = _merge(base[key], value, f"{at}{key}.")
        else:
            out[key] = value
    return out


_KIND = {dict: "mapping", list: "list", str: "string", bool: "true or false"}


def validate(cfg: dict) -> dict:
    m = cfg["mirror"]
    if m["target"] not in _ENVS:
        raise GatesConfigError(f"mirror.target: one of {sorted(_ENVS)}")
    bad = [b for b in m["block_bands"] if b not in _BANDS]
    if bad:
        raise GatesConfigError(f"mirror.block_bands: unknown {bad}")
    if m["oob_min_severity"] and m["oob_min_severity"] not in _SEVERITIES:
        raise GatesConfigError(f"mirror.oob_min_severity: one of {sorted(_SEVERITIES)} or empty")
    d = cfg["decisions"]
    for k, v in d["max_days"].items():
        if k not in _BANDS | {"not_affected"} or not isinstance(v, int) or v < 1:
            raise GatesConfigError(f"decisions.max_days.{k}: a band or not_affected, a positive integer")
    for k, v in d["approvers"].items():
        if k not in _BANDS or not isinstance(v, int) or not 1 <= v <= 2:
            raise GatesConfigError(f"decisions.approvers.{k}: a band, 1 or 2")
    if not isinstance(d["roles"], list) or not all(isinstance(r, str) for r in d["roles"]):
        raise GatesConfigError("decisions.roles: a list of group names")
    for k, v in cfg["sla"].items():
        if k not in _BANDS:
            raise GatesConfigError(f"sla.{k}: not a band")
        parse_duration(v)
    p = cfg["promotion"]
    if p["default"] not in p["groups"]:
        raise GatesConfigError(f"promotion.default: {p['default']!r} is not in promotion.groups")
    for name, steps in p["groups"].items():
        if not isinstance(steps, list) or not steps:
            raise GatesConfigError(f"promotion.groups.{name}: a non-empty list of {{env, soak}}")
        for i, step in enumerate(steps):
            if not isinstance(step, dict) or step.get("env") not in _ENVS:
                raise GatesConfigError(f"promotion.groups.{name}[{i}].env: one of {sorted(_ENVS)}")
            # The last step needs no soak, but one that is written must still parse.
            if i < len(steps) - 1 or step.get("soak"):
                parse_duration(step.get("soak", ""))
    for i, rule in enumerate(p["match"]):
        if not isinstance(rule, dict) or rule.get("group") not in p["groups"] or not isinstance(rule.get("images"), list):
            raise GatesConfigError(f"promotion.match[{i}]: {{images: [globs], group: <a group>}}")
    return cfg


class _Loader:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._key: tuple | None = None
        self._cfg: dict | None = None

    def get(self) -> dict:
        path = getattr(settings, "GATES_CONFIG_FILE", "") or ""
        mtime = os.path.getmtime(path) if path and os.path.exists(path) else None
        key = (path, mtime)
        with self._lock:
            if self._cfg is not None and self._key == key:
                return self._cfg
        if path and mtime is None:
            raise GatesConfigError(f"GATES_CONFIG_FILE {path}: not found")
        raw = {}
        if path:
            with open(path, encoding="utf-8") as fh:
                raw = yaml.safe_load(fh) or {}
            if not isinstance(raw, dict):
                raise GatesConfigError(f"{path}: a mapping at the top")
        cfg = validate(_merge(DEFAULTS, raw))
        with self._lock:
            self._key, self._cfg = key, cfg
        return cfg

    def reset(self) -> None:
        with self._lock:
            self._key, self._cfg = None, None


_loader = _Loader()


def config() -> dict:
    return _loader.get()


def reset() -> None:
    _loader.reset()


def config_hash(cfg: dict | None = None) -> str:
    cfg = cfg if cfg is not None else config()
    return "sha256:" + hashlib.sha256(json.dumps(cfg, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def sla(band: str) -> timedelta | None:
    value = config()["sla"].get(band)
    return parse_duration(value) if value else None


def promotion_path(repository: str) -> list[dict]:
    """The steps a release of `repository` (canonical) goes through: [{env, soak: timedelta|None}]."""
    from core.cve.repos import repo_matches

    p = config()["promotion"]
    group = next((r["group"] for r in p["match"] if repo_matches(r["images"], repository)), p["default"])
    steps = p["groups"][group]
    return [{"env": s["env"], "soak": parse_duration(s["soak"]) if s.get("soak") else None} for s in steps]


def mirror(overrides: dict | None = None) -> dict:
    """`mirror`, with the policy repository's gate keys (core.policy.Rules.gate_overrides) over the chart's."""
    m = config()["mirror"]
    keys = {k: v for k, v in (overrides or {}).items() if k in ("block_bands", "oob_min_severity", "ratchet")}
    return {**m, **keys} if keys else m


def blocks(band: str, severity: str, m: dict | None = None) -> bool:
    m = m if m is not None else config()["mirror"]
    if band not in m["block_bands"]:
        return False
    if band == PriorityBand.OUT_OF_BAND.value and m["oob_min_severity"]:
        from core.cve.units import SEVERITY_RANK

        return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK[m["oob_min_severity"]]
    return True

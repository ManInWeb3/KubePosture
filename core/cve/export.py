"""Render the decisions in force as an exceptions file.

Format (one entry per unit), as read by a mirror gate or a converter:

  vulnerabilities:
    - id: CVE-2026-1234      # severity, package installed → fixed
      aliases: [GHSA-…]      # optional
      purl: pkg:golang/…     # the package, without version
      images: [registry/repository, …]
      status: accepted | not_affected
      reason: …
      owner: …
      expires: YYYY-MM-DD

A decision "upgrade" is written as `accepted` with the upgrade in its reason:
the entry only bridges the rollout. An entry is matched by purl, so a decision
without one (its finding carried none) is left out and reported.
"""
from __future__ import annotations

import difflib
import json
from datetime import date
from pathlib import Path

from django.conf import settings

from core.cve.units import split_key
from core.models import UnitDecision

HEADER = (
    "# Accepted vulnerabilities, rendered by KubePosture (manage.py cve_mcp, export_exceptions).\n"
    "# Do not edit by hand: record the decision in KubePosture and export again.\n"
    "#\n"
    "#   id, aliases   the vulnerability and its other ids\n"
    "#   purl          the package, without version\n"
    "#   images        repositories it applies to\n"
    "#   status        accepted (a risk taken) | not_affected (shown not to apply)\n"
    "#   reason, owner, expires (YYYY-MM-DD)\n"
)


def _q(value: str) -> str:
    """A YAML double-quoted scalar (JSON strings are valid YAML)."""
    return json.dumps(value, ensure_ascii=False)


def decisions_in_force(today: date | None = None) -> tuple[list[UnitDecision], list[str]]:
    """→ (decisions an exceptions file can hold, unit keys left out for having no purl)."""
    from core.cve.decisions import in_force

    rows = in_force(today)
    skipped = sorted(d.unit_key for d in rows if not d.purl)
    keep = [d for d in rows if d.purl]
    return sorted(keep, key=lambda d: ((d.images or [""])[0], split_key(d.unit_key))), skipped


def render(decisions: list[UnitDecision], unit_info: dict | None = None) -> str:
    """`unit_info`: optional key → {severity, installed, fixed} for the comment."""
    unit_info = unit_info or {}
    owner = settings.CVE_EXCEPTION_OWNER
    lines = [HEADER, "vulnerabilities:"]
    group = None
    if not decisions:
        lines[-1] = "vulnerabilities: []"
    for d in decisions:
        vuln_id, package = split_key(d.unit_key)
        first = (d.images or ["(no image)"])[0]
        if first != group:
            group = first
            lines.append(f"  # {group}")
        info = unit_info.get(d.unit_key) or {}
        comment = ", ".join(x for x in (
            (info.get("severity") or "").upper(),
            package + (f" {info['installed']}" if info.get("installed") else "")
            + (f" → {info['fixed']}" if info.get("fixed") else ""),
        ) if x)
        lines.append(f"  - id: {vuln_id}  # {comment}")
        if d.aliases:
            lines.append(f"    aliases: [{', '.join(d.aliases)}]")
        lines.append(f"    purl: {_q(d.purl)}")
        lines.append(f"    images: [{', '.join(_q(i) for i in d.images)}]")
        status = "not_affected" if d.status == UnitDecision.Status.NOT_AFFECTED else "accepted"
        reason = d.reason if d.status != UnitDecision.Status.UPGRADE else f"Fix by upgrade. {d.reason}"
        lines.append(f"    status: {status}")
        lines.append(f"    reason: {_q(reason)}")
        lines.append(f"    owner: {_q(owner)}")
        lines.append(f"    expires: {d.expires.isoformat()}")
    return "\n".join(lines) + "\n"


def export(path: str | None = None, *, write: bool = False, unit_info: dict | None = None) -> dict:
    decisions, skipped = decisions_in_force()
    text = render(decisions, unit_info)
    out = {"entries": text.count("\n  - id: "), "text": text}
    if skipped:
        out["skipped"] = skipped
        out["warning"] = f"{len(skipped)} decisions have no purl and are not exported"
    if path:
        p = Path(path).expanduser()
        old = p.read_text() if p.exists() else ""
        out["diff"] = "".join(difflib.unified_diff(
            old.splitlines(keepends=True), text.splitlines(keepends=True),
            fromfile=f"{p} (current)", tofile=f"{p} (export)",
        ))
        if write:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
            out["written"] = str(p)
    return out

"""Import an exceptions file (the mirror's exceptions.yaml) as decisions.

Once, to seed KubePosture with the allowances a pipeline already had, and after
each break-glass period, to bring in what was accepted meanwhile. Each entry
becomes one UnitDecision with its own expiry, owner and reason, source
`import` (or `break_glass` with --break-glass). An entry with the same
vulnerability, purl, repositories, status and expiry as a decision already
held is skipped, so running it again adds only what is new, and KubePosture's
own export (where an `upgrade` decision reads `accepted`) adds nothing.

Entry: {id, aliases?, purl, images?, status: accepted | not_affected, reason, owner, expires}

Usage:
  manage.py load_exceptions <path> [--since YYYY-MM-DD | --break-glass] [--dry-run]

--since: after a break-glass period that began that day; implies --break-glass and
notes the period in each imported reason. It selects nothing: every entry not yet
held is imported.
"""
from __future__ import annotations

from datetime import date

import yaml
from django.core.management.base import CommandError
from django.utils import timezone

from core.cve import decisions
from core.cve.repos import bare_purl, package_from_purl
from core.cve.units import _canonical, alias_map, unit_key
from core.management.base import KubePostureCommand
from core.models import UnitDecision

_STATUS = {"accepted": UnitDecision.Status.ACCEPTED, "not_affected": UnitDecision.Status.NOT_AFFECTED}
# How a decision reads in an exceptions file (core.cve.export): an upgrade is written as accepted.
_FILE_STATUS = {
    UnitDecision.Status.ACCEPTED: UnitDecision.Status.ACCEPTED,
    UnitDecision.Status.UPGRADE: UnitDecision.Status.ACCEPTED,
    UnitDecision.Status.NOT_AFFECTED: UnitDecision.Status.NOT_AFFECTED,
}


def entries(doc) -> list[dict]:
    items = (doc or {}).get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        raise CommandError("expected a mapping with a `vulnerabilities` list")
    out = []
    for n, e in enumerate(items):
        if not isinstance(e, dict) or not e.get("id") or not e.get("purl"):
            raise CommandError(f"vulnerabilities[{n}]: id and purl are required")
        if e.get("status", "accepted") not in _STATUS:
            raise CommandError(f"vulnerabilities[{n}].status: accepted or not_affected")
        try:
            expires = e["expires"] if isinstance(e.get("expires"), date) else date.fromisoformat(str(e.get("expires")))
        except ValueError:
            raise CommandError(f"vulnerabilities[{n}].expires: YYYY-MM-DD") from None
        out.append({
            "id": str(e["id"]).strip(), "aliases": [str(a) for a in e.get("aliases") or []],
            "purl": bare_purl(str(e["purl"]).strip()), "images": [str(i) for i in e.get("images") or []],
            "status": _STATUS[e.get("status", "accepted")], "reason": str(e.get("reason") or "").strip(),
            "owner": str(e.get("owner") or "").strip(), "expires": expires,
        })
    return out


class Command(KubePostureCommand):
    help = "Import an exceptions file as KubePosture decisions."

    def add_arguments(self, parser):
        parser.add_argument("path")
        parser.add_argument("--break-glass", action="store_true",
                            help="mark them as accepted during a break-glass period of the pipeline")
        parser.add_argument("--since", type=date.fromisoformat, default=None,
                            help="the day the break-glass period began (implies --break-glass)")
        parser.add_argument("--dry-run", action="store_true")

    def handle(self, *args, path, break_glass=False, since=None, dry_run=False, **opts):
        break_glass = break_glass or since is not None
        with open(path, encoding="utf-8") as fh:
            items = entries(yaml.safe_load(fh))
        today = timezone.localdate()
        groups = alias_map({e["id"] for e in items} | {a for e in items for a in e["aliases"]})
        held = {
            (d.unit_key.partition("|")[0], tuple(sorted(d.images or [])), d.purl, _FILE_STATUS[d.status], d.expires)
            for d in UnitDecision.objects.exclude(purl="")
        }
        source = UnitDecision.Source.BREAK_GLASS if break_glass else UnitDecision.Source.IMPORT
        made = skipped = expired = 0
        for e in items:
            if e["expires"] < today:
                expired += 1
                continue
            group = set(groups.get(e["id"], frozenset({e["id"]}))) | set(e["aliases"]) | {e["id"]}
            vuln = _canonical(group)
            key = unit_key(vuln, package_from_purl(e["purl"]) or e["purl"])
            # By purl, not by package name: a scanner's name for the package may differ from the purl's.
            sig = (vuln, tuple(sorted(e["images"])), e["purl"], e["status"], e["expires"])
            if sig in held:
                skipped += 1
                continue
            held.add(sig)
            made += 1
            if dry_run:
                continue
            target = decisions.Target(unit_key=key, aliases=tuple(sorted(group - {key.partition("|")[0]})),
                                      purl=e["purl"], images=tuple(e["images"]), band="")
            reason = e["reason"] or "Imported without a reason."
            if since is not None:
                reason += f" (Accepted during the break-glass period from {since.isoformat()}.)"
            decisions.record([target], e["status"], e["expires"], reason,
                             actor=e["owner"] or "import", source=source, check_limits=False)
        verb = "would import" if dry_run else "imported"
        self.stdout.write(f"{verb} {made}, already held {skipped}, expired {expired}")

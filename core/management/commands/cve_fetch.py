"""Fetch the advisory records (OSV, CVE List with CISA ADP) of every unit in a scope.

Only vulnerability ids are sent. Records younger than --max-age-days are kept.

  manage.py cve_fetch                       # every deployed unit
  manage.py cve_fetch --scope '{"band": "immediate"}'
"""
from __future__ import annotations

import json

from django.core.management.base import CommandError

from core.cve import advisories
from core.cve.units import ScopeError, build_units
from core.management.base import KubePostureCommand


class Command(KubePostureCommand):
    help = "Fetch advisory records for the units in a scope."

    def add_arguments(self, parser):
        parser.add_argument("--scope", default="{}", help="Scope as JSON (core/cve/units.py SCOPE_FIELDS).")
        parser.add_argument("--max-age-days", type=int, default=7)
        parser.add_argument("--workers", type=int, default=8)

    def handle(self, *args, **options):
        try:
            units = build_units(json.loads(options["scope"]))
        except (ValueError, ScopeError) as e:
            raise CommandError(str(e)) from e
        ids = {i for u in units for i in u.ids}
        self.stdout.write(f"{len(units)} units, {len(ids)} ids")
        counts = advisories.fetch(ids, max_age_days=options["max_age_days"], workers=options["workers"])
        self.stdout.write(json.dumps(counts))

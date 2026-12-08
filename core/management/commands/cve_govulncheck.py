"""Run govulncheck (binary mode) on the images of the Go units in a scope.

Needs docker with pull rights for the images, and govulncheck on PATH
(or --govulncheck). An image that cannot be pulled is reported and skipped.

  manage.py cve_govulncheck --scope '{"band": "immediate"}'
  manage.py cve_govulncheck --image ghcr.io/org/app@sha256:…
"""
from __future__ import annotations

import json
import subprocess

from django.core.management.base import CommandError

from core.cve import govulncheck
from core.cve.units import ScopeError, build_units
from core.management.base import KubePostureCommand
from core.models import GovulncheckScan


class Command(KubePostureCommand):
    help = "govulncheck the Go binaries of the images in a scope."

    def add_arguments(self, parser):
        parser.add_argument("--scope", default="{}")
        parser.add_argument("--image", help="One image: repository@sha256:digest.")
        parser.add_argument("--govulncheck", default="govulncheck")
        parser.add_argument("--rescan", action="store_true", help="Scan digests that were scanned before.")

    def handle(self, *args, **options):
        if options["image"]:
            ref = options["image"]
            if "@sha256:" not in ref:
                raise CommandError("--image needs repository@sha256:digest")
            targets = {ref.split("@", 1)[1]: ref}
        else:
            try:
                units = build_units(json.loads(options["scope"]))
            except (ValueError, ScopeError) as e:
                raise CommandError(str(e)) from e
            targets = {}
            for u in units:
                if u.purl_type != "golang" and u.package != "stdlib":
                    continue
                for img in u.images:
                    targets.setdefault(img["digest"], f'{img["repository"]}@{img["digest"]}')
        if not options["rescan"]:
            done = set(GovulncheckScan.objects.filter(image_digest__in=targets).values_list(
                "image_digest", flat=True))
            targets = {d: r for d, r in targets.items() if d not in done}
        self.stdout.write(f"{len(targets)} images to scan")
        for digest, ref in sorted(targets.items(), key=lambda t: t[1]):
            try:
                rows = govulncheck.scan_image(ref, digest, govulncheck=options["govulncheck"])
            except subprocess.CalledProcessError as e:
                err = (e.stderr or b"").decode(errors="replace").strip().splitlines()[-1:] if e.stderr else []
                self.stderr.write(f"skip {ref}: {' '.join(err) or e}")
                continue
            except RuntimeError as e:
                raise CommandError(str(e)) from e
            vulns = sum(len(r.results) for r in rows)
            present = sum(1 for r in rows for v in r.results.values() if v["level"] == "symbol")
            self.stdout.write(f"{ref}: {len(rows)} Go binaries, {vulns} vulns listed, {present} with functions present")

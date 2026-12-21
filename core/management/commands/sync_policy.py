"""Sync the supply-chain policy repository into KubePosture (core.policy).

A CronJob (`cronJobs.syncPolicy`, every 5 minutes) in pull mode (a credential mounted). A
repository that fails its own check keeps the previous state, and the Job fails with the
reason. Not configured (`POLICY_REPO_URL` empty): nothing to do, learning mode. Push mode
(no credential): nothing to do, the repository's workflow sends each commit.

Usage:
  manage.py sync_policy [--dir <checkout>]

--dir: apply a local checkout instead of the configured repository (tests, and a
  repository KubePosture may not read); its commit is recorded as `local`.
"""
from __future__ import annotations

from django.core.management.base import CommandError
from django.utils import timezone

from core import policy
from core import policy_file as pf
from core.management.base import KubePostureCommand


class Command(KubePostureCommand):
    help = "Sync the supply-chain policy repository."

    def add_arguments(self, parser):
        parser.add_argument("--dir", default="", help="apply a local checkout instead of the configured repository")

    def handle(self, *args, dir="", **opts):
        if dir:
            try:
                tree = pf.load_tree(dir)
            except pf.PolicyFileError as exc:
                raise CommandError("; ".join(exc.problems)) from None
            report = pf.check(tree, today=timezone.localdate())
            if report.errors:
                raise CommandError("; ".join(report.errors))
            out = policy.apply(tree, "local")
            out["warnings"] = report.warnings
        elif not policy.configured():
            self.stdout.write("POLICY_REPO_URL is not set: nothing to sync, the gate stays in learning mode")
            return
        elif not policy.pulls():
            self.stdout.write("push mode (no supplyChainPolicy.existingSecret): the repository's workflow sends each commit: nothing to pull")
            return
        else:
            try:
                out = policy.sync()
            except policy.SyncError as exc:
                raise CommandError(str(exc)) from None
        if out.get("empty"):
            self.stdout.write("the policy repository is empty: learning mode, nothing listed (run init_policy_repo)")
            return
        for line in (*out.get("skipped", []), *out.get("warnings", [])):
            self.stdout.write(f"warning: {line}")
        self.stdout.write(
            f"synced {out['sha'][:12]}: mode {out['mode']}, {out['components']} component(s), "
            f"{out['sources']} source(s), {out['decisions']} decision(s), {out['entries']} quarantine entr(ies)"
        )

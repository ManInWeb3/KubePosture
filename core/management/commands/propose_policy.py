"""Open the policy repository's proposal pull requests (core.proposals).

Pull mode, a CronJob (`cronJobs.proposePolicy`, hourly, off by default): renewals of decisions
about to expire whose finding is still present, drafts for undecided findings that would block
a release, and in learning mode one PR per tool learned since. One PR per component and kind,
opened once (never rewritten), closed when nothing is left. KubePosture only proposes: merging
is a person's review. Push mode: the repository's workflow does this (scripts/kp_policy.py).

Usage:
  manage.py propose_policy [--dry-run]
"""
from __future__ import annotations

from django.core.management.base import CommandError

from core import policy, proposals
from core import policy_repo as pr
from core.management.base import KubePostureCommand


class Command(KubePostureCommand):
    help = "Open the supply-chain policy repository's proposal pull requests."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true", help="say what would be opened or closed")

    def handle(self, *args, dry_run=False, **opts):
        if policy.configured() and not policy.pulls():
            self.stdout.write("push mode (no supplyChainPolicy.existingSecret): the repository's workflow opens the proposals (POST /api/v1/gate/policy/proposals/)")
            return
        try:
            repo = pr.from_settings()
            if repo is None:
                self.stdout.write("POLICY_REPO_URL is not set: nothing to propose to")
                return
            out = proposals.run(repo, dry_run=dry_run)
        except (pr.PolicyRepoError, proposals.EditError) as exc:
            raise CommandError(str(exc)) from None
        if out.get("empty"):
            self.stdout.write("the policy repository is empty: run init_policy_repo first")
            return
        verb = "would open" if dry_run else "opened"
        for p in out["opened"]:
            self.stdout.write(f"{verb} {p['branch']}: {p['title']}" + (f" {p['url']}" if p.get("url") else ""))
        for p in out["kept"]:
            self.stdout.write(f"open already, left as it is: {p['branch']} {p['url']}")
        for b in out["waiting"]:
            self.stdout.write(f"waits for the next run: {b}")
        for b in out["closed"]:
            self.stdout.write(f"{'would close' if dry_run else 'closed'} {b}")
        self.stdout.write(f"{len(out['opened'])} opened, {len(out['kept'])} open already, "
                          f"{len(out['waiting'])} waiting, {len(out['closed'])} closed")

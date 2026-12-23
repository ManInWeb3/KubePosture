"""Write the supply-chain policy repository's first commit from what KubePosture learned.

The template (deploy/supply-chain-policy, `gate.mode: learning`) and one component file per
learned tool (core.learning): `charts` and `images` as seen, `purpose` and `owner` TODO, no
decisions (the ratchet is the baseline). Run once, by hand, after learning for a while.

Usage:
  manage.py init_policy_repo [--out <dir>] [--message TEXT]

--out: write the files there instead (no credential needed; for a repository KubePosture may
  not write, and to look before committing). Without it: one commit on POLICY_REPO_REF of the
  configured repository, which must be empty.
"""
from __future__ import annotations

from pathlib import Path

from django.core.management.base import CommandError

from core import learning, policy, proposals
from core import policy_repo as pr
from core.management.base import KubePostureCommand


class Command(KubePostureCommand):
    help = "Write the supply-chain policy repository's first commit from what KubePosture learned."

    def add_arguments(self, parser):
        parser.add_argument("--out", default="", help="write the files to this directory instead")
        parser.add_argument("--message", default="Initial policy: learned by KubePosture")

    def handle(self, *args, out="", message="", **opts):
        files = proposals.initial_files(learning.learned())
        tools = sum(1 for p in files if p.startswith("components/") and p.endswith(".yaml"))
        if out:
            root = Path(out)
            if root.exists() and any(root.iterdir()):
                raise CommandError(f"{root}: not empty")
            for path, data in files.items():
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_bytes(data)
            self.stdout.write(f"wrote {len(files)} file(s), {tools} component(s), to {root}")
            return
        try:
            repo = pr.from_settings()
            if repo is None and policy.configured():
                raise CommandError("push mode (no supplyChainPolicy.existingSecret): the repository's workflow opens the first proposals: "
                                   "create the repository from the template, or use --out")
            if repo is None:
                raise CommandError("POLICY_REPO_URL is not set: use --out, or configure supplyChainPolicy")
            if not repo.is_empty():
                raise CommandError(f"{repo.url} already has commits: the initial commit is only for an empty repository")
            sha = repo.init_commit(files, message)
        except pr.PolicyRepoError as exc:
            raise CommandError(str(exc)) from None
        self.stdout.write(f"committed {sha[:12]} to {repo.url} ({repo.ref}): {len(files)} file(s), {tools} component(s). "
                          "Next: the ruleset on the branch, then Security fills purpose and owner.")

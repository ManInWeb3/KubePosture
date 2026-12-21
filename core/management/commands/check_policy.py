"""Check a checkout of the supply-chain policy repository (core.policy_file).

Needs no database: the policy repository's CI runs it from the KubePosture image.

Usage:
  manage.py check_policy <dir> [--base <dir>] [--approvals N] [--today YYYY-MM-DD] [--format text|github]

--base: the checkout the change is made against (a pull request's base). Limits are the
  stricter of both, and only the decisions the change adds or alters need approvals.
--approvals: how many people approved the change; each decision it adds or alters needs
  its band's `decisions.approvals` from policy.yaml. Left out: not checked.
--format github: errors and warnings as GitHub Actions annotations.

Exit 0 when nothing is wrong (warnings allowed), 1 otherwise.
"""
from __future__ import annotations

from datetime import date

from django.core.management.base import CommandError
from django.utils import timezone

from core.management.base import KubePostureCommand
from core.policy_file import PolicyFileError, check, load_tree


def _annotation(level: str, message: str) -> str:
    """`components/x.yaml: …` → `::error file=components/x.yaml::…`, so GitHub marks the file in the pull request."""
    path, sep, rest = message.partition(": ")
    if sep and path.endswith(".yaml") and " " not in path:
        return f"::{level} file={path}::{_escape(rest)}"
    return f"::{level}::{_escape(message)}"


def _escape(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


class Command(KubePostureCommand):
    help = "Check a checkout of the supply-chain policy repository."
    requires_system_checks: list = []
    requires_migrations_checks = False

    def add_arguments(self, parser):
        parser.add_argument("dir")
        parser.add_argument("--base", default=None, help="the checkout the change is made against")
        parser.add_argument("--approvals", type=int, default=None, help="how many people approved the change")
        parser.add_argument("--today", type=date.fromisoformat, default=None, help="YYYY-MM-DD; default today")
        parser.add_argument("--format", choices=("text", "github"), default="text")

    def handle(self, *args, dir, base=None, approvals=None, today=None, format="text", **opts):
        if approvals is not None and approvals < 0:
            raise CommandError("--approvals: 0 or more")
        try:
            tree = load_tree(dir)
        except PolicyFileError as exc:
            self._out("error", exc.problems, format)
            raise CommandError(f"{len(exc.problems)} problem(s) in {dir}") from None
        base_tree = None
        if base is not None:
            try:
                base_tree = load_tree(base)
            except PolicyFileError as exc:
                # A broken base must not block the change that repairs it: check without it.
                self._out("warning", [f"base {base}: {p}" for p in exc.problems], format)
        report = check(tree, today=today or timezone.localdate(), base=base_tree, approvals=approvals)
        self._out("warning", report.warnings, format)
        self._out("error", report.errors, format)
        if not report.ok:
            raise CommandError(f"{len(report.errors)} problem(s) in {dir}")
        self.stdout.write(f"ok: gate.mode {tree.policy.mode}, {len(tree.components)} component(s), "
                          f"{len(tree.decisions())} decision(s), {len(report.warnings)} warning(s)")

    def _out(self, level: str, lines: list[str], format: str) -> None:
        for line in lines:
            if format == "github":
                self.stdout.write(_annotation(level, line))
            else:
                (self.stderr if level == "error" else self.stdout).write(f"{level}: {line}")

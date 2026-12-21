#!/usr/bin/env python3
"""The supply-chain policy repository's workflow, push mode (docs/supply-chain-policy.md).

Run from a checkout of the repository's branch, in the KubePosture image (it uses
core.policy_repo for GitHub):

    python scripts/kp_policy.py --dir /policy            # push the policy, then open the proposals

1. Sends the commit's policy files (policy.yaml, global.yaml, components/) to
   POST /api/v1/gate/policy/snapshot/: KubePosture checks and applies them.
2. Asks POST /api/v1/gate/policy/proposals/ for that commit, and with the workflow's
   GITHUB_TOKEN opens one pull request per proposal not open yet (at most --max-new a run),
   starts the repository's check on each new branch (--check-workflow), and closes the open
   proposals with nothing left. An open pull request is never rewritten.

KubePosture: `--url` / KUBEPOSTURE_URL, the GitHub Actions OIDC token for `--audience`, Cloudflare
Access headers from CF_ACCESS_CLIENT_ID / CF_ACCESS_CLIENT_SECRET (scripts/kp_client_common.py).
GitHub: GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_REF, GITHUB_SERVER_URL, GITHUB_API_URL.

Exit 0: done; 1: KubePosture refused the policy (it keeps the previous one); 2: any other error.
"""
from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))   # core.*, when run as scripts/kp_policy.py

import kp_client_common as kc  # noqa: E402

SNAPSHOT = "/api/v1/gate/policy/snapshot/"
PROPOSALS = "/api/v1/gate/policy/proposals/"
TOP_FILES = ("policy.yaml", "policy.yml", "global.yaml", "global.yml")
KEEP = (".gitkeep", ".keep")
MAX_FILE_BYTES = 2 * 1024 * 1024


class Refused(Exception):
    """KubePosture refused the policy (HTTP 422): exit 1."""


def collect(root: Path) -> dict[str, str]:
    """The policy files of a checkout, as text: what KubePosture reads and nothing else."""
    if not root.is_dir():
        raise kc.ClientError(f"--dir {root}: not a directory")
    files: dict[str, str] = {}

    def add(path: Path) -> None:
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise kc.ClientError(f"{rel}: a symbolic link; policy files are regular files")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise kc.ClientError(f"{rel}: over {MAX_FILE_BYTES} bytes")
        try:
            files[rel] = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise kc.ClientError(f"{rel}: not UTF-8 text") from None

    for name in TOP_FILES:
        if (root / name).is_file():
            add(root / name)
    components = root / "components"
    if components.is_dir():
        for path in sorted(components.rglob("*")):
            if path.is_file() and path.name not in KEEP:
                add(path)
    return files


def branch_of(ref: str) -> str:
    if not ref.startswith("refs/heads/"):
        raise kc.ClientError(f"ref {ref!r}: run on a branch (refs/heads/…)")
    return ref[len("refs/heads/"):]


def _post(url: str, body: dict, token: str, headers: Mapping[str, str], opener: Callable) -> dict:
    try:
        return kc.post_json(url, body, token=token, headers=headers, opener=opener)
    except kc.ClientError as exc:
        if str(exc).startswith("kP answered HTTP 422"):
            raise Refused(str(exc)) from None
        raise


def github_repo(env: Mapping[str, str], branch: str, transport=None):
    from core import policy_repo as pr

    token, repository = env.get("GITHUB_TOKEN", ""), env.get("GITHUB_REPOSITORY", "")
    if not token or not repository:
        raise kc.ClientError("GITHUB_TOKEN and GITHUB_REPOSITORY are needed to open pull requests")
    server = env.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
    api = env.get("GITHUB_API_URL", "https://api.github.com")
    return pr.GitHubRepo(f"{server}/{repository}", branch, pr.Credentials(token=token), api_url=api,
                         transport=transport)


def report(pushed: dict, proposed: dict | None, applied: dict | None) -> str:
    lines = [f"### KubePosture policy {pushed.get('sha', '')[:12]}", "",
             f"Mode **{pushed.get('mode')}**: {pushed.get('components', 0)} component(s), "
             f"{pushed.get('sources', 0)} source(s), {pushed.get('decisions', 0)} decision(s), "
             f"{pushed.get('entries', 0)} quarantine entr(ies)."]
    for warning in (*pushed.get("skipped", []), *pushed.get("warnings", [])):
        lines.append(f"- warning: {kc.cell(warning)}")
    if proposed is not None and applied is not None:
        lines += ["", f"Proposals: {len(proposed.get('proposals', []))}; opened {len(applied['opened'])}, "
                      f"open already {len(applied['kept'])}, waiting {len(applied['waiting'])}, "
                      f"closed {len(applied['closed'])}.", ""]
        for p in applied["opened"]:
            lines.append(f"- opened `{p['branch']}`: {kc.cell(p['title'])}" + (f" {p['url']}" if p.get("url") else ""))
        for b in applied["waiting"]:
            lines.append(f"- waits for the next run: `{b}`")
        for b in applied["closed"]:
            lines.append(f"- closed `{b}`")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None, opener: Callable = urlopen,
         transport=None) -> int:
    env = kc.environ(env)
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    kc.add_common_args(p)
    p.add_argument("--dir", default=".", help="the checkout (default .)")
    p.add_argument("--sha", default=None, help="its commit (default env GITHUB_SHA)")
    p.add_argument("--ref", default=None, help="its branch, refs/heads/… (default env GITHUB_REF)")
    p.add_argument("--no-propose", action="store_true", help="push the policy only")
    p.add_argument("--max-new", type=int, default=10, help="pull requests opened at most per run (default 10)")
    p.add_argument("--check-workflow", default="check.yml",
                   help="the workflow started on each new branch; empty: none (default check.yml)")
    p.add_argument("--dry-run", action="store_true", help="push, then say which pull requests would change")
    args = p.parse_args(argv)
    try:
        if args.max_new < 0:
            raise kc.ClientError("--max-new: 0 or more")
        sha = (args.sha or env.get("GITHUB_SHA", "")).strip()
        ref = (args.ref or env.get("GITHUB_REF", "")).strip()
        if not sha:
            raise kc.ClientError("no commit: pass --sha or set GITHUB_SHA")
        branch = branch_of(ref)
        url = kc.base_url(args.url, env)
        headers = kc.extra_headers(args.header, env)
        files = collect(Path(args.dir))
        token = kc.get_token(args.audience, env, opener)
        pushed = _post(url + SNAPSHOT, {"sha": sha, "ref": ref, "files": files}, token, headers, opener)
        proposed = applied = None
        if not args.no_propose:
            proposed = _post(url + PROPOSALS, {"sha": sha}, token, headers, opener)
            from core import policy_repo as pr
            from core import proposals

            repo = github_repo(env, branch, transport)
            try:
                applied = proposals.apply(repo, proposed.get("proposals") or [],
                                          tuple(proposed.get("prefixes") or proposals.PREFIXES),
                                          max_new=args.max_new, dry_run=args.dry_run, dispatch=args.check_workflow)
            except pr.PolicyRepoError as exc:
                raise kc.ClientError(f"GitHub: {exc}") from None
    except Refused as exc:
        print(f"::error::KubePosture refused the policy, it keeps the previous one: {exc}", file=sys.stderr)
        return 1
    except kc.ClientError as exc:
        return kc.fail(exc, args.fail_open)
    kc.emit(report(pushed, proposed, applied), env)
    return 0


if __name__ == "__main__":
    sys.exit(main())

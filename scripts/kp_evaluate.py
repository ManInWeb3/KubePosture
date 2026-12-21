#!/usr/bin/env python3
"""May this image get its release tag? Sends a Trivy report to the KubePosture gate
(POST /api/v1/gate/evaluate/) and prints its answer as Markdown.

    trivy image --format json --list-all-pkgs --output trivy.json "$IMAGE@$DIGEST"
    python scripts/kp_evaluate.py trivy.json --repository ghcr.io/org/app --tag 1.4.2 --digest "$DIGEST"

Exit 0: verdict allow and released from quarantine; 1: blocked, or quarantined / held;
2: bad input, kP unreachable or an HTTP error (`--fail-open`: 0 when kP is down).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Mapping

import kp_client_common as kc

PATH = "/api/v1/gate/evaluate/"
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
SEVERITIES = frozenset({"critical", "high", "medium", "low", "info", "unknown"})
MAX_ROWS = 50


def bare_purl(purl: str) -> str:
    """pkg:type/ns/name@version?qualifiers#sub → pkg:type/ns/name (as core.cve.repos.bare_purl):
    `%40` is read as `@`, and the leading `@` of an npm scope is not a version."""
    purl = (purl or "").split("?", 1)[0].split("#", 1)[0]
    purl = purl.replace("%40", "@").replace("%2B", "+").replace("%2b", "+")
    head = 4 if purl.startswith("pkg:") else 0
    slash = purl.find("/", head)
    start = slash + 1 if slash >= 0 else head
    at = purl.rfind("@", start)
    return purl[:at] if at > start else purl


def _s(value, limit: int) -> str:
    return (value if isinstance(value, str) else "" if value is None else str(value)).strip()[:limit]


def _purl(obj: dict, key: str) -> str:
    ident = obj.get(key)
    return _s(ident.get("PURL"), 512) if isinstance(ident, dict) else ""


def _pkg_version(p: dict) -> str:
    """As Trivy writes InstalledVersion: [epoch:]version[-release]."""
    version = _s(p.get("Version"), 128)
    if p.get("Release"):
        version = f"{version}-{_s(p.get('Release'), 128)}"
    if p.get("Epoch"):
        version = f"{p['Epoch']}:{version}"
    return version[:128]


def convert(report, *, repository: str, tag: str, digest: str) -> dict:
    """A Trivy JSON report → one `images[]` entry of the evaluate request."""
    if not isinstance(report, dict):
        raise kc.ClientError("report: not a Trivy JSON report (expected an object)")
    meta = report.get("Metadata") if isinstance(report.get("Metadata"), dict) else {}
    repo_digests = [d for d in (meta.get("RepoDigests") or []) if isinstance(d, str)]
    if repo_digests and not any(d.rpartition("@")[2] == digest for d in repo_digests):
        raise kc.ClientError(
            f"report: scanned {', '.join(repo_digests[:3])}, not {digest}: a report of another image"
        )
    findings: dict[tuple, dict] = {}
    packages: dict[tuple, dict] = {}
    for result in report.get("Results") or []:
        if not isinstance(result, dict):
            continue
        for v in result.get("Vulnerabilities") or []:
            if not isinstance(v, dict) or not _s(v.get("VulnerabilityID"), 128):
                continue
            sev = _s(v.get("Severity"), 16).lower() or "unknown"
            f = {
                "id": _s(v.get("VulnerabilityID"), 128),
                "package": _s(v.get("PkgName"), 256),
                "installed": _s(v.get("InstalledVersion"), 128),
                "fixed": _s(v.get("FixedVersion"), 256),
                "purl": bare_purl(_purl(v, "PkgIdentifier")),
                "severity": sev if sev in SEVERITIES else "unknown",
            }
            findings.setdefault((f["id"], f["package"], f["installed"]), f)
        for p in result.get("Packages") or []:
            if not isinstance(p, dict) or not _s(p.get("Name"), 256):
                continue
            pkg = {"name": _s(p.get("Name"), 256), "version": _pkg_version(p),
                   "purl": _purl(p, "Identifier") or _purl(p, "PkgIdentifier")}
            packages.setdefault((pkg["name"], pkg["version"], pkg["purl"]), pkg)
    return {"repository": repository, "tag": tag, "digest": digest,
            "findings": list(findings.values()), "packages": list(packages.values())}


def default_run_url(env: Mapping[str, str]) -> str:
    server, repo, run = (env.get(k, "") for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID"))
    if server.startswith("https://") and repo and run:
        return f"{server.rstrip('/')}/{repo}/actions/runs/{run}"
    return ""


def build_body(args, image: dict, env: Mapping[str, str]) -> dict:
    run_url = default_run_url(env) if args.run_url is None else args.run_url.strip()
    if run_url and not run_url.startswith("https://"):
        raise kc.ClientError("--run-url: an https:// address")
    return {
        "source": (args.source or args.repository).strip(),
        "kind": "image",
        "version": (args.version or args.tag).strip(),
        "dry_run": bool(args.dry_run),
        "run_url": run_url,
        "images": [image],
    }


def quarantine(resp: dict) -> dict:
    """The quarantine block; none (an older kP, or no quarantine) is released."""
    q = resp.get("quarantine")
    q = q if isinstance(q, dict) else {}
    return {**q, "state": q.get("state") or "released"}


def passes(resp: dict) -> bool:
    return resp.get("verdict") == "allow" and quarantine(resp)["state"] == "released"


def _table(rows: list, title: str) -> list[str]:
    out = [f"#### {title} ({len(rows)})", "", "| repository | id | package | severity | band | unit |",
           "|---|---|---|---|---|---|"]
    for r in rows[:MAX_ROWS]:
        r = r if isinstance(r, dict) else {}
        out.append("| " + " | ".join(kc.cell(r.get(k)) for k in
                                      ("repository", "id", "package", "severity", "band", "unit")) + " |")
    if len(rows) > MAX_ROWS:
        out.append(f"\n… and {len(rows) - MAX_ROWS} more.")
    return out + [""]


def markdown(resp: dict, body: dict, base: str) -> str:
    image = body["images"][0]
    q = quarantine(resp)
    state = q["state"]
    if passes(resp):
        outcome = "PASS"
    elif resp.get("verdict") == "block":
        outcome = "BLOCKED"
    else:
        outcome = f"NOT RELEASED YET ({state})"
    lines = [
        f"### KubePosture release gate: {outcome}",
        "",
        f"`{body['source']}` version `{body['version']}`: `{image['repository']}@{image['digest']}`",
        "",
        "| verdict | mode | quarantine | dry run |",
        "|---|---|---|---|",
        f"| {kc.cell(resp.get('verdict'))} | {kc.cell(resp.get('mode') or 'enforce')} | {kc.cell(state)} "
        f"| {'yes' if body['dry_run'] else 'no'} |",
        "",
    ]
    if state != "released":
        until = f" until {q['until']}" if q.get("until") else ""
        profile = f" (profile `{q['profile']}`)" if q.get("profile") else ""
        lines += [f"Quarantine: **{state}**{until}{profile}.", ""]
    blocking = resp.get("blocking") or []
    would = resp.get("would_block") or []
    if blocking:
        lines += _table(blocking, "Blocking findings")
    if would and resp.get("mode") == "learning":
        lines += _table(would, "Would block in enforce mode")
    not_allowed = [n for n in (resp.get("not_allowed") or []) if isinstance(n, dict)]
    if not_allowed:
        lines += [f"#### Sources not allowed ({len(not_allowed)})", ""]
        lines += [f"- {kc.cell(n.get('kind'))} `{kc.cell(n.get('source'))}`" for n in not_allowed] + [""]
    release = resp.get("release")
    if isinstance(release, dict) and release.get("url"):
        url = str(release["url"])
        lines.append(f"[Release record]({base + url if url.startswith('/') else url})")
    elif body["dry_run"]:
        lines.append("Dry run: nothing recorded.")
    return "\n".join(lines).rstrip() + "\n"


def parse_args(argv):
    p = argparse.ArgumentParser(description="Ask the KubePosture gate whether an image may get its release tag.")
    p.add_argument("report", help="Trivy JSON report (`trivy image --format json --list-all-pkgs`); - for stdin")
    p.add_argument("--repository", required=True, help="image repository, e.g. ghcr.io/org/app")
    p.add_argument("--tag", required=True, help="the release tag the image would get")
    p.add_argument("--digest", required=True, help="the image digest, sha256:…")
    p.add_argument("--source", help="release source (default: the repository)")
    p.add_argument("--version", help="release version (default: the tag)")
    p.add_argument("--dry-run", action="store_true", help="judge without recording")
    p.add_argument("--run-url", help="link to this CI run (default: from GITHUB_* env)")
    kc.add_common_args(p)
    return p.parse_args(argv)


def _load(path: str):
    try:
        if path == "-":
            return json.load(sys.stdin)
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as exc:
        raise kc.ClientError(f"report {path}: {exc}") from None


def main(argv=None, *, env: Mapping[str, str] | None = None, opener: Callable | None = None,
         sleep: Callable[[float], None] | None = None) -> int:
    args = parse_args(argv)
    env = kc.environ(env)
    extra = {} if opener is None else {"opener": opener}
    try:
        digest = args.digest.strip()
        if not DIGEST_RE.fullmatch(digest):
            raise kc.ClientError("--digest: sha256: and 64 lowercase hex characters")
        if not args.repository.strip() or not args.tag.strip():
            raise kc.ClientError("--repository and --tag: required")
        base = kc.base_url(args.url, env)
        headers = kc.extra_headers(args.header, env)
        image = convert(_load(args.report), repository=args.repository.strip(), tag=args.tag.strip(),
                        digest=digest)
        body = build_body(args, image, env)
        token = kc.get_token(args.audience, env, **extra)
        resp = kc.post_json(base + PATH, body, token=token, headers=headers,
                            **extra, **({} if sleep is None else {"sleep": sleep}))
        if resp.get("verdict") not in ("allow", "block"):
            raise kc.ClientError(f"kP answered no verdict: {str(resp)[:200]}")
    except kc.ClientError as exc:
        return kc.fail(exc, args.fail_open)
    kc.emit(markdown(resp, body, base), env)
    return 0 if passes(resp) else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

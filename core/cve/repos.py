"""One spelling for an image repository and a package, wherever it was seen.

A runtime image runs from a mirror (`<registry>/mirror/docker.io/timberio/vector`),
a pipeline scans it upstream (`docker.io/timberio/vector`, or `timberio/vector`),
and a decision names it with globs. `canonical_repo` makes them comparable:
`CVE_MIRROR_PREFIXES` are stripped, Docker Hub gets its host and `library/`.
"""
from __future__ import annotations

import re
from functools import lru_cache
from urllib.parse import unquote

from django.conf import settings

from core.purl import normalize_purl, strip_version


def canonical_repo(repo: str) -> str:
    repo = (repo or "").strip().split("@", 1)[0]
    # A tag after the last slash: registry:port/name:tag keeps the port.
    head, _, last = repo.rpartition("/")
    if ":" in last:
        repo = f"{head}/{last.split(':', 1)[0]}" if head else last.split(":", 1)[0]
    for prefix in sorted(getattr(settings, "CVE_MIRROR_PREFIXES", []) or [], key=len, reverse=True):
        if prefix and repo.startswith(prefix):
            repo = repo[len(prefix):]
            break
    first = repo.split("/", 1)[0]
    if "/" not in repo or not ("." in first or ":" in first or first == "localhost"):
        repo = f"docker.io/{repo}"
    if repo.startswith(("index.docker.io/", "registry-1.docker.io/")):
        repo = "docker.io/" + repo.split("/", 1)[1]
    if repo.startswith("docker.io/") and repo.count("/") == 1:
        repo = "docker.io/library/" + repo.split("/", 1)[1]
    return repo


def glob_regex(pattern: str) -> str:
    """`*` any run of characters, `?` one; everything else literal (also valid as a Postgres ARE)."""
    return "^" + "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern) + "$"


@lru_cache(maxsize=1024)
def _glob_re(pattern: str) -> re.Pattern:
    return re.compile(glob_regex(pattern))


def glob_match(pattern: str, value: str) -> bool:
    return bool(_glob_re(pattern).match(value or ""))


def repo_matches(patterns, repo: str) -> bool:
    """Empty patterns: every repository. A pattern without a glob is canonicalised first."""
    if not patterns:
        return True
    repo = canonical_repo(repo)
    for p in patterns:
        p = (p or "").strip()
        if not p:
            continue
        if not any(c in p for c in "*?"):
            p = canonical_repo(p)
        if glob_match(p, repo):
            return True
    return False


def bare_purl(purl: str) -> str:
    """pkg:type/ns/name@version?qualifiers#sub → pkg:type/ns/name. `%40` is read as `@`
    (core.purl.normalize_purl), and the `@` of an npm scope is not a version."""
    return strip_version(normalize_purl((purl or "").split("?", 1)[0].split("#", 1)[0]))


def package_from_purl(purl: str) -> str:
    """The package name as Trivy reports it (PkgName) for a purl without version:
    Go and npm keep their namespace, Maven is group:artifact, deb/apk/rpm drop the distro."""
    purl = bare_purl(purl)
    if not purl.startswith("pkg:") or "/" not in purl:
        return ""
    ptype, _, rest = purl[4:].partition("/")
    rest = unquote(rest)
    if ptype in ("golang", "npm", "generic", "github", "oci"):
        return rest
    if ptype == "maven":
        return rest.replace("/", ":", 1)
    return rest.rsplit("/", 1)[-1]

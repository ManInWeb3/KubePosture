"""The supply-chain policy repository on GitHub: read it, write its first commit, propose changes.

Everything goes through GitHub's REST API (no git binary, no SSH), authenticated with a
fine-grained token or a GitHub App installation read from a mounted Secret
(`load_credentials`). The HTTP transport is injectable; core/tests/fake_github.py is the
GitHub the tests use. `MemoryRepo` is the same interface in memory, for tests of the code
that uses a repository.

    repo = from_settings()                 # None when POLICY_REPO_URL is empty
    snapshot = repo.read()                 # None while the repository has no commit
    repo.open_or_update_pr(branch="kubeposture/learned", title=..., body=..., changes={path: content})
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Protocol
from urllib.parse import quote, urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import settings

# (method, url, headers, body) -> (status, headers, body)
Transport = Callable[[str, str, dict, "bytes | None"], "tuple[int, dict, bytes]"]

API_VERSION = "2022-11-28"
MAX_FILES = 5000
MAX_BLOB_BYTES = 2 * 1024 * 1024
TOKEN_RENEW_BEFORE = 300            # seconds before an installation token's expires_at
CREDENTIAL_FILES = ("token", "app-id", "installation-id", "private-key")
_APP_FILES = CREDENTIAL_FILES[1:]
_RETRIED = (502, 503, 504)
_FILE_MODES = ("100644", "100755")  # regular files; symlinks and submodules are not read
_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
_BRANCH = re.compile(r"^[A-Za-z0-9._/-]+$")
_APP_ID = re.compile(r"^[A-Za-z0-9.]+$")
_DIGITS = re.compile(r"^[0-9]+$")
_LINK_NEXT = re.compile(r'<([^>]+)>\s*;\s*rel="next"')


class PolicyRepoError(Exception):
    """A policy repository operation failed. The message says which and why, never a secret."""


class NoChange(PolicyRepoError):
    """A proposal whose files the branch already holds: nothing to commit."""


class CredentialsError(PolicyRepoError):
    """The mounted credentials are missing, partial or malformed."""


@dataclass(frozen=True)
class Snapshot:
    sha: str                        # the commit read
    files: dict[str, bytes]         # every regular file of its tree, path -> content

    def write_to(self, root: Path) -> None:
        """Write every file under `root`, creating directories."""
        for path in self.files:
            _check_path(path)
        root = Path(root)
        for path, content in self.files.items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)


@dataclass(frozen=True)
class PullRequest:
    number: int
    url: str                        # html_url
    branch: str
    title: str
    draft: bool
    created: bool = False           # True when open_or_update_pr made it now


@dataclass(frozen=True, repr=False)
class Credentials:
    """A token, or a GitHub App (app_id, installation_id, private_key). repr shows the kind only."""
    token: str = ""
    app_id: str = ""
    installation_id: str = ""
    private_key: str = ""

    @property
    def kind(self) -> str:
        return "token" if self.token else "GitHub App"

    def __repr__(self) -> str:
        return f"Credentials(kind={self.kind!r})"


class PolicyRepo(Protocol):
    url: str
    ref: str

    def is_empty(self) -> bool:
        """True while the repository has no commit."""

    def read(self) -> Snapshot | None:
        """The files at the head of `ref`; None while the repository has no commit."""

    def init_commit(self, files: dict[str, bytes], message: str) -> str:
        """The first commit of an empty repository, on `ref`, holding `files`; its sha."""

    def open_or_update_pr(self, *, branch: str, title: str, body: str,
                          changes: dict[str, bytes | None], draft: bool = False) -> PullRequest:
        """`branch` as one commit on the head of `ref` with `changes` (None deletes), and its open PR."""

    def close_pr(self, branch: str, comment: str = "") -> bool:
        """Close the open PR of `branch` and delete the branch; False when there is none."""

    def open_prs(self, prefix: str) -> list[PullRequest]:
        """Open PRs whose head branch (in this repository) starts with `prefix`, by number."""


# ── Credentials and settings ────────────────────────────────────


def load_credentials(directory: str | Path) -> Credentials:
    """Read a mounted Secret: `token`, or `app-id`, `installation-id` and `private-key` (PEM)."""
    root = Path(directory)
    if not root.is_dir():
        raise CredentialsError(f"credentials directory {root} does not exist")
    found: dict[str, str] = {}
    for name in CREDENTIAL_FILES:
        path = root / name
        if not path.is_file():
            continue
        try:
            value = path.read_text().strip()
        except (OSError, UnicodeDecodeError) as e:
            raise CredentialsError(f"{path}: unreadable ({type(e).__name__})") from None
        if not value:
            raise CredentialsError(f"{path} is empty")
        found[name] = value
    app = [n for n in _APP_FILES if n in found]
    if "token" in found and app:
        raise CredentialsError(f"{root}: both `token` and GitHub App files ({', '.join(app)}): mount one kind")
    if "token" in found:
        token = found["token"]
        if not token.isascii() or not token.isprintable() or " " in token:
            raise CredentialsError(f"{root}/token: not a token (spaces or control characters)")
        return Credentials(token=token)
    if not app:
        raise CredentialsError(f"{root}: no credentials: `token`, or `app-id`, `installation-id` and `private-key`")
    missing = [n for n in _APP_FILES if n not in found]
    if missing:
        raise CredentialsError(f"{root}: GitHub App credentials incomplete, missing {', '.join(missing)}")
    if not _APP_ID.match(found["app-id"]):
        raise CredentialsError(f"{root}/app-id: not an app id or client id")
    if not _DIGITS.match(found["installation-id"]):
        raise CredentialsError(f"{root}/installation-id: not a number")
    try:
        key = serialization.load_pem_private_key(found["private-key"].encode(), password=None)
    except (ValueError, TypeError):
        key = None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CredentialsError(f"{root}/private-key: not an unencrypted PEM RSA private key")
    return Credentials(app_id=found["app-id"], installation_id=found["installation-id"],
                       private_key=found["private-key"])


def from_settings(*, transport: Transport | None = None) -> PolicyRepo | None:
    """The configured repository KubePosture reads itself; None when POLICY_REPO_URL is empty, or in
    push mode (no POLICY_REPO_CREDENTIALS_DIR: the repository's workflow sends its commits)."""
    url = settings.POLICY_REPO_URL.strip()
    directory = settings.POLICY_REPO_CREDENTIALS_DIR.strip()
    if not url or not directory:
        return None
    return GitHubRepo(url, settings.POLICY_REPO_REF, load_credentials(directory),
                      api_url=settings.POLICY_REPO_API_URL, transport=transport,
                      timeout=settings.POLICY_REPO_HTTP_TIMEOUT)


def parse_repo_url(url: str) -> tuple[str, str]:
    """`https://<host>/<owner>/<repo>[.git][/]` -> (owner, repo)."""
    expected = "expected https://<host>/<owner>/<repo>"
    try:
        parts = urlsplit(url.strip())
        parts.port  # noqa: B018 - raises on a malformed port
    except (ValueError, AttributeError):
        raise PolicyRepoError(f"policy repository URL: {expected}") from None
    if parts.scheme == "https" and (parts.username or parts.password):
        raise PolicyRepoError("policy repository URL must not carry credentials (mount them as a Secret)")
    segments = parts.path.rstrip("/").removesuffix(".git").split("/")
    if (parts.scheme != "https" or not parts.hostname or parts.query or parts.fragment
            or len(segments) != 3 or segments[0]
            or not all(_NAME.match(s) and s not in (".", "..") for s in segments[1:])):
        shown = "" if parts.username or parts.password else f" {url!r}"   # never echo a credential
        raise PolicyRepoError(f"policy repository URL{shown}: {expected}")
    return segments[1], segments[2]


# ── Checks shared by both implementations ───────────────────────


def path_problem(path) -> str:
    """What is wrong with a path in the repository; '' when nothing."""
    if (not isinstance(path, str) or not path or path.startswith("/") or "\\" in path or "\0" in path
            or any(part in ("", ".", "..") for part in path.split("/"))):
        return f"path {path!r}: must be relative, without '..', '.' or empty segments"
    return ""


def file_problem(path, content) -> str:
    """What is wrong with a file to write (content None: a deletion); '' when nothing."""
    problem = path_problem(path)
    if problem or content is None:
        return problem
    if not isinstance(content, bytes):
        return f"{path}: content must be bytes"
    if len(content) > MAX_BLOB_BYTES:
        return f"{path}: {len(content)} bytes, over the {MAX_BLOB_BYTES}-byte limit"
    return ""


def _check_path(path) -> None:
    problem = path_problem(path)
    if problem:
        raise PolicyRepoError(problem)


def _check_file(path, content) -> None:
    problem = file_problem(path, content)
    if problem:
        raise PolicyRepoError(problem)


def _check_branch(branch, ref: str) -> None:
    if (not isinstance(branch, str) or not _BRANCH.match(branch) or ".." in branch or "//" in branch
            or branch.startswith(("/", ".", "-")) or branch.endswith(("/", ".", ".lock"))):
        raise PolicyRepoError(f"branch {branch!r}: not a valid branch name")
    if branch == ref:
        raise PolicyRepoError(f"branch {branch!r} is the repository's ref: proposals need their own branch")


def _check_proposal(branch: str, title: str, changes: dict, ref: str) -> None:
    _check_branch(branch, ref)
    if not title.strip():
        raise PolicyRepoError("a pull request needs a title")
    for path, content in changes.items():
        _check_file(path, content)


def _check_init(files: dict) -> None:
    if not files:
        raise PolicyRepoError("the first commit needs at least one file")
    for path, content in files.items():
        _check_file(path, content)
        if content is None:
            raise PolicyRepoError(f"{path}: the first commit cannot delete")


def _blob_sha(content: bytes) -> str:
    """git's object id of a blob, as GitHub's trees list it."""
    return hashlib.sha1(b"blob %d\0" % len(content) + content).hexdigest()


def _b64(content: bytes) -> str:
    return base64.b64encode(content).decode()


# ── GitHub ──────────────────────────────────────────────────────


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        """A redirect comes back as its 3xx status: credentials never follow it elsewhere."""
        return None


def urllib_transport(timeout: float) -> Transport:
    """The default transport: urllib, no redirects."""
    opener = urllib.request.build_opener(_NoRedirect)

    def send(method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, dict, bytes]:
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with opener.open(request, timeout=timeout) as response:
                return response.status, dict(response.headers), response.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers or {}), e.read()

    return send


def _dig(data, *keys):
    for key in keys:
        if not isinstance(data, dict) or key not in data:
            raise PolicyRepoError(f"unexpected response from GitHub: no {'.'.join(keys)}")
        data = data[key]
    return data


class GitHubRepo:
    """The policy repository on GitHub, or GitHub Enterprise Server (`api_url` https://<host>/api/v3)."""

    def __init__(self, url: str, ref: str, credentials: Credentials, *, api_url: str = "https://api.github.com",
                 transport: Transport | None = None, timeout: float = 20, clock: Callable[[], float] = time.time):
        self.owner, self.name = parse_repo_url(url)
        _check_branch(ref, "")
        self.url = url
        self.ref = ref
        self._credentials = credentials
        self._api = api_url.rstrip("/")
        self._repo = f"/repos/{self.owner}/{self.name}"
        self._transport = transport or urllib_transport(timeout)
        self._clock = clock
        self._token = ""                    # the GitHub App's installation token
        self._token_until = 0.0
        self._blobs: dict[str, bytes] = {}  # blob sha -> content, of the last tree read

    # ── PolicyRepo ──

    def is_empty(self) -> bool:
        return self._head() is None

    def read(self) -> Snapshot | None:
        head = self._head()
        if head is None:
            return None
        sha, tree = head
        blobs: dict[str, bytes] = {}
        files: dict[str, bytes] = {}
        for path, (blob, _) in sorted(self._tree(tree).items()):
            content = self._blobs.get(blob)
            if content is None:
                content = self._blob(path, blob)
            blobs[blob] = files[path] = content
        self._blobs = blobs
        return Snapshot(sha, files)

    def init_commit(self, files: dict[str, bytes], message: str) -> str:
        """One root commit on `ref` holding `files`. GitHub's git data API refuses an empty
        repository, so the first file goes in through the Contents API; the rest are added on
        that tree, and `ref` is then forced to a root commit of the whole tree. The Contents
        commit is left unreachable: a reader sees one commit."""
        _check_init(files)
        if self._head() is not None:
            raise PolicyRepoError(f"{self.owner}/{self.name} is not empty: its first commit is written only once")
        first, *rest = sorted(files)
        _, put, _ = self._call("PUT", f"{self._repo}/contents/{quote(first)}",
                               {"message": message, "content": _b64(files[first]), "branch": self.ref}, ok=(201,))
        if not rest:
            return _dig(put, "commit", "sha")
        tree = self._write_tree(_dig(put, "commit", "tree", "sha"), {p: files[p] for p in rest})
        _, commit, _ = self._call("POST", f"{self._repo}/git/commits",
                                  {"message": message, "tree": tree, "parents": []}, ok=(201,))
        sha = _dig(commit, "sha")
        self._call("PATCH", f"{self._repo}/git/refs/heads/{quote(self.ref)}", {"sha": sha, "force": True})
        return sha

    def open_or_update_pr(self, *, branch: str, title: str, body: str,
                          changes: dict[str, bytes | None], draft: bool = False) -> PullRequest:
        """An existing PR keeps its draft state: GitHub's REST API cannot change it."""
        _check_proposal(branch, title, changes, self.ref)
        head = self._head()
        if head is None:
            raise PolicyRepoError(f"{self.owner}/{self.name} is empty: nothing to propose a change to")
        base, tree = head
        listing = self._tree(tree)
        effective: dict[str, bytes | None] = {}
        for path, content in sorted(changes.items()):
            current = listing.get(path)
            if content is None:
                if current is not None:
                    effective[path] = None
            elif current is None or current[0] != _blob_sha(content):
                effective[path] = content
        if not effective:
            raise NoChange(f"no change: {branch} would equal {self.ref}")
        new_tree = self._write_tree(tree, effective)
        _, commit, _ = self._call("POST", f"{self._repo}/git/commits",
                                  {"message": title, "tree": new_tree, "parents": [base]}, ok=(201,))
        sha = _dig(commit, "sha")
        status, _, _ = self._call("GET", f"{self._repo}/git/ref/heads/{quote(branch)}", allow=(404,))
        if status == 404:
            self._call("POST", f"{self._repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": sha}, ok=(201,))
        else:
            self._call("PATCH", f"{self._repo}/git/refs/heads/{quote(branch)}", {"sha": sha, "force": True})
        existing = self._find_pr(branch)
        if existing is not None:
            _, pr, _ = self._call("PATCH", f"{self._repo}/pulls/{existing}", {"title": title, "body": body})
            return self._pr(pr)
        _, pr, _ = self._call("POST", f"{self._repo}/pulls", {
            "title": title, "body": body, "head": branch, "base": self.ref, "draft": draft}, ok=(201,))
        return self._pr(pr, created=True)

    def close_pr(self, branch: str, comment: str = "") -> bool:
        number = self._find_pr(branch)
        if number is None:
            return False
        if comment:
            self._call("POST", f"{self._repo}/issues/{number}/comments", {"body": comment}, ok=(201,))
        self._call("PATCH", f"{self._repo}/pulls/{number}", {"state": "closed"})
        self._call("DELETE", f"{self._repo}/git/refs/heads/{quote(branch)}", ok=(204,), allow=(404, 422))
        return True

    def dispatch(self, workflow: str, branch: str) -> None:
        """Run `workflow` (a file name in .github/workflows) on `branch`: commits made with a workflow's
        GITHUB_TOKEN start no pull_request run, so the repository's check is started this way."""
        _check_branch(branch, "")
        if not _NAME.match(workflow):
            raise PolicyRepoError(f"workflow {workflow!r}: a file name in .github/workflows")
        self._call("POST", f"{self._repo}/actions/workflows/{quote(workflow)}/dispatches", {"ref": branch}, ok=(204,))

    def open_prs(self, prefix: str) -> list[PullRequest]:
        full_name = f"{self.owner}/{self.name}".lower()
        prs = [self._pr(p) for p in self._get_all(f"{self._repo}/pulls?state=open")
               if str(_dig(p, "head", "ref")).startswith(prefix)
               and str((_dig(p, "head").get("repo") or {}).get("full_name", "")).lower() == full_name]
        return sorted(prs, key=lambda p: p.number)

    # ── Git data ──

    def _head(self) -> tuple[str, str] | None:
        """(commit sha, tree sha) of `ref`; None while the repository has no commit."""
        status, data, _ = self._call("GET", f"{self._repo}/commits/{quote(self.ref)}", allow=(404, 409, 422))
        if status == 409:
            return None
        if status != 200:
            raise PolicyRepoError(f"{self.owner}/{self.name}: no branch {self.ref!r}, or the repository is not "
                                  f"visible to this {self._credentials.kind} (HTTP {status})")
        return _dig(data, "sha"), _dig(data, "commit", "tree", "sha")

    def _tree(self, sha: str) -> dict[str, tuple[str, int]]:
        """path -> (blob sha, size) of every regular file."""
        _, data, _ = self._call("GET", f"{self._repo}/git/trees/{sha}?recursive=1")
        if data.get("truncated"):
            raise PolicyRepoError(f"{self.owner}/{self.name}: tree listing truncated by GitHub; "
                                  f"keep the repository under {MAX_FILES} files")
        files = {e["path"]: (e["sha"], int(e.get("size") or 0)) for e in _dig(data, "tree")
                 if e.get("type") == "blob" and e.get("mode") in _FILE_MODES}
        if len(files) > MAX_FILES:
            raise PolicyRepoError(f"{self.owner}/{self.name}: {len(files)} files, over the limit of {MAX_FILES}")
        for path, (_, size) in files.items():
            if size > MAX_BLOB_BYTES:
                raise PolicyRepoError(f"{path}: {size} bytes, over the {MAX_BLOB_BYTES}-byte limit")
        return files

    def _blob(self, path: str, sha: str) -> bytes:
        _, data, _ = self._call("GET", f"{self._repo}/git/blobs/{sha}")
        if data.get("encoding") != "base64":
            raise PolicyRepoError(f"{path}: blob encoding {data.get('encoding')!r}, expected base64")
        content = base64.b64decode(_dig(data, "content"))
        if len(content) > MAX_BLOB_BYTES:
            raise PolicyRepoError(f"{path}: {len(content)} bytes, over the {MAX_BLOB_BYTES}-byte limit")
        return content

    def _write_tree(self, base_tree: str, changes: dict[str, bytes | None]) -> str:
        entries = []
        for path, content in sorted(changes.items()):
            sha = None
            if content is not None:
                _, blob, _ = self._call("POST", f"{self._repo}/git/blobs",
                                        {"content": _b64(content), "encoding": "base64"}, ok=(201,))
                sha = _dig(blob, "sha")
            entries.append({"path": path, "mode": "100644", "type": "blob", "sha": sha})
        _, tree, _ = self._call("POST", f"{self._repo}/git/trees", {"base_tree": base_tree, "tree": entries}, ok=(201,))
        return _dig(tree, "sha")

    def _find_pr(self, branch: str) -> int | None:
        head = quote(f"{self.owner}:{branch}", safe=":/")
        for pr in self._get_all(f"{self._repo}/pulls?state=open&head={head}"):
            if _dig(pr, "head", "ref") == branch:
                return int(_dig(pr, "number"))
        return None

    @staticmethod
    def _pr(data: dict, created: bool = False) -> PullRequest:
        return PullRequest(number=int(_dig(data, "number")), url=_dig(data, "html_url"),
                           branch=_dig(data, "head", "ref"), title=_dig(data, "title"),
                           draft=bool(data.get("draft")), created=created)

    # ── HTTP ──

    def _get_all(self, path: str) -> list:
        """Every page of a list endpoint, following the Link header."""
        items: list = []
        url: str | None = path + ("&" if "?" in path else "?") + "per_page=100"
        while url:
            _, page, headers = self._call("GET", url)
            if not isinstance(page, list):
                raise PolicyRepoError(f"GET {path}: expected a list from GitHub")
            items.extend(page)
            match = _LINK_NEXT.search(headers.get("link", ""))
            url = match.group(1) if match else None
            if url and not url.startswith(self._api + "/"):
                raise PolicyRepoError(f"GET {path}: next page outside {self._api}")
        return items

    def _authorization(self) -> str:
        if self._credentials.token:
            return f"Bearer {self._credentials.token}"
        if not self._token or self._clock() >= self._token_until - TOKEN_RENEW_BEFORE:
            self._renew_token()
        return f"Bearer {self._token}"

    def _renew_token(self) -> None:
        """Exchange a JWT signed with the App's key for an installation token scoped to this repository."""
        now = int(self._clock())
        claims = {"iat": now - 60, "exp": now + 540, "iss": self._credentials.app_id}
        assertion = jwt.encode(claims, self._credentials.private_key, algorithm="RS256")
        _, data, _ = self._call("POST", f"/app/installations/{self._credentials.installation_id}/access_tokens",
                                {"repositories": [self.name]}, ok=(201,), auth=f"Bearer {assertion}")
        token, expires = data.get("token"), data.get("expires_at")
        try:
            until = datetime.fromisoformat(str(expires).replace("Z", "+00:00")).timestamp()
        except ValueError:
            until = None
        if not isinstance(token, str) or not token or until is None:
            raise PolicyRepoError("GitHub App: installation token response without token or expires_at")
        self._token, self._token_until = token, until

    def _call(self, method: str, path: str, body: dict | None = None, *, ok: tuple = (200,),
              allow: tuple = (), auth: str | None = None) -> tuple[int, object, dict]:
        """(status, JSON payload, lower-cased headers). Statuses outside `ok` and `allow` raise."""
        url = path if path.startswith(self._api + "/") else self._api + path
        where = f"{method} {urlsplit(url).path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "kubeposture",
            "Authorization": auth or self._authorization(),
        }
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        for attempt in (1, 2):
            try:
                status, response_headers, raw = self._transport(method, url, dict(headers), data)
            except OSError as e:
                raise PolicyRepoError(f"{where}: {type(e).__name__}: {self._redact(str(e))}") from None
            if status not in _RETRIED or attempt == 2:
                break
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
            if status in ok:
                raise PolicyRepoError(f"{where}: HTTP {status}: response is not JSON") from None
        if status in ok or status in allow:
            return status, payload, {str(k).lower(): v for k, v in response_headers.items()}
        message = self._redact(_error_message(payload, raw))
        if status == 401:
            self._token = ""
            raise PolicyRepoError(f"{where}: HTTP 401: GitHub refused the {self._credentials.kind}: {message}")
        raise PolicyRepoError(f"{where}: HTTP {status}: {message}")

    def _redact(self, text: str) -> str:
        for secret in (self._credentials.token, self._token):
            if secret:
                text = text.replace(secret, "***")
        return text


def _error_message(payload, raw: bytes) -> str:
    """GitHub's message and its validation errors, or the start of a non-JSON body."""
    if isinstance(payload, dict) and payload.get("message"):
        details = [str(e.get("message") or e.get("code") or "") if isinstance(e, dict) else str(e)
                   for e in payload.get("errors") or []]
        return "; ".join([str(payload["message"]), *filter(None, details)])[:500]
    return raw[:200].decode(errors="replace").strip() or "no message"


# ── In memory ───────────────────────────────────────────────────


@dataclass
class MemoryCommit:
    sha: str
    message: str
    files: dict[str, bytes]
    parent: str | None = None


@dataclass
class MemoryPR:
    number: int
    branch: str
    title: str
    body: str
    draft: bool
    state: str = "open"             # open | closed | merged
    comments: list[str] = field(default_factory=list)


class MemoryRepo:
    """A policy repository in memory, for tests of code that uses one.

    `commits` is the history of `ref`, oldest first; `prs` every pull request by number;
    `files(branch)` a branch's files. `push` and `merge` stand in for people."""

    def __init__(self, files: dict[str, bytes] | None = None, *,
                 url: str = "https://github.com/example/supply-chain-policy", ref: str = "main"):
        self.url = url
        self.ref = ref
        self.refs: dict[str, str] = {}          # branch -> commit sha
        self.objects: dict[str, MemoryCommit] = {}
        self.prs: dict[int, MemoryPR] = {}
        self.dispatched: list[tuple[str, str]] = []     # (workflow, branch)
        if files:
            self.init_commit(files, "initial")

    @property
    def commits(self) -> list[MemoryCommit]:
        history = []
        sha = self.refs.get(self.ref)
        while sha:
            history.append(self.objects[sha])
            sha = self.objects[sha].parent
        return history[::-1]

    def files(self, branch: str | None = None) -> dict[str, bytes]:
        sha = self.refs.get(branch or self.ref)
        return dict(self.objects[sha].files) if sha else {}

    def is_empty(self) -> bool:
        return not self.refs

    def read(self) -> Snapshot | None:
        if not self.refs:
            return None
        if self.ref not in self.refs:
            raise PolicyRepoError(f"no branch {self.ref!r}")
        sha = self.refs[self.ref]
        return Snapshot(sha, dict(self.objects[sha].files))

    def init_commit(self, files: dict[str, bytes], message: str) -> str:
        _check_init(files)
        if self.refs:
            raise PolicyRepoError("the repository is not empty: its first commit is written only once")
        self.refs[self.ref] = self._commit(files, message, None)
        return self.refs[self.ref]

    def open_or_update_pr(self, *, branch: str, title: str, body: str,
                          changes: dict[str, bytes | None], draft: bool = False) -> PullRequest:
        _check_proposal(branch, title, changes, self.ref)
        base = self.read()
        if base is None:
            raise PolicyRepoError("the repository is empty: nothing to propose a change to")
        files = _apply(base.files, changes)
        if files == base.files:
            raise NoChange(f"no change: {branch} would equal {self.ref}")
        self.refs[branch] = self._commit(files, title, base.sha)
        pr = self._open(branch)
        created = pr is None
        if pr is None:
            pr = MemoryPR(len(self.prs) + 1, branch, title, body, draft)
            self.prs[pr.number] = pr
        pr.title, pr.body = title, body
        return PullRequest(pr.number, f"{self.url}/pull/{pr.number}", branch, title, pr.draft, created)

    def close_pr(self, branch: str, comment: str = "") -> bool:
        pr = self._open(branch)
        if pr is None:
            return False
        if comment:
            pr.comments.append(comment)
        pr.state = "closed"
        self.refs.pop(branch, None)
        return True

    def open_prs(self, prefix: str) -> list[PullRequest]:
        return [PullRequest(p.number, f"{self.url}/pull/{p.number}", p.branch, p.title, p.draft)
                for p in sorted(self.prs.values(), key=lambda p: p.number)
                if p.state == "open" and p.branch.startswith(prefix)]

    def dispatch(self, workflow: str, branch: str) -> None:
        if branch not in self.refs:
            raise PolicyRepoError(f"no branch {branch!r}")
        self.dispatched.append((workflow, branch))

    def push(self, changes: dict[str, bytes | None], message: str = "change") -> str:
        """A commit straight to `ref`, as a person pushing."""
        parent = self.refs[self.ref]
        self.refs[self.ref] = self._commit(_apply(self.objects[parent].files, changes), message, parent)
        return self.refs[self.ref]

    def merge(self, number: int) -> str:
        """Merge an open PR into `ref` (its branch's files win) and delete its branch."""
        pr = self.prs[number]
        if pr.state != "open":
            raise PolicyRepoError(f"PR #{number} is {pr.state}")
        files = self.files(pr.branch)
        self.refs[self.ref] = self._commit(files, pr.title, self.refs[self.ref])
        pr.state = "merged"
        self.refs.pop(pr.branch, None)
        return self.refs[self.ref]

    def _open(self, branch: str) -> MemoryPR | None:
        return next((p for p in self.prs.values() if p.state == "open" and p.branch == branch), None)

    def _commit(self, files: dict[str, bytes], message: str, parent: str | None) -> str:
        sha = hashlib.sha1(f"{len(self.objects)}:{parent}:{message}".encode()).hexdigest()
        self.objects[sha] = MemoryCommit(sha, message, dict(files), parent)
        return sha


def _apply(files: dict[str, bytes], changes: dict[str, bytes | None]) -> dict[str, bytes]:
    result = dict(files)
    for path, content in changes.items():
        if content is None:
            result.pop(path, None)
        else:
            result[path] = content
    return result

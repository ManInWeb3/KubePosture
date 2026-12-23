"""An in-memory GitHub REST API for one repository, callable as a core.policy_repo Transport.

Implements the endpoints the policy repository client uses, with GitHub's status codes and
response shapes: 409 on an empty repository, the Contents API creating its first branch,
trees with base_tree and deletions, refs, PRs filtered by head and paginated with Link
headers, and the GitHub App installation token exchange, which checks the JWT signature.
`requests` records every call; `fail` answers the next calls with the statuses it lists."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from datetime import UTC, datetime
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

import jwt


def git_blob_sha(content: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(content) + content).hexdigest()


class FakeGitHub:
    def __init__(self, owner: str = "acme", repo: str = "supply-chain-policy", *, token: str = "test-token",
                 app_id: str = "12345", installation_id: str = "67890", public_key=None,
                 api_url: str = "https://api.github.com", clock=time.time, token_ttl: int = 3600,
                 max_per_page: int = 100):
        self.owner, self.repo = owner, repo
        self.token = token
        self.app_id, self.installation_id, self.public_key = app_id, installation_id, public_key
        self.api = api_url.rstrip("/")
        self.clock = clock
        self.token_ttl = token_ttl
        self.max_per_page = max_per_page
        self.blobs: dict[str, bytes] = {}
        self.trees: dict[str, dict[str, tuple[str, str, str]]] = {}   # sha -> {path: (mode, type, sha)}
        self.commits: dict[str, dict] = {}                            # sha -> {tree, parents, message}
        self.refs: dict[str, str] = {}                                # branch -> commit sha
        self.pulls: list[dict] = []
        self.comments: dict[int, list[str]] = {}
        self.installation_tokens: dict[str, float] = {}               # token -> expiry
        self.token_requests: list[dict] = []                          # bodies of access_tokens calls
        self.requests: list[tuple[str, str, dict, bytes | None]] = []
        self.fail: list[int] = []
        self.dispatched: list[tuple[str, str]] = []                   # (workflow, ref)
        self.truncate_trees = False
        self._serial = 0
        r = rf"/repos/{re.escape(owner)}/{re.escape(repo)}"
        self._routes = [
            ("POST", r"/app/installations/(?P<id>[^/]+)/access_tokens", self._access_token),
            ("GET", rf"{r}/commits/(?P<ref>.+)", self._get_commit),
            ("GET", rf"{r}/git/trees/(?P<sha>[^/]+)", self._get_tree),
            ("GET", rf"{r}/git/blobs/(?P<sha>[^/]+)", self._get_blob),
            ("PUT", rf"{r}/contents/(?P<file>.+)", self._put_contents),
            ("POST", rf"{r}/git/blobs", self._post_blob),
            ("POST", rf"{r}/git/trees", self._post_tree),
            ("POST", rf"{r}/git/commits", self._post_commit),
            ("GET", rf"{r}/git/ref/heads/(?P<branch>.+)", self._get_ref),
            ("POST", rf"{r}/git/refs", self._post_ref),
            ("PATCH", rf"{r}/git/refs/heads/(?P<branch>.+)", self._patch_ref),
            ("DELETE", rf"{r}/git/refs/heads/(?P<branch>.+)", self._delete_ref),
            ("GET", rf"{r}/pulls", self._list_pulls),
            ("POST", rf"{r}/pulls", self._post_pull),
            ("PATCH", rf"{r}/pulls/(?P<n>\d+)", self._patch_pull),
            ("POST", rf"{r}/issues/(?P<n>\d+)/comments", self._post_comment),
            ("POST", rf"{r}/actions/workflows/(?P<workflow>[^/]+)/dispatches", self._dispatch),
        ]

    # ── Helpers for tests ──

    def seed(self, files: dict[str, bytes], *, branch: str = "main", modes: dict[str, str] | None = None) -> str:
        """A commit on `branch` (on its head, if any) holding exactly `files`."""
        modes = modes or {}
        entries = {}
        for path, content in files.items():
            mode = modes.get(path, "100644")
            entries[path] = (mode, "commit" if mode == "160000" else "blob", self._store_blob(content))
        parent = self.refs.get(branch)
        sha = self._store_commit(self._store_tree(entries), [parent] if parent else [], "seed")
        self.refs[branch] = sha
        return sha

    def files(self, branch: str = "main") -> dict[str, bytes]:
        sha = self.refs.get(branch)
        if sha is None:
            return {}
        tree = self.trees[self.commits[sha]["tree"]]
        return {p: self.blobs[s] for p, (_, kind, s) in tree.items() if kind == "blob"}

    def history(self, branch: str = "main") -> list[str]:
        """Commit messages from the head of `branch` back to its root."""
        out, sha = [], self.refs.get(branch)
        while sha:
            out.append(self.commits[sha]["message"])
            sha = (self.commits[sha]["parents"] or [None])[0]
        return out

    def add_pull(self, branch: str, *, head_repo: str | None = None, title: str = "external") -> dict:
        """An open PR as someone else made it; `head_repo` "<owner>/<repo>" makes it a fork's."""
        pr = self._new_pull(branch, "main", title, "", False, self.refs.get(branch, "0" * 40))
        if head_repo is not None:
            pr["head"]["repo"] = {"full_name": head_repo}
        return pr

    # ── Transport ──

    def __call__(self, method: str, url: str, headers: dict, body: bytes | None) -> tuple[int, dict, bytes]:
        self.requests.append((method, url, dict(headers), body))
        if self.fail:
            return self._reply(self.fail.pop(0), {"message": "Server Error"})
        parts = urlsplit(url)
        prefix = urlsplit(self.api).path
        if not url.startswith(self.api + "/"):
            return self._reply(404, {"message": "Not Found"})
        path = unquote(parts.path[len(prefix):])
        query = {k: v[-1] for k, v in parse_qs(parts.query).items()}
        try:
            payload = json.loads(body) if body else {}
        except ValueError:
            return self._reply(400, {"message": "Problems parsing JSON"})
        for route_method, pattern, handler in self._routes:
            m = re.fullmatch(pattern, path)
            if m and route_method == method:
                if handler != self._access_token and not self._authorized(headers):
                    return self._reply(401, {"message": "Bad credentials"})
                return handler(payload=payload, query=query, path=path, headers=headers, **m.groupdict())
        return self._reply(404, {"message": "Not Found"})

    @staticmethod
    def _reply(status: int, payload=None, headers: dict | None = None) -> tuple[int, dict, bytes]:
        raw = b"" if payload is None else json.dumps(payload).encode()
        return status, {"Content-Type": "application/json; charset=utf-8", **(headers or {})}, raw

    def _bearer(self, headers: dict) -> str:
        value = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
        return value[len("Bearer "):] if value.startswith("Bearer ") else ""

    def _authorized(self, headers: dict) -> bool:
        token = self._bearer(headers)
        if not token:
            return False
        if self.token and token == self.token:
            return True
        return self.installation_tokens.get(token, 0) > self.clock()

    # ── Storage ──

    def _store_blob(self, content: bytes) -> str:
        sha = git_blob_sha(content)
        self.blobs[sha] = content
        return sha

    def _store_tree(self, entries: dict) -> str:
        sha = hashlib.sha1(json.dumps(sorted(entries.items())).encode()).hexdigest()
        self.trees[sha] = dict(entries)
        return sha

    def _store_commit(self, tree: str, parents: list[str], message: str) -> str:
        self._serial += 1
        sha = hashlib.sha1(f"{self._serial}:{tree}:{parents}:{message}".encode()).hexdigest()
        self.commits[sha] = {"tree": tree, "parents": parents, "message": message}
        return sha

    def _commit_json(self, sha: str) -> dict:
        c = self.commits[sha]
        return {"sha": sha, "tree": {"sha": c["tree"]}, "message": c["message"],
                "parents": [{"sha": p} for p in c["parents"]]}

    def _empty(self):
        return self._reply(409, {"message": "Git Repository is empty."}) if not self.refs else None

    def _ancestors(self, sha: str) -> set[str]:
        seen, todo = set(), [sha]
        while todo:
            s = todo.pop()
            if s not in seen:
                seen.add(s)
                todo.extend(self.commits[s]["parents"])
        return seen

    # ── Endpoints ──

    def _access_token(self, *, id, payload, headers, **_):
        try:
            claims = jwt.decode(self._bearer(headers), self.public_key, algorithms=["RS256"],
                                options={"verify_exp": False, "verify_iat": False, "require": ["iat", "exp", "iss"]})
        except (jwt.InvalidTokenError, TypeError, ValueError):
            return self._reply(401, {"message": "A JSON web token could not be decoded"})
        now = self.clock()
        if str(claims["iss"]) != self.app_id or not claims["iat"] <= now < claims["exp"] \
                or claims["exp"] - claims["iat"] > 600:
            return self._reply(401, {"message": "'Issued at' or 'Expiration time' claim is invalid"})
        if id != self.installation_id:
            return self._reply(404, {"message": "Not Found"})
        self.token_requests.append(payload)
        token = f"ghs_fake{len(self.installation_tokens) + 1}"
        expires = int(now) + self.token_ttl
        self.installation_tokens[token] = expires
        return self._reply(201, {"token": token, "repository_selection": "selected",
                                 "expires_at": datetime.fromtimestamp(expires, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")})

    def _get_commit(self, *, ref, **_):
        if empty := self._empty():
            return empty
        sha = self.refs.get(ref) or (ref if ref in self.commits else None)
        if sha is None:
            return self._reply(422, {"message": f"No commit found for SHA: {ref}"})
        c = self.commits[sha]
        return self._reply(200, {"sha": sha, "commit": {"message": c["message"], "tree": {"sha": c["tree"]}},
                                 "parents": [{"sha": p} for p in c["parents"]]})

    def _get_tree(self, *, sha, query, **_):
        if sha not in self.trees:
            return self._reply(404, {"message": "Not Found"})
        entries, dirs = [], set()
        for path, (mode, kind, obj) in sorted(self.trees[sha].items()):
            parts = path.split("/")
            if not query.get("recursive") and len(parts) > 1:
                dirs.add(parts[0])
                continue
            for i in range(1, len(parts)):
                dirs.add("/".join(parts[:i]))
            entry = {"path": path, "mode": mode, "type": kind, "sha": obj}
            if kind == "blob":
                entry["size"] = len(self.blobs[obj])
            entries.append(entry)
        entries += [{"path": d, "mode": "040000", "type": "tree", "sha": hashlib.sha1(d.encode()).hexdigest()}
                    for d in sorted(dirs)]
        return self._reply(200, {"sha": sha, "tree": entries, "truncated": self.truncate_trees})

    def _get_blob(self, *, sha, **_):
        if sha not in self.blobs:
            return self._reply(404, {"message": "Not Found"})
        content = self.blobs[sha]
        return self._reply(200, {"sha": sha, "size": len(content), "encoding": "base64",
                                 "content": base64.encodebytes(content).decode()})

    def _put_contents(self, *, file, payload, **_):
        path = file
        if not payload.get("message") or "content" not in payload:
            return self._reply(422, {"message": "Invalid request.", "errors": ["message and content are required"]})
        try:
            content = base64.b64decode(payload["content"], validate=True)
        except ValueError:
            return self._reply(422, {"message": "content is not valid Base64"})
        branch = payload.get("branch") or "main"
        if self.refs and branch not in self.refs:
            return self._reply(404, {"message": f"Branch {branch} not found"})
        parent = self.refs.get(branch)
        entries = dict(self.trees[self.commits[parent]["tree"]]) if parent else {}
        if path in entries and payload.get("sha") != entries[path][2]:
            return self._reply(422, {"message": 'Invalid request.\n\n"sha" wasn\'t supplied.'})
        blob = self._store_blob(content)
        entries[path] = ("100644", "blob", blob)
        sha = self._store_commit(self._store_tree(entries), [parent] if parent else [], payload["message"])
        self.refs[branch] = sha
        return self._reply(201, {"content": {"path": path, "sha": blob}, "commit": self._commit_json(sha)})

    def _post_blob(self, *, payload, **_):
        if empty := self._empty():
            return empty
        if payload.get("encoding") == "base64":
            content = base64.b64decode(payload.get("content", ""))
        else:
            content = str(payload.get("content", "")).encode()
        return self._reply(201, {"sha": self._store_blob(content)})

    def _post_tree(self, *, payload, **_):
        if empty := self._empty():
            return empty
        base = payload.get("base_tree")
        if base is not None and base not in self.trees:
            return self._reply(422, {"message": "Invalid tree info", "errors": ["base_tree is not a valid tree"]})
        entries = dict(self.trees[base]) if base else {}
        for e in payload.get("tree", []):
            path = e.get("path", "")
            if not path or path.startswith("/") or "" in path.split("/"):
                return self._reply(422, {"message": f"Invalid tree path {path!r}"})
            if "sha" in e and e["sha"] is None:
                if path not in entries:
                    return self._reply(422, {"message": f"Cannot delete {path}: not in base_tree"})
                del entries[path]
                continue
            if "content" in e:
                sha = self._store_blob(str(e["content"]).encode())
            elif e.get("sha") in self.blobs:
                sha = e["sha"]
            else:
                return self._reply(422, {"message": "Invalid tree info", "errors": [f"{path}: unknown object"]})
            entries[path] = (e.get("mode", "100644"), e.get("type", "blob"), sha)
        return self._reply(201, {"sha": self._store_tree(entries), "truncated": False})

    def _post_commit(self, *, payload, **_):
        if empty := self._empty():
            return empty
        tree, parents = payload.get("tree"), payload.get("parents", [])
        if tree not in self.trees or any(p not in self.commits for p in parents):
            return self._reply(422, {"message": "Tree SHA does not exist or parent SHA does not exist"})
        return self._reply(201, self._commit_json(self._store_commit(tree, list(parents), payload.get("message", ""))))

    def _get_ref(self, *, branch, **_):
        if empty := self._empty():
            return empty
        if branch not in self.refs:
            return self._reply(404, {"message": "Not Found"})
        return self._reply(200, {"ref": f"refs/heads/{branch}", "object": {"sha": self.refs[branch], "type": "commit"}})

    def _post_ref(self, *, payload, **_):
        if empty := self._empty():
            return empty
        ref, sha = str(payload.get("ref", "")), payload.get("sha")
        if not ref.startswith("refs/heads/") or len(ref) == len("refs/heads/"):
            return self._reply(422, {"message": "Reference name is not valid"})
        if sha not in self.commits:
            return self._reply(422, {"message": "Object does not exist"})
        branch = ref[len("refs/heads/"):]
        if branch in self.refs:
            return self._reply(422, {"message": "Reference already exists"})
        self.refs[branch] = sha
        return self._reply(201, {"ref": ref, "object": {"sha": sha, "type": "commit"}})

    def _patch_ref(self, *, branch, payload, **_):
        if branch not in self.refs:
            return self._reply(422, {"message": "Reference does not exist"})
        sha = payload.get("sha")
        if sha not in self.commits:
            return self._reply(422, {"message": "Object does not exist"})
        if not payload.get("force") and self.refs[branch] not in self._ancestors(sha):
            return self._reply(422, {"message": "Update is not a fast forward"})
        self.refs[branch] = sha
        return self._reply(200, {"ref": f"refs/heads/{branch}", "object": {"sha": sha, "type": "commit"}})

    def _dispatch(self, *, workflow, payload, **_):
        ref = str(payload.get("ref", ""))
        if ref not in self.refs:
            return self._reply(422, {"message": f"No ref found for: {ref}"})
        self.dispatched.append((workflow, ref))
        return self._reply(204)

    def _delete_ref(self, *, branch, **_):
        if branch not in self.refs:
            return self._reply(422, {"message": "Reference does not exist"})
        del self.refs[branch]
        for pr in self.pulls:            # GitHub closes the PRs of a deleted head branch
            if pr["state"] == "open" and pr["head"]["ref"] == branch:
                pr["state"] = "closed"
        return self._reply(204)

    def _list_pulls(self, *, query, path, **_):
        state, head = query.get("state", "open"), query.get("head")
        prs = [p for p in self.pulls if state == "all" or p["state"] == state]
        if head:
            owner, _, branch = head.partition(":")
            prs = [p for p in prs if p["head"]["ref"] == branch
                   and p["head"]["repo"]["full_name"].split("/")[0] == owner]
        prs.sort(key=lambda p: -p["number"])           # GitHub's default: newest first
        per_page = min(int(query.get("per_page", 30)), self.max_per_page)
        page = int(query.get("page", 1))
        last = max(1, -(-len(prs) // per_page))
        headers = {}
        if page < last:
            def link(n):
                return f"<{self.api}{path}?{urlencode({**query, 'page': n})}>"
            headers["Link"] = f'{link(page + 1)}; rel="next", {link(last)}; rel="last"'
        return self._reply(200, prs[(page - 1) * per_page:page * per_page], headers)

    def _new_pull(self, branch, base, title, body, draft, sha) -> dict:
        self._serial += 1
        number = len(self.pulls) + 1
        pr = {"number": number, "state": "open", "title": title, "body": body, "draft": draft,
              "html_url": f"https://github.com/{self.owner}/{self.repo}/pull/{number}",
              "head": {"ref": branch, "sha": sha, "repo": {"full_name": f"{self.owner}/{self.repo}"}},
              "base": {"ref": base}}
        self.pulls.append(pr)
        return pr

    def _post_pull(self, *, payload, **_):
        head = str(payload.get("head", "")).split(":")[-1]
        base = payload.get("base")
        if not payload.get("title") or head not in self.refs or base not in self.refs:
            return self._reply(422, {"message": "Validation Failed",
                                     "errors": [{"resource": "PullRequest", "field": "head", "code": "invalid"}]})
        if any(p["state"] == "open" and p["head"]["ref"] == head and p["base"]["ref"] == base for p in self.pulls):
            return self._reply(422, {"message": "Validation Failed", "errors": [
                {"message": f"A pull request already exists for {self.owner}:{head}."}]})
        pr = self._new_pull(head, base, payload["title"], payload.get("body", ""), bool(payload.get("draft")),
                            self.refs[head])
        return self._reply(201, pr)

    def _pull(self, n: str) -> dict | None:
        return next((p for p in self.pulls if p["number"] == int(n)), None)

    def _patch_pull(self, *, n, payload, **_):
        pr = self._pull(n)
        if pr is None:
            return self._reply(404, {"message": "Not Found"})
        for key in ("title", "body", "state"):
            if key in payload:
                pr[key] = payload[key]
        return self._reply(200, pr)

    def _post_comment(self, *, n, payload, **_):
        if self._pull(n) is None:
            return self._reply(404, {"message": "Not Found"})
        self.comments.setdefault(int(n), []).append(payload.get("body", ""))
        return self._reply(201, {"id": len(self.comments), "body": payload.get("body", "")})

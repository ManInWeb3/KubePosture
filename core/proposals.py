"""What KubePosture proposes to the policy repository, as files and paste-ready YAML.

- the initial commit: the template (deploy/supply-chain-policy) and one component file per
  learned tool (`purpose` / `owner` TODO, no decisions: the ratchet is the baseline);
Each proposal is one pull request, opened once: an open one is never rewritten (people may be
editing it) and is closed when nothing is left to propose.

- `renewals/<component>`: a decision expiring within `RENEW_DAYS` whose finding is still
  present gets its `expires` moved, reason and owner kept;
- `proposals/<component>`: undecided findings that would block a release, as entries with
  `reason: TODO` (the repository's check fails until Security writes it), in a draft PR;
- `sources/<tool>`: the component file of a tool learned since, one PR per tool (learning
  mode only).

Pull mode: `run()` opens them through core.policy_repo. Push mode: `for_commit()` answers them
to the repository's workflow, which opens them (scripts/kp_policy.py).

Edits keep a file's text: an entry is inserted, or a value replaced, at its position in the
file (yaml.compose marks), so comments and order stay as Security wrote them.
docs/supply-chain-policy.md.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

import yaml
from django.conf import settings
from django.utils import timezone

from core import policy_file as pf

RENEW_DAYS = 7
TEMPLATE_DIR = "deploy/supply-chain-policy"
_SKIP = {"components/.gitkeep"}


def template_dir() -> Path:
    return Path(settings.BASE_DIR) / TEMPLATE_DIR


def template_files() -> dict[str, bytes]:
    root = template_dir()
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def _scalar(value) -> str:
    out = yaml.safe_dump(value, default_flow_style=True, allow_unicode=True, width=10_000).strip()
    return out[:-4].strip() if out.endswith("\n...") else out.removesuffix("...").strip()


def _list(values) -> str:
    return "[" + ", ".join(_scalar(v) for v in values) + "]"


# ── Component files ──────────────────────────────────────────────


def component_file(tool: str, *, charts=(), images=(), purpose="TODO", owner="TODO", note: str = "",
                   chart_unknown: bool = False) -> bytes:
    """`TODO` where a person must write something: a chart seen only by its label, or no image at all."""
    lines = [f"# {note}"] if note else []
    lines += [f"purpose: {_scalar(purpose)}", f"owner: {_scalar(owner)}",
              f"charts: {_list(sorted(charts) or (['TODO'] if chart_unknown else []))}",
              f"images: {_list(sorted(images) or ['TODO'])}"]
    return ("\n".join(lines) + "\n").encode()


def learned_files(groups: dict[str, dict[str, list]], *, existing=()) -> dict[str, bytes]:
    """groups: tool → kind → LearnedSource rows (core.learning.learned). Tools with a file already are left out."""
    out = {}
    for tool, kinds in sorted(groups.items()):
        path = f"components/{tool}.yaml"
        if path in existing:
            continue
        charts = {r.pattern for r in kinds.get("chart", []) if r.via != "label"}
        labels = sorted({r.pattern for r in kinds.get("chart", []) if r.via == "label"})
        images = {r.pattern for r in kinds.get("image", [])}
        clusters = sorted({c for rows in kinds.values() for r in rows for c in (r.clusters or [])})
        note = "Learned by KubePosture" + (f" in {', '.join(clusters)}" if clusters else " from gate requests")
        if labels and not charts:
            note += f"; chart (helm.sh/chart label, repository unknown): {', '.join(labels)}"
        out[path] = component_file(tool, charts=charts, images=images, note=note, chart_unknown=bool(labels))
    return out


def initial_files(groups) -> dict[str, bytes]:
    files = {k: v for k, v in template_files().items() if k not in _SKIP}
    learned = learned_files(groups)
    files.update(learned)
    if not learned:
        files["components/.gitkeep"] = b""
    return files


# ── Decision entries ─────────────────────────────────────────────


@dataclass
class Finding:
    """A finding to propose a decision for."""
    id: str
    purl: str
    package: str
    band: str
    severity: str = ""
    repositories: tuple[str, ...] = ()
    facts: list[str] = field(default_factory=list)


def expiry(band: str, limits: dict, today: date | None = None) -> date:
    """Today + the band's `decisions.max_days` (the policy's, else the template's defaults)."""
    today = today or timezone.localdate()
    days = int((limits or {}).get(band) or pf.DEFAULTS["decisions"]["max_days"].get(band, 30))
    # The class limits (core.cve.classify) are the person's to apply: the repository's check holds the band's.
    return today + timedelta(days=days)


def entry_yaml(f: Finding, *, limits: dict, today: date | None = None, indent: str = "  ",
               status: str = "accepted", expires: date | None = None, reason: str = "TODO") -> str:
    """One `decisions:` list item, `reason: TODO` unless given, facts as comments. A finding with no purl
    cannot be written as an entry (the policy names packages by purl): a comment says so.
    `not_affected` adds `justification` and `evidence`, TODO for a person to write."""
    lines = [f"{indent}# {fact}" for fact in f.facts]
    if not f.purl:
        return "\n".join(lines + [f"{indent}# {f.id} in {f.package or 'an unknown package'}: no purl reported, "
                                  "write `package:` by hand"]) + "\n"
    lines += [
        f"{indent}- id: {_scalar(f.id)}",
        f"{indent}  package: {_scalar(f.purl)}",
        f"{indent}  status: {status}",
        f"{indent}  band: {f.band}",
        f"{indent}  expires: {(expires or expiry('not_affected' if status == 'not_affected' else f.band, limits, today)).isoformat()}",
        f"{indent}  reason: {_scalar(reason)}",
        f"{indent}  owner: TODO",
    ]
    if status == "not_affected":
        lines += [f"{indent}  justification: TODO", f"{indent}  evidence: TODO"]
    return "\n".join(lines) + "\n"


def decisions_yaml(findings: list[Finding], *, limits: dict, today: date | None = None) -> str:
    """Paste-ready: `decisions:` and its entries."""
    return "decisions:\n" + "".join(entry_yaml(f, limits=limits, today=today) for f in findings)


def quarantine_yaml(kind: str, digest: str, *, until: date | None = None) -> str:
    """Paste-ready `release:` or `hold:` entry for one digest."""
    lines = [f"{kind}:", f"  - digest: {_scalar(digest)}"]
    if kind == "hold":
        lines.append(f"    until: {(until or timezone.localdate() + timedelta(days=7)).isoformat()}")
    lines += ["    reason: TODO", "    owner: TODO"]
    return "\n".join(lines) + "\n"


# ── Editing a file in place ──────────────────────────────────────


class EditError(ValueError):
    pass


def _mapping_value(node, key: str):
    if not isinstance(node, yaml.MappingNode):
        return None
    for k, v in node.value:
        if isinstance(k, yaml.ScalarNode) and k.value == key:
            return v
    return None


def add_entries(text: str, entries: str) -> str:
    """Append `decisions:` entries (from entry_yaml, two-space indent) to a component file's text."""
    root = yaml.compose(text) if text.strip() else None
    if root is not None and not isinstance(root, yaml.MappingNode):
        raise EditError("not a mapping")
    node = _mapping_value(root, "decisions") if root is not None else None
    if node is None:
        sep = "" if not text or text.endswith("\n") else "\n"
        return f"{text}{sep}decisions:\n{entries}"
    if not isinstance(node, yaml.SequenceNode):
        raise EditError("decisions: not a list")
    if node.flow_style or not node.value:
        # `decisions: []` or a flow list: rewritten as a block list.
        if node.value:
            raise EditError("decisions: a flow list with entries; write it as a block list")
        start, end = node.start_mark.index, node.end_mark.index
        return text[:start].rstrip(" ") + "\n" + entries + text[end:].lstrip("\n")
    # Block list: where it ends (the next key, or the end of the file), indented as its items are.
    column = node.start_mark.column
    body = entries if column == 2 else "".join(
        (" " * column + line[2:] if line.startswith("  ") else line) + "\n" for line in entries.splitlines())
    insert = node.end_mark.index
    if insert < len(text):
        insert = text.rfind("\n", 0, insert) + 1     # the start of the line the next key is on
    prefix = "" if insert == 0 or text[insert - 1] == "\n" else "\n"
    return text[:insert] + prefix + body + text[insert:]


def set_expires(text: str, index: int, new: date) -> str:
    """`decisions[index].expires` → `new`, the rest of the text untouched."""
    root = yaml.compose(text)
    node = _mapping_value(root, "decisions")
    if not isinstance(node, yaml.SequenceNode) or index >= len(node.value):
        raise EditError(f"decisions[{index}]: not found")
    value = _mapping_value(node.value[index], "expires")
    if value is None:
        raise EditError(f"decisions[{index}].expires: not found")
    return text[:value.start_mark.index] + new.isoformat() + text[value.end_mark.index:]


# ── Proposal pull requests ───────────────────────────────────────


@dataclass
class Proposal:
    branch: str
    title: str
    body: str
    changes: dict[str, bytes]
    draft: bool = False

    def as_dict(self) -> dict:
        return {"branch": self.branch, "title": self.title, "body": self.body, "draft": self.draft,
                "files": {path: content.decode("utf-8") for path, content in sorted(self.changes.items())}}


PREFIXES = ("renewals/", "proposals/", "sources/")
RECENT_DAYS = 30


def _still_present(d, since) -> bool:
    """A decision's finding runs somewhere, or is in a release evaluated lately."""
    from core.cve.units import scoped_findings
    from core.models import CandidateFinding

    vuln, _, package = d.unit_key.partition("|")
    ids = {vuln, *(d.aliases or [])}
    qs, _scope = scoped_findings({})
    if qs.filter(vuln_id__in=ids, pkg_name=package).exists():
        return True
    return CandidateFinding.objects.filter(unit_key=d.unit_key, image__release__evaluated_at__gte=since).exists()


def renewals(files: dict[str, bytes], limits: dict, *, today: date, now) -> list[Proposal]:
    from core.models import UnitDecision

    soon = today + timedelta(days=RENEW_DAYS)
    since = now - timedelta(days=RECENT_DAYS)
    by_file: dict[str, list] = {}
    for d in UnitDecision.objects.filter(source=UnitDecision.Source.GIT, expires__gte=today, expires__lte=soon):
        path, _, where = d.source_path.partition(": ")
        if not where.startswith("decisions[") or path not in files or not _still_present(d, since):
            continue
        by_file.setdefault(path, []).append((int(where[len("decisions["):-1]), d))
    out = []
    for path, items in sorted(by_file.items()):
        text = files[path].decode()
        lines = []
        for index, d in sorted(items, key=lambda x: x[0]):
            new = expiry(d.band, limits, today)
            if new <= d.expires:
                continue
            text = set_expires(text, index, new)
            lines.append(f"- `{d.unit_key}` ({d.band}): {d.expires} → {new}, still present")
        if not lines:
            continue
        name = Path(path).stem
        out.append(Proposal(
            branch=f"renewals/{name}", title=f"{name}: renew {len(lines)} decision(s)",
            body="Decisions that expire within a week while their finding is still present. "
                 "Reason and owner are kept: change them if they no longer hold.\n\n" + "\n".join(lines)
                 + "\n\nProposed by KubePosture (`propose_policy`).",
            changes={path: text.encode()}))
    return out


def blocking_findings(rules, *, now) -> dict[str, list[Finding]]:
    """component → undecided findings that would block a release evaluated lately."""
    from core.cve.decisions import Matcher
    from core.cve.repos import canonical_repo
    from core.models import CandidateFinding

    since = now - timedelta(days=RECENT_DAYS)
    matcher = Matcher()
    out: dict[str, dict[tuple, Finding]] = {}
    rows = (CandidateFinding.objects.filter(blocking=True, image__release__evaluated_at__gte=since)
            .select_related("image__release").order_by("vuln_id", "pkg_name"))
    for f in rows:
        rel = f.image.release
        comp = rules.component_for("chart", rel.source) if rel.kind == "chart" else rules.component_for(
            "image", canonical_repo(rel.source))
        comp = comp or rules.component_for("image", f.image.repository)
        if comp is None:
            continue
        ids = {f.vuln_id, *(f.aliases or [])}
        if matcher.match(ids, f.pkg_name, f.purl, f.image.repository, f.band) is not None:
            continue
        key = (f.vuln_id, f.purl or f.pkg_name)
        found = out.setdefault(comp.name, {}).get(key)
        if found is None:
            found = out[comp.name][key] = Finding(id=f.vuln_id, purl=f.purl, package=f.pkg_name, band=f.band,
                                                  severity=f.severity)
        if f.image.repository not in found.repositories:
            found.repositories += (f.image.repository,)
            found.facts.append(f"{f.severity} {f.pkg_name} {f.installed_version} in {f.image.repository} "
                               f"({rel.source} {rel.version}, {f.band})"
                               + (f", fixed in {f.fixed_version}" if f.fixed_version else ", no fix yet"))
    return {name: list(found.values()) for name, found in out.items()}


def new_findings(files: dict[str, bytes], rules, limits: dict, *, today: date, now) -> list[Proposal]:
    out = []
    paths = {c.name: c.path for c in rules.components}
    for name, findings in sorted(blocking_findings(rules, now=now).items()):
        path = paths.get(name)
        if not path or path not in files:
            continue
        entries = "".join(entry_yaml(f, limits=limits, today=today) for f in findings)
        try:
            text = add_entries(files[path].decode(), entries)
        except EditError as exc:
            text = None
            body_note = f"\n\nCould not edit `{path}` ({exc}): paste these entries by hand:\n\n```yaml\n{entries}```"
        else:
            body_note = ""
        lines = [f"- {f.severity} `{f.id}` {f.package} ({f.band}) in {', '.join(f'`{r}`' for r in f.repositories)}"
                 for f in findings]
        out.append(Proposal(
            branch=f"proposals/{name}", title=f"{name}: {len(findings)} finding(s) wait for a decision",
            body="Findings new to the target environment that would block a release, with no decision. "
                 "Write each `reason` and `owner` (accepted), or fix the release and close this.\n\n"
                 + "\n".join(lines) + body_note + "\n\nProposed by KubePosture (`propose_policy`).",
            changes={path: text.encode()} if text is not None else {}, draft=True))
    return [p for p in out if p.changes]


def learned_sources(files: dict[str, bytes], rules) -> list[Proposal]:
    from core import learning

    if not rules.learning:
        return []
    new = learned_files(learning.learned(listed=rules), existing=files)
    out = []
    for path, content in sorted(new.items()):
        tool = Path(path).stem
        out.append(Proposal(
            branch=f"sources/{tool}", title=f"{tool}: allow its sources",
            body=f"KubePosture saw `{tool}` running, or was asked about it at the gate, and no component file "
                 "lists it. Fill `purpose` and `owner`, fix `TODO` sources, and merge; or close this if it "
                 "should not run.\n\nProposed by KubePosture.",
            changes={path: content}))
    return out


def plan(files: dict[str, bytes], rules, limits: dict, *, today: date | None = None, now=None) -> list[Proposal]:
    now = now or timezone.now()
    today = today or timezone.localdate()
    return [*renewals(files, limits, today=today, now=now), *new_findings(files, rules, limits, today=today, now=now),
            *learned_sources(files, rules)]


class NotSynced(Exception):
    """Push mode: no commit received yet, or another than the one asked about."""

    def __init__(self, message: str, synced: str = ""):
        super().__init__(message)
        self.synced = synced


def for_commit(sha: str, *, today: date | None = None, now=None) -> dict:
    """Push mode: the proposals for commit `sha`, which must be the one in force (pushed just before),
    so that each changed file is that commit's file with the change."""
    from core import policy

    state = policy.state()
    if state is None or not state.sha:
        raise NotSynced("no commit received yet: push the policy first")
    if state.sha != sha:
        raise NotSynced(f"{sha[:12]} is not the commit in force ({state.sha[:12]}): push it first", state.sha)
    files = {path: text.encode("utf-8") for path, text in (state.files or {}).items()}
    limits = dict(state.max_days) if state.max_days else {}
    found = plan(files, policy.current(), limits, today=today, now=now)
    return {"sha": state.sha, "mode": state.mode, "prefixes": list(PREFIXES), "proposals": [p.as_dict() for p in found]}


MAX_NEW = 10


def apply(repo, found: list[dict], prefixes=PREFIXES, *, max_new: int = MAX_NEW, dry_run: bool = False,
          dispatch: str = "") -> dict:
    """Open a PR for each proposal (`Proposal.as_dict()`) not open yet, at most `max_new` per run (the
    rest wait for the next run); never rewrite an open one, since people may be editing it; close the
    open ones of `prefixes` with nothing left to propose. `dispatch`: a workflow started on each new
    branch (the repository's check, which a workflow's own commits do not start)."""
    from core import policy_repo as pr

    open_ = {p.branch: p for prefix in prefixes for p in repo.open_prs(prefix)}
    wanted = {p["branch"] for p in found}
    opened, kept, waiting, closed = [], [], [], []
    for p in found:
        branch = p["branch"]
        if branch in open_:
            kept.append({"branch": branch, "url": open_[branch].url})
            continue
        if len(opened) >= max_new:
            waiting.append(branch)
            continue
        if dry_run:
            opened.append({"branch": branch, "title": p["title"], "files": sorted(p["files"]), "draft": p["draft"]})
            continue
        try:
            made = repo.open_or_update_pr(branch=branch, title=p["title"], body=p["body"], draft=p["draft"],
                                          changes={path: text.encode("utf-8") for path, text in p["files"].items()})
        except pr.NoChange:
            continue
        opened.append({"branch": branch, "title": p["title"], "url": made.url, "draft": p["draft"]})
        if dispatch:
            repo.dispatch(dispatch, branch)
    for branch in sorted(set(open_) - wanted):
        if not dry_run:
            repo.close_pr(branch, "Nothing left to propose: closed by KubePosture.")
        closed.append(branch)
    return {"opened": opened, "kept": kept, "waiting": waiting, "closed": closed}


def run(repo, *, today: date | None = None, now=None, dry_run: bool = False) -> dict:
    """Pull mode: open one PR per proposal (core.proposals.apply); close those with nothing left to propose."""
    from core import policy

    snap = repo.read()
    if snap is None:
        return {"opened": [], "kept": [], "waiting": [], "closed": [], "empty": True}
    state = policy.state()
    limits = dict(state.max_days) if state and state.max_days else {}
    found = plan(snap.files, policy.current(), limits, today=today, now=now)
    return apply(repo, [p.as_dict() for p in found], dry_run=dry_run)

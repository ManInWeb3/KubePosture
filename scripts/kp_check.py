#!/usr/bin/env python3
"""May these rendered manifests be deployed to <env>? Finds every image of every workload in
rendered Kubernetes YAML on stdin and asks the KubePosture gate (POST /api/v1/gate/check/).

    helm template app ./charts/app -f values-prod.yaml | python scripts/kp_check.py --env prod \\
        --chart oci://ghcr.io/org/charts app 1.4.2

Exit 0: verdict allow; 1: block; 2: nothing to check, bad input, kP unreachable or an HTTP error
(`--fail-open`: 0 when kP is down). Needs PyYAML.
"""
from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Mapping

import kp_client_common as kc

PATH = "/api/v1/gate/check/"
CONTAINER_KEYS = ("initContainers", "containers", "ephemeralContainers")
TEMPLATE_KINDS = frozenset({"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"})


def parse_ref(ref: str) -> dict:
    """`[registry[:port]/]name[:tag][@sha256:…]` → repository (as written), tag, digest."""
    name, _, digest = ref.strip().partition("@")
    head, slash, last = name.rpartition("/")
    tag = ""
    if ":" in last:
        last, tag = last.split(":", 1)
    return {"repository": f"{head}{slash}{last}", "tag": tag, "digest": digest}


def _pod_spec(doc: dict) -> dict | None:
    kind, spec = doc.get("kind"), doc.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec")
        spec = spec if isinstance(spec, dict) else {}
    elif kind not in TEMPLATE_KINDS:
        return None
    pod = (spec.get("template") or {}).get("spec")
    return pod if isinstance(pod, dict) else None


def _docs(docs):
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind")
        if isinstance(kind, str) and kind.endswith("List") and isinstance(doc.get("items"), list):
            yield from _docs(doc["items"])  # List, DeploymentList, … (kubectl get -o yaml)
        else:
            yield doc


def images_in(text: str) -> list[dict]:
    """Every image of every workload in multi-document YAML, first seen first, once."""
    try:
        import yaml
    except ImportError:
        raise kc.ClientError("PyYAML is missing: pip install pyyaml") from None
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        raise kc.ClientError(f"input: not YAML: {str(exc).splitlines()[0]}") from None
    seen: dict[tuple, dict] = {}
    for doc in _docs(docs):
        pod = _pod_spec(doc)
        if pod is None:
            continue
        for key in CONTAINER_KEYS:
            for c in pod.get(key) or []:
                image = c.get("image") if isinstance(c, dict) else None
                if isinstance(image, str) and image.strip():
                    ref = parse_ref(image)
                    seen.setdefault((ref["repository"], ref["tag"], ref["digest"]), ref)
    return list(seen.values())


def charts_from(values: list[list[str]]) -> list[dict]:
    out = []
    for v in values:
        if len(v) not in (3, 4) or not all(s.strip() for s in v):
            raise kc.ClientError("--chart: REPO NAME VERSION [DIGEST]")
        out.append({"repo": v[0].strip(), "name": v[1].strip(), "version": v[2].strip(),
                    "digest": v[3].strip() if len(v) == 4 else ""})
    return out


def summary(resp: dict, env_name: str, body: dict) -> str:
    items = [i for i in (resp.get("items") or []) if isinstance(i, dict)]
    blocked = sum(1 for i in items if i.get("verdict") == "block")
    mode = resp.get("mode") or "enforce"
    return (f"KubePosture check `{env_name}`: **{str(resp.get('verdict')).upper()}** ({mode} mode): "
            f"{len(body['images'])} image(s), {len(body['charts'])} chart(s), {blocked} blocked")


def fallback_markdown(resp: dict) -> str:
    """When kP sends no `markdown`: a table of the items."""
    lines = ["| kind | ref | state | verdict | reasons |", "|---|---|---|---|---|"]
    for i in resp.get("items") or []:
        if isinstance(i, dict):
            reasons = "; ".join(str(r) for r in (i.get("reasons") or []))
            lines.append("| " + " | ".join(kc.cell(x) for x in (
                i.get("kind"), i.get("ref"), i.get("state"), i.get("verdict"), reasons)) + " |")
    return "\n".join(lines)


def parse_args(argv):
    p = argparse.ArgumentParser(description="Ask the KubePosture gate whether rendered manifests may be deployed.")
    p.add_argument("--env", required=True, help="target environment, e.g. prod")
    p.add_argument("--chart", action="append", nargs="+", default=[], metavar="ARG",
                   help="a chart the manifests come from: REPO NAME VERSION [DIGEST] (repeatable)")
    p.add_argument("-f", "--file", default="-", help="rendered YAML (default: stdin)")
    kc.add_common_args(p)
    return p.parse_args(argv)


def _read(path: str) -> str:
    try:
        if path == "-":
            return sys.stdin.read()
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise kc.ClientError(f"input {path}: {exc}") from None


def main(argv=None, *, env: Mapping[str, str] | None = None, opener: Callable | None = None,
         sleep: Callable[[float], None] | None = None) -> int:
    args = parse_args(argv)
    env = kc.environ(env)
    extra = {} if opener is None else {"opener": opener}
    try:
        env_name = args.env.strip()
        if not env_name:
            raise kc.ClientError("--env: required")
        base = kc.base_url(args.url, env)
        headers = kc.extra_headers(args.header, env)
        charts = charts_from(args.chart)
        text = _read(args.file)
        images = images_in(text) if text.strip() else []
        if not images and not charts:
            raise kc.ClientError("nothing to check: no workload images in the input and no --chart")
        body = {"env": env_name, "images": images, "charts": charts}
        token = kc.get_token(args.audience, env, **extra)
        resp = kc.post_json(base + PATH, body, token=token, headers=headers,
                            **extra, **({} if sleep is None else {"sleep": sleep}))
        if resp.get("verdict") not in ("allow", "block"):
            raise kc.ClientError(f"kP answered no verdict: {str(resp)[:200]}")
    except kc.ClientError as exc:
        return kc.fail(exc, args.fail_open)
    md = str(resp.get("markdown") or "").strip() or fallback_markdown(resp)
    kc.emit(f"{summary(resp, env_name, body)}\n\n{md}\n", env)
    return 0 if resp["verdict"] == "allow" else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

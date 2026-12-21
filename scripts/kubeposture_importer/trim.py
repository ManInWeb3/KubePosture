"""Manifest trimming and cluster-meta extraction (unchanged behaviour)."""
from __future__ import annotations

import json
from urllib.parse import urlsplit, urlunsplit

_TRIM_METADATA_KEYS = {
    "managedFields",
    "creationTimestamp",
    "resourceVersion",
    "generation",
    "uid",
    "selfLink",
}

_TRIM_ANNOTATIONS = {
    "kubectl.kubernetes.io/last-applied-configuration",
    "deployment.kubernetes.io/revision",
}


def trim_manifest(item: dict) -> dict:
    """Drop noise the central parser never reads.

    Preserves `.status.containerStatuses[*].imageID` on Pods because
    it carries the digest of the actually-running image — the one
    field central reads from `.status`.
    """
    out = json.loads(json.dumps(item))  # deep copy
    md = out.get("metadata") or {}
    for k in list(md.keys()):
        if k in _TRIM_METADATA_KEYS:
            md.pop(k, None)
    annotations = md.get("annotations") or {}
    for k in list(annotations.keys()):
        if k in _TRIM_ANNOTATIONS:
            annotations.pop(k, None)

    if out.get("kind") == "Pod":
        # Keep status.containerStatuses; drop everything else in status.
        status = out.get("status") or {}
        keep = {}
        for key in ("containerStatuses", "initContainerStatuses"):
            if key in status:
                keep[key] = status[key]
        if keep:
            out["status"] = keep
        elif "status" in out:
            del out["status"]
    elif "status" in out:
        del out["status"]

    return out


# ── GitOps items (learn.gitops) ────────────────────────────────────
#
# Allow-list, not deny-list: an Application / HelmRelease carries the
# rendered Helm values (`helm.values`, `valuesObject`, `parameters`,
# Flux `values` / `valuesFrom`), which routinely hold secrets. Only the
# fields below leave the cluster; everything else is dropped.


def _present(value) -> bool:
    return value is not None and value != "" and value != [] and value != {}


def _pick(src, keys: tuple[str, ...]) -> dict:
    if not isinstance(src, dict):
        return {}
    return {k: src[k] for k in keys if _present(src.get(k))}


def _put(dst: dict, key: str, value) -> None:
    if _present(value):
        dst[key] = value


def _strip_userinfo(url):
    """`https://user:token@host/x` → `https://host/x` (credentials
    embedded in a repo URL must not leave the cluster)."""
    if not isinstance(url, str) or "://" not in url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if "@" not in parts.netloc:
        return url
    return urlunsplit(parts._replace(netloc=parts.netloc.rsplit("@", 1)[1]))


def _gitops_metadata(item: dict) -> dict:
    md = item.get("metadata") or {}
    out = _pick(md, ("name", "namespace"))
    _put(out, "labels", dict(md.get("labels") or {}))
    _put(out, "annotations", {k: v for k, v in (md.get("annotations") or {}).items() if k not in _TRIM_ANNOTATIONS})
    return out


def _app_source(src) -> dict:
    out = _pick(src, ("repoURL", "chart", "targetRevision", "path"))
    if "repoURL" in out:
        out["repoURL"] = _strip_userinfo(out["repoURL"])
    _put(out, "helm", _pick((src or {}).get("helm") if isinstance(src, dict) else None, ("releaseName",)))
    return out


def _trim_application(item: dict) -> tuple[dict, dict]:
    spec, status = item.get("spec") or {}, item.get("status") or {}
    out_spec: dict = {}
    _put(out_spec, "source", _app_source(spec.get("source")))
    _put(out_spec, "sources", [s for s in (_app_source(x) for x in spec.get("sources") or []) if s])
    _put(out_spec, "destination", _pick(spec.get("destination"), ("server", "name", "namespace")))
    out_status: dict = {}
    images = [i for i in ((status.get("summary") or {}).get("images") or []) if isinstance(i, str) and i]
    _put(out_status, "summary", {"images": images} if images else {})
    _put(out_status, "sync", _pick(status.get("sync"), ("revision", "revisions")))
    return out_spec, out_status


_REF_KEYS = ("kind", "name", "namespace")


def _trim_helmrelease(item: dict) -> tuple[dict, dict]:
    spec, status = item.get("spec") or {}, item.get("status") or {}
    out_spec: dict = {}
    chart_spec = ((spec.get("chart") or {}).get("spec")) or {}
    cs = _pick(chart_spec, ("chart", "version"))
    _put(cs, "sourceRef", _pick(chart_spec.get("sourceRef"), _REF_KEYS))
    _put(out_spec, "chart", {"spec": cs} if cs else {})
    _put(out_spec, "chartRef", _pick(spec.get("chartRef"), _REF_KEYS))
    out_spec.update(_pick(spec, ("releaseName", "targetNamespace", "storageNamespace")))
    out_status: dict = {}
    history = status.get("history") or []
    if history and isinstance(history[0], dict):
        _put(out_status, "history", [h for h in [_pick(history[0], ("chartName", "chartVersion", "appVersion", "digest"))] if h])
    out_status.update(_pick(status, ("lastAttemptedRevision",)))
    return out_spec, out_status


def _trim_helmrepository(item: dict) -> tuple[dict, dict]:
    out = _pick(item.get("spec"), ("url", "type"))
    if "url" in out:
        out["url"] = _strip_userinfo(out["url"])
    return out, {}


def _trim_ocirepository(item: dict) -> tuple[dict, dict]:
    spec = item.get("spec") or {}
    out = _pick(spec, ("url",))
    if "url" in out:
        out["url"] = _strip_userinfo(out["url"])
    _put(out, "ref", _pick(spec.get("ref"), ("tag", "semver", "digest")))
    return out, {}


_GITOPS_TRIMMERS = {
    "Application": _trim_application,
    "HelmRelease": _trim_helmrelease,
    "HelmRepository": _trim_helmrepository,
    "OCIRepository": _trim_ocirepository,
}


def trim_gitops(item: dict) -> dict:
    """Reduce an Argo CD Application / Flux HelmRelease / HelmRepository /
    OCIRepository to the fields that say which chart from which
    repository a release runs (see the module section comment)."""
    kind = item.get("kind") or ""
    out: dict = {"apiVersion": item.get("apiVersion") or "", "kind": kind,
                 "metadata": _gitops_metadata(item)}
    trimmer = _GITOPS_TRIMMERS.get(kind)
    if trimmer is None:
        return out
    spec, status = trimmer(item)
    _put(out, "spec", spec)
    _put(out, "status", status)
    return out


def derive_cluster_meta(cluster_name: str, by_kind: dict) -> dict:
    """Pull k8s_version, provider, region from the captured items."""
    ver = (by_kind.get("__version__") or {}).get("git_version") or ""
    provider, region = "onprem", ""
    nodes = by_kind.get("Node") or []
    if nodes:
        first = nodes[0]
        labels = (first.get("metadata") or {}).get("labels") or {}
        spec = first.get("spec") or {}
        pid = (spec.get("providerID") or "").lower()
        if pid.startswith("aws://"):
            provider = "eks" if any(k.startswith("eks.amazonaws.com/") for k in labels) else "aws"
        elif pid.startswith("gce://"):
            provider = "gke" if any(k.startswith("cloud.google.com/gke-") for k in labels) else "gcp"
        elif pid.startswith("azure://"):
            provider = "aks" if any(k.startswith("kubernetes.azure.com/") for k in labels) else "azure"
        for key in ("topology.kubernetes.io/region", "failure-domain.beta.kubernetes.io/region"):
            if labels.get(key):
                region = labels[key]
                break
    return {
        "name": cluster_name,
        "k8s_version": ver,
        "provider": provider,
        "region": region,
    }

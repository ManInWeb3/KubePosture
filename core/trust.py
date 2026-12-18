"""Service accounts (trusted OIDC identities) as the pages show them.

Read-only: the chart value `trustedIdentities` declares them and
`manage.py sync_trusted_identities` writes them.
"""
from __future__ import annotations

from core.models import Cluster, TrustedIdentity

_PROVIDERS = (
    ("token.actions.githubusercontent.com", "GitHub Actions"),
    ("gitlab", "GitLab CI"),
    ("oidc.eks.", "Kubernetes (EKS)"),
    ("container.googleapis.com", "Kubernetes (GKE)"),
    ("oic.prod-aks.azure.com", "Kubernetes (AKS)"),
)

_WORKFLOW_CLAIMS = ("job_workflow_ref", "workflow_ref")


def provider(identity: TrustedIdentity) -> str:
    """A label for the issuer, guessed from its URL; the scope decides when it says nothing."""
    for needle, label in _PROVIDERS:
        if needle in identity.issuer:
            return label
    return "Kubernetes" if identity.scope == TrustedIdentity.Scope.INGEST else "OIDC"


def keys_source(identity: TrustedIdentity) -> str:
    if identity.jwks:
        return f"Static keys in configuration ({len(identity.jwks.get('keys') or [])})"
    if identity.jwks_url:
        return identity.jwks_url
    return "Issuer discovery (/.well-known/openid-configuration)"


def who(identity: TrustedIdentity) -> list[str]:
    """The caller in plain words, from the subject and claims: a Kubernetes
    ServiceAccount, or a CI repository with its ref and workflow. The raw
    subject when it has neither shape."""
    subject = identity.subject
    if subject.startswith("system:serviceaccount:"):
        namespace, _, account = subject.removeprefix("system:serviceaccount:").partition(":")
        if account:
            return [f"ServiceAccount {namespace}/{account}"]
    if subject.startswith("repo:"):
        repo, _, context = subject.removeprefix("repo:").partition(":")
        # The immutable form carries ids: repo:<owner>@<id>/<name>@<id>:<context>.
        lines = ["/".join(part.split("@")[0] for part in repo.split("/"))]
        if context:
            lines.append(context)
        claims = identity.claims or {}
        workflow = next((str(claims[c]) for c in _WORKFLOW_CLAIMS if claims.get(c)), "")
        if "/.github/workflows/" in workflow:
            lines.append("workflow " + workflow.split("/.github/workflows/", 1)[1].split("@", 1)[0])
        return lines
    return [subject]


def decorate(identity: TrustedIdentity, cluster_pks: dict[str, int] | None = None) -> TrustedIdentity:
    """Adds what the pages show. `cluster_pk` is set once the bound cluster has
    imported (it then has a page)."""
    ingest = identity.scope == TrustedIdentity.Scope.INGEST
    identity.provider = provider(identity)
    identity.keys_source = keys_source(identity)
    identity.who = who(identity)
    identity.api = "Ingest" if ingest else "Gate"
    if ingest:
        identity.may = f"Writes cluster {identity.cluster}" if identity.cluster else "Writes no cluster"
    else:
        identity.may = "Records verdicts" if identity.may_record else "Dry runs and reports"
    if cluster_pks is None:
        cluster_pks = _cluster_pks([identity])
    identity.cluster_pk = cluster_pks.get(identity.cluster) if ingest else None
    return identity


def _cluster_pks(identities) -> dict[str, int]:
    names = {i.cluster for i in identities if i.cluster}
    return dict(Cluster.objects.filter(name__in=names).values_list("name", "pk")) if names else {}


def rows(scope: str = "", cluster: str | None = None) -> list[TrustedIdentity]:
    """The identities of one scope (both when empty), of one cluster when given."""
    found = TrustedIdentity.objects.order_by("scope", "cluster", "name")
    if scope:
        found = found.filter(scope=scope)
    if cluster is not None:
        found = found.filter(cluster=cluster)
    found = list(found)
    pks = _cluster_pks(found)
    return [decorate(i, pks) for i in found]

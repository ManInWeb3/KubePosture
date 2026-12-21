"""Make the TrustedIdentity rows match a YAML file (the chart's `trustedIdentities`).

    - name: prod-mgmt-importer
      scope: ingest                       # ingest | gate | policy
      issuer: https://oidc.eks.ap-northeast-1.amazonaws.com/id/ABC
      audience: kubeposture
      subject: system:serviceaccount:kubeposture-import:kubeposture-import
      cluster: prod-apne1-mgmt            # ingest: the only cluster it may write
    - name: mirror
      scope: gate
      issuer: https://token.actions.githubusercontent.com
      audience: kubeposture-gate
      subject: repo:org/infra:environment:registry-mirror
      claims: {repository: org/infra, ref: refs/heads/main}
      may_record: true
    - name: policy-repo                   # the policy repository's workflow (push mode)
      scope: policy
      issuer: https://token.actions.githubusercontent.com
      audience: kubeposture-gate
      subject: repo:org/supply-chain-policy:ref:refs/heads/main
      claims: {repository: org/supply-chain-policy, workflow_ref: "org/supply-chain-policy/.github/workflows/kubeposture.yml@refs/heads/main"}
      may_record: true                    # policy: may push the policy, not only read proposals

Optional per entry: claims, cluster, may_record, jwks_url, jwks, max_lifetime_seconds, enabled.
The file is the whole truth: a row it does not list is deleted. `jwks` holds the
issuer's keys when they are not published (`kubectl get --raw /openid/v1/jwks`).
Rows made by hand before 0.7.0 are not deleted silently: the sync fails and names
them until they are listed (which adopts them) or `--prune` is given once.

Usage: manage.py sync_trusted_identities [path] [--prune]   (default: $TRUSTED_IDENTITIES_FILE)
"""
from __future__ import annotations

import os

import yaml
from django.core.management.base import CommandError
from django.db import transaction

from core.api.auth import CLUSTER_NAME_RE
from core.management.base import KubePostureCommand
from core.models import TrustedIdentity

_REQUIRED = ("name", "scope", "issuer", "audience", "subject")
_OPTIONAL = {"claims": dict, "cluster": str, "may_record": bool, "jwks_url": str, "jwks": dict,
             "max_lifetime_seconds": int, "enabled": bool}


def parse(doc) -> list[dict]:
    if doc is None:
        return []
    if not isinstance(doc, list):
        raise CommandError("a list of identities at the top")
    out, names = [], set()
    for n, entry in enumerate(doc):
        if not isinstance(entry, dict):
            raise CommandError(f"[{n}]: a mapping")
        unknown = set(entry) - set(_REQUIRED) - set(_OPTIONAL)
        if unknown:
            raise CommandError(f"[{n}]: unknown keys {sorted(unknown)}")
        for key in _REQUIRED:
            if not isinstance(entry.get(key), str) or not entry[key].strip():
                raise CommandError(f"[{n}].{key}: required, a string")
        for key, typ in _OPTIONAL.items():
            if key in entry and not isinstance(entry[key], typ):
                raise CommandError(f"[{n}].{key}: a {typ.__name__}")
        if entry["scope"] not in TrustedIdentity.Scope.values:
            raise CommandError(f"[{n}].scope: one of {TrustedIdentity.Scope.values}")
        if not entry["issuer"].startswith("https://"):
            raise CommandError(f"[{n}].issuer: https://…")
        if entry["subject"].strip() in ("*", ""):
            raise CommandError(f"[{n}].subject: must name a subject, not match every token of the issuer")
        if entry["scope"] != "ingest" and entry.get("cluster"):
            raise CommandError(f"[{n}].cluster: ingest identities only")
        if entry["scope"] == "ingest" and not CLUSTER_NAME_RE.fullmatch(entry.get("cluster", "")):
            raise CommandError(f"[{n}].cluster: required for ingest, the one cluster it may write (a name, no wildcard)")
        if entry["scope"] == "ingest" and entry.get("may_record"):
            raise CommandError(f"[{n}].may_record: gate and policy identities only")
        if entry["name"] in names:
            raise CommandError(f"[{n}].name: {entry['name']!r} twice")
        names.add(entry["name"])
        out.append(entry)
    return out


class Command(KubePostureCommand):
    help = "Make the TrustedIdentity rows match a YAML file."

    def add_arguments(self, parser):
        parser.add_argument("path", nargs="?", default=os.environ.get("TRUSTED_IDENTITIES_FILE", ""))
        parser.add_argument("--prune", action="store_true",
                            help="Also delete identities made by hand that the file does not list.")

    def handle(self, *args, path="", prune=False, **opts):
        if not path:
            raise CommandError("no file: give a path or set TRUSTED_IDENTITIES_FILE")
        with open(path, encoding="utf-8") as fh:
            entries = parse(yaml.safe_load(fh))
        listed = [e["name"] for e in entries]
        by_hand = sorted(TrustedIdentity.objects.filter(managed=False).exclude(name__in=listed)
                         .values_list("name", flat=True))
        if by_hand and not prune:
            raise CommandError(
                f"made by hand and not listed: {', '.join(by_hand)}. Add them to trustedIdentities to keep "
                "them, or run `manage.py sync_trusted_identities --prune` once to delete them.")
        with transaction.atomic():
            for e in entries:
                fields = {
                    "scope": e["scope"], "issuer": e["issuer"].strip(), "audience": e["audience"].strip(),
                    "subject": e["subject"].strip(), "claims": e.get("claims") or {},
                    "cluster": e.get("cluster", ""), "may_record": e.get("may_record", False),
                    "jwks_url": e.get("jwks_url", ""), "jwks": e.get("jwks") or {},
                    "max_lifetime_seconds": e.get("max_lifetime_seconds", 3600),
                    "enabled": e.get("enabled", True), "managed": True,
                }
                _, created = TrustedIdentity.objects.update_or_create(name=e["name"], defaults=fields)
                self.stdout.write(f"{'created' if created else 'updated'}: {e['scope']}:{e['name']}")
            gone = TrustedIdentity.objects.exclude(name__in=listed)
            for row in gone:
                self.stdout.write(f"deleted (not listed): {row.scope}:{row.name}")
            gone.delete()

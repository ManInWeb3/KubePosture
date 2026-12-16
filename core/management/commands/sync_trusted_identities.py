"""Make the TrustedIdentity rows match a YAML file (the chart's `trustedIdentities`).

    - name: prod-mgmt-importer
      scope: ingest                       # ingest | gate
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

Optional per entry: claims, cluster, may_record, jwks_url, jwks, max_lifetime_seconds, enabled.
Rows from the file are `managed`; a managed row the file no longer lists is disabled.
Rows made by hand (admin) are left alone.

Usage: manage.py sync_trusted_identities [path]   (default: $TRUSTED_IDENTITIES_FILE)
"""
from __future__ import annotations

import os

import yaml
from django.core.management.base import CommandError
from django.db import transaction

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
        if entry["scope"] == "gate" and entry.get("cluster"):
            raise CommandError(f"[{n}].cluster: ingest identities only")
        if entry["scope"] == "ingest" and not entry.get("cluster", "").strip():
            raise CommandError(f"[{n}].cluster: required for ingest, the one cluster it may write")
        if entry["scope"] == "ingest" and entry.get("may_record"):
            raise CommandError(f"[{n}].may_record: gate identities only")
        if entry["name"] in names:
            raise CommandError(f"[{n}].name: {entry['name']!r} twice")
        names.add(entry["name"])
        out.append(entry)
    return out


class Command(KubePostureCommand):
    help = "Make the managed TrustedIdentity rows match a YAML file."

    def add_arguments(self, parser):
        parser.add_argument("path", nargs="?", default=os.environ.get("TRUSTED_IDENTITIES_FILE", ""))

    def handle(self, *args, path="", **opts):
        if not path:
            raise CommandError("no file: give a path or set TRUSTED_IDENTITIES_FILE")
        with open(path, encoding="utf-8") as fh:
            entries = parse(yaml.safe_load(fh))
        with transaction.atomic():
            for e in entries:
                existing = TrustedIdentity.objects.filter(name=e["name"]).first()
                if existing is not None and not existing.managed:
                    raise CommandError(f"{e['name']}: exists and was made by hand; rename one of them")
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
            gone = TrustedIdentity.objects.filter(managed=True, enabled=True).exclude(
                name__in=[e["name"] for e in entries])
            for row in gone:
                self.stdout.write(f"disabled (no longer listed): {row.scope}:{row.name}")
            gone.update(enabled=False)

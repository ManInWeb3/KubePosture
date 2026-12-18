"""Print an ingest token for local development (DEBUG only).

Makes a new signing key, trusts it (`TrustedIdentity` dev-ingest, static JWKS,
any cluster) and prints a token valid for one hour. Each run replaces the key,
so earlier tokens stop working.

Usage:
  TOKEN=$(python manage.py dev_ingest_token | tail -1)
"""
from __future__ import annotations

from django.conf import settings
from django.core.management.base import CommandError

from core import devtoken
from core.management.base import KubePostureCommand


class Command(KubePostureCommand):
    help = "Print a one-hour ingest token for local development (DEBUG only)."

    def handle(self, *args, **options):
        if not settings.DEBUG:
            raise CommandError("DEBUG is off: a deployment declares its identities in configuration (trustedIdentities)")
        key = devtoken.new_key()
        devtoken.trust(key)
        self.stdout.write("Ingest token, valid for one hour, any cluster:")
        self.stdout.write(devtoken.sign(key))

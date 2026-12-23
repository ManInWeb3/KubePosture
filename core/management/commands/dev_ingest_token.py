"""Print an ingest token for local development (DEBUG only).

Makes a new signing key, trusts it (`TrustedIdentity` dev-ingest, static JWKS,
any cluster) and prints a token valid for one hour. Each run replaces the key,
so earlier tokens stop working.

Usage:
  TOKEN=$(python manage.py dev_ingest_token | tail -1)
  KUBEPOSTURE_TOKEN=$(python manage.py dev_ingest_token --gate | tail -1)   # for scripts/kp_evaluate.py, kp_check.py
  KUBEPOSTURE_TOKEN=$(python manage.py dev_ingest_token --policy | tail -1) # for scripts/kp_policy.py
"""
from __future__ import annotations

from django.conf import settings
from django.core.management.base import CommandError

from core import devtoken
from core.management.base import KubePostureCommand


class Command(KubePostureCommand):
    help = "Print a one-hour ingest token for local development (DEBUG only)."

    def add_arguments(self, parser):
        kind = parser.add_mutually_exclusive_group()
        kind.add_argument("--gate", action="store_true", help="a gate token that records, instead of an ingest token")
        kind.add_argument("--policy", action="store_true", help="a policy token that may push the policy")

    def handle(self, *args, gate=False, policy=False, **options):
        if not settings.DEBUG:
            raise CommandError("DEBUG is off: a deployment declares its identities in configuration (trustedIdentities)")
        key = devtoken.new_key()
        if policy:
            devtoken.trust_policy(key)
            self.stdout.write("Policy token, valid for one hour, may push:")
            self.stdout.write(devtoken.sign(key, aud=devtoken.GATE_AUDIENCE, sub=devtoken.POLICY_SUBJECT))
            return
        if gate:
            devtoken.trust_gate(key)
            self.stdout.write("Gate token, valid for one hour, records:")
            self.stdout.write(devtoken.sign(key, aud=devtoken.GATE_AUDIENCE, sub=devtoken.GATE_SUBJECT))
            return
        devtoken.trust(key)
        self.stdout.write("Ingest token, valid for one hour, any cluster:")
        self.stdout.write(devtoken.sign(key))

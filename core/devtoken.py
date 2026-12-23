"""A locally signed ingest identity, for development and the tests only.

There are no static tokens: the importer authenticates with an OIDC token
(`core.oidc`). A laptop has no issuer, so `manage.py dev_ingest_token` makes a
key, trusts it through a `TrustedIdentity` with a static JWKS, and signs a
token with it. The identity may write any cluster, which configuration can
never declare (`sync_trusted_identities` refuses it), and the next sync
removes it: it cannot outlive a deployment's setup run.
"""
from __future__ import annotations

import json
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

ISSUER = "https://dev.kubeposture.invalid"
AUDIENCE = "kubeposture"
SUBJECT = "dev"
KID = "dev"


def new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwks(key, kid: str = KID) -> dict:
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    return {"keys": [jwk | {"kid": kid, "use": "sig", "alg": "RS256"}]}


def sign(key, *, iss: str = ISSUER, aud: str = AUDIENCE, sub: str = SUBJECT, lifetime: int = 3600,
         age: int = 0, kid: str = KID, **claims) -> str:
    now = int(time.time()) - age
    body = {"iss": iss, "aud": aud, "sub": sub, "iat": now, "exp": now + lifetime, **claims}
    return jwt.encode(body, key, algorithm="RS256", headers={"kid": kid})


def trust(key, name: str = "dev-ingest", cluster: str | None = None):
    """The ingest identity that accepts tokens signed with `key`; any cluster unless one is named."""
    from core.api.auth import ANY_CLUSTER
    from core.models import TrustedIdentity

    identity, _ = TrustedIdentity.objects.update_or_create(name=name, defaults={
        "scope": TrustedIdentity.Scope.INGEST, "issuer": ISSUER, "audience": AUDIENCE, "subject": SUBJECT,
        "claims": {}, "cluster": cluster or ANY_CLUSTER, "may_record": False, "jwks_url": "",
        "jwks": jwks(key), "max_lifetime_seconds": 3600, "enabled": True,
        "managed": True,  # the identity sync removes it like any unlisted row
    })
    return identity


GATE_AUDIENCE = "kubeposture-gate"
GATE_SUBJECT = "dev-gate"
POLICY_SUBJECT = "dev-policy"


def trust_gate(key, name: str = "dev-gate"):
    """A gate identity that records (like a release CI on its default branch), for local runs of the callers."""
    from core.models import TrustedIdentity

    identity, _ = TrustedIdentity.objects.update_or_create(name=name, defaults={
        "scope": TrustedIdentity.Scope.GATE, "issuer": ISSUER, "audience": GATE_AUDIENCE, "subject": GATE_SUBJECT,
        "claims": {}, "cluster": "", "may_record": True, "jwks_url": "",
        "jwks": jwks(key), "max_lifetime_seconds": 3600, "enabled": True, "managed": True,
    })
    return identity


def trust_policy(key, name: str = "dev-policy"):
    """A policy identity that may push (like the policy repository's workflow on main), for local runs."""
    from core.models import TrustedIdentity

    identity, _ = TrustedIdentity.objects.update_or_create(name=name, defaults={
        "scope": TrustedIdentity.Scope.POLICY, "issuer": ISSUER, "audience": GATE_AUDIENCE,
        "subject": POLICY_SUBJECT, "claims": {}, "cluster": "", "may_record": True, "jwks_url": "",
        "jwks": jwks(key), "max_lifetime_seconds": 3600, "enabled": True, "managed": True,
    })
    return identity

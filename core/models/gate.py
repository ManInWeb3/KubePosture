"""The release gate: who may call it, and what it was asked about.

`TrustedIdentity`: an OIDC workload identity KubePosture accepts, declared from
configuration only (`manage.py sync_trusted_identities` owns every row):
a Kubernetes service account of one cluster for the ingest API, or a CI job
(GitHub Actions) for the gate API, the policy repository's workflow for the policy API.

`CandidateRelease` → `CandidateImage` → `CandidateFinding`: a version a mirror
or CI pipeline asked about before letting it in ("what could be deployed
next"), with every finding scored in the target context. Kept apart from the
runtime `Finding` table so runtime counts and metrics stay what is deployed.
docs/gate.md.
"""
from __future__ import annotations

from django.db import models


class TrustedIdentity(models.Model):
    class Scope(models.TextChoices):
        INGEST = "ingest", "Ingest API (an importer)"
        GATE = "gate", "Gate API (a CI pipeline)"
        POLICY = "policy", "Policy API (the policy repository's workflow)"

    name = models.CharField(max_length=120, unique=True)
    scope = models.CharField(max_length=16, choices=Scope.choices)
    issuer = models.CharField(max_length=512, help_text="The token's `iss`, exactly.")
    audience = models.CharField(max_length=256, help_text="The `aud` the token must carry.")
    subject = models.CharField(
        max_length=512,
        help_text="The `sub` the token must carry; `*` matches any run of characters.",
    )
    claims = models.JSONField(
        default=dict, blank=True,
        help_text="Other claims that must match, {claim: value}; `*` globs as in subject.",
    )
    cluster = models.CharField(
        max_length=253, blank=True,
        help_text="Ingest: the only cluster this identity may write; one with no cluster writes nothing.",
    )
    may_record = models.BooleanField(
        default=False,
        help_text="Gate: may record verdicts (otherwise dry runs and reports only). Policy: may push the policy.",
    )
    jwks_url = models.CharField(
        max_length=512, blank=True,
        help_text="Empty: from the issuer's /.well-known/openid-configuration.",
    )
    jwks = models.JSONField(
        default=dict, blank=True, help_text="Static JWKS, for issuers with no public discovery.",
    )
    max_lifetime_seconds = models.PositiveIntegerField(
        default=3600, help_text="Tokens whose exp - iat is longer are refused.",
    )
    enabled = models.BooleanField(default=True)
    # True on rows sync_trusted_identities wrote (and the local dev identity); False only on
    # rows made by hand before 0.7.0, which the sync refuses to delete unless --prune. Kept for
    # one release so pods of the previous one keep working during an upgrade; drop it after.
    managed = models.BooleanField(
        default=False, help_text="Declared by configuration; sync_trusted_identities owns it.",
    )
    last_used_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["scope", "name"]
        indexes = [models.Index(fields=["issuer", "scope"], name="trusted_identity_iss_scope")]

    def __str__(self) -> str:
        return f"{self.scope}:{self.name}"


class CandidateRelease(models.Model):
    class State(models.TextChoices):
        BLOCKED = "blocked", "Blocked: findings wait for a decision"
        ALLOWED = "allowed", "Allowed, not pushed yet"
        QUARANTINE = "quarantine", "In the mirror, in quarantine"
        TAGGED = "tagged", "In the mirror, tagged"

    source = models.CharField(max_length=512, help_text="The pipeline's source key.")
    kind = models.CharField(max_length=16, help_text="chart | image")
    name = models.CharField(max_length=253, db_index=True, help_text="Chart name, or the image repository.")
    version = models.CharField(max_length=128)
    state = models.CharField(max_length=16, choices=State.choices)
    verdict = models.CharField(max_length=8, help_text="allow | block, at the last evaluation.")
    due_at = models.DateTimeField(null=True, blank=True, help_text="When it leaves quarantine.")
    blocked_since = models.DateTimeField(
        null=True, blank=True, help_text="Since when it is blocked without a break; empty while it is not.",
    )
    pushed_at = models.DateTimeField(null=True, blank=True)
    tagged_at = models.DateTimeField(null=True, blank=True)
    break_glass = models.BooleanField(default=False, help_text="Last evaluated while the pipeline ran in break-glass.")
    config_hash = models.CharField(max_length=80, blank=True)
    scorer_version = models.CharField(max_length=32, blank=True)
    identity = models.CharField(max_length=120, blank=True, help_text="TrustedIdentity name of the last caller.")
    run_url = models.CharField(max_length=512, blank=True)
    evaluated_at = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-evaluated_at"]
        constraints = [
            models.UniqueConstraint(fields=["source", "version"], name="candidate_release_source_version"),
        ]
        indexes = [models.Index(fields=["state"], name="candidate_release_state")]

    def __str__(self) -> str:
        return f"{self.source} {self.version}"


class CandidateImage(models.Model):
    release = models.ForeignKey(CandidateRelease, on_delete=models.CASCADE, related_name="images")
    repository = models.CharField(max_length=512, db_index=True, help_text="Canonical repository (core.cve.repos).")
    tag = models.CharField(max_length=128)
    digest = models.CharField(max_length=80, blank=True)
    packages = models.JSONField(default=list, blank=True, help_text="[{name, version, purl}], for the OSV re-match.")
    context = models.CharField(max_length=128, blank=True, help_text="What the findings were scored against.")

    class Meta:
        ordering = ["release_id", "repository"]

    def __str__(self) -> str:
        return f"{self.repository}:{self.tag}"


class CandidateFinding(models.Model):
    class Origin(models.TextChoices):
        PIPELINE = "pipeline", "Reported by the pipeline's scan"
        OSV = "osv", "OSV re-match after the scan"

    image = models.ForeignKey(CandidateImage, on_delete=models.CASCADE, related_name="findings")
    vuln_id = models.CharField(max_length=128, db_index=True)
    aliases = models.JSONField(default=list, blank=True)
    unit_key = models.CharField(max_length=420, db_index=True)
    pkg_name = models.CharField(max_length=256)
    purl = models.CharField(max_length=512, blank=True, help_text="Without version.")
    installed_version = models.CharField(max_length=128, blank=True)
    fixed_version = models.CharField(max_length=128, blank=True)
    severity = models.CharField(max_length=16)
    band = models.CharField(max_length=20)
    reasons = models.JSONField(default=list, blank=True)
    blocking = models.BooleanField(default=False)
    decision = models.ForeignKey(
        "core.UnitDecision", null=True, blank=True, on_delete=models.SET_NULL, related_name="candidate_findings",
    )
    origin = models.CharField(max_length=16, choices=Origin.choices, default=Origin.PIPELINE)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()

    class Meta:
        ordering = ["image_id", "vuln_id", "pkg_name"]
        indexes = [models.Index(fields=["blocking"], name="candidate_finding_blocking")]

    def __str__(self) -> str:
        return f"{self.vuln_id} {self.pkg_name}"


class Artifact(models.Model):
    """The quarantine ledger: a digest (or a classic chart's version) and when KubePosture first saw it.

    The cooldown counts from `first_seen`, never from an upstream timestamp (those can be
    forged). Images and OCI charts are keyed by digest; a classic chart (no registry
    digest) by version, with the `.tgz` digest kept to flag a republished version.
    """

    class Kind(models.TextChoices):
        IMAGE = "image", "Image"
        CHART = "chart", "Chart"

    class Via(models.TextChoices):
        GATE = "gate", "A gate request"
        IMPORT = "import", "A cluster import"

    kind = models.CharField(max_length=8, choices=Kind.choices)
    repository = models.CharField(max_length=512, help_text="Canonical (core.cve.repos), or the chart's repo/name.")
    digest = models.CharField(max_length=80, blank=True)
    version = models.CharField(max_length=128, blank=True, help_text="Chart version, or the last tag seen.")
    first_seen = models.DateTimeField()
    first_seen_via = models.CharField(max_length=8, choices=Via.choices)
    first_seen_where = models.CharField(max_length=512, blank=True, help_text="The pipeline's source, or the cluster.")
    last_seen = models.DateTimeField()
    republished = models.BooleanField(default=False, help_text="Classic chart: the .tgz digest changed for this version.")

    class Meta:
        ordering = ["-first_seen"]
        constraints = [
            models.UniqueConstraint(
                fields=["kind", "repository", "digest"], condition=~models.Q(digest=""), name="artifact_digest",
            ),
            models.UniqueConstraint(
                fields=["kind", "repository", "version"], condition=models.Q(digest=""), name="artifact_version",
            ),
        ]
        indexes = [models.Index(fields=["digest"], name="artifact_digest_idx")]

    def __str__(self) -> str:
        return f"{self.repository}@{self.digest or self.version}"

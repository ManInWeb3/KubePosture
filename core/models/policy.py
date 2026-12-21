"""The supply-chain policy repository, as last synced, and what KubePosture learned.

`manage.py sync_policy` (core/policy.py) replaces `PolicyState`, `PolicyComponent`,
`AllowedSource` and `QuarantineEntry` from the repository in one transaction; the
repository is the only record, these rows are its cache. `LearnedSource` is what
the clusters and the gate's requests showed; nothing in it is ever a permission.
docs/supply-chain-policy.md.
"""
from __future__ import annotations

from django.db import models


class PolicyState(models.Model):
    """One row (pk 1): the commit in force, its policy.yaml, and the last sync's outcome."""

    class Mode(models.TextChoices):
        LEARNING = "learning", "Learning: nothing blocks"
        ENFORCE = "enforce", "Enforce"

    sha = models.CharField(max_length=64, blank=True, help_text="The commit in force; empty: nothing synced.")
    mode = models.CharField(max_length=16, choices=Mode.choices, default=Mode.LEARNING)
    gate = models.JSONField(default=dict, blank=True, help_text="policy.yaml gate keys over the chart's gates.mirror.")
    onboarding_max_days = models.PositiveIntegerField(default=30)
    max_days = models.JSONField(default=dict, blank=True)
    approvals = models.JSONField(default=dict, blank=True)
    profiles = models.JSONField(default=dict, blank=True, help_text="name -> {cooldown_days, allowed_in, require_digest, gate}")
    default_profile = models.CharField(max_length=64, default="third-party")
    empty = models.BooleanField(default=False, help_text="The repository has no commit yet.")
    synced_at = models.DateTimeField(null=True, blank=True, help_text="Last sync that applied a commit.")
    checked_at = models.DateTimeField(null=True, blank=True, help_text="Last sync attempt.")
    error = models.TextField(blank=True, help_text="Why the last attempt kept the previous state.")
    files = models.JSONField(
        default=dict, blank=True,
        help_text="path -> text of the policy files in force (policy.yaml, global.yaml, components/): what proposals edit.",
    )

    def __str__(self) -> str:
        return f"policy {self.sha[:12] or '-'} {self.mode}"


class PolicyComponent(models.Model):
    name = models.CharField(max_length=64, unique=True)
    path = models.CharField(max_length=256)
    purpose = models.CharField(max_length=512, blank=True)
    owner = models.CharField(max_length=128, blank=True)
    profile = models.CharField(max_length=64, help_text="Resolved: the file's, else default_profile.")
    onboarding_until = models.DateField(null=True, blank=True)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name


class AllowedSource(models.Model):
    class Kind(models.TextChoices):
        CHART = "chart", "Chart"
        IMAGE = "image", "Image repository"

    component = models.ForeignKey(PolicyComponent, on_delete=models.CASCADE, related_name="sources")
    kind = models.CharField(max_length=8, choices=Kind.choices)
    pattern = models.CharField(max_length=512, help_text="As written; globs allowed.")

    class Meta:
        ordering = ["component_id", "kind", "pattern"]

    def __str__(self) -> str:
        return f"{self.component_id} {self.kind} {self.pattern}"


class QuarantineEntry(models.Model):
    class Kind(models.TextChoices):
        RELEASE = "release", "Released early"
        HOLD = "hold", "Held"

    component = models.ForeignKey(PolicyComponent, on_delete=models.CASCADE, related_name="quarantine_entries")
    kind = models.CharField(max_length=8, choices=Kind.choices)
    digest = models.CharField(max_length=80, db_index=True)
    until = models.DateField(null=True, blank=True, help_text="Hold: kept in quarantine until this date.")
    reason = models.TextField()
    owner = models.CharField(max_length=128, blank=True)
    path = models.CharField(max_length=256)

    class Meta:
        ordering = ["digest", "kind"]

    def __str__(self) -> str:
        return f"{self.kind} {self.digest[:19]}"


class LearnedSource(models.Model):
    """A source seen in a cluster or a gate request, grouped by tool. Never a permission."""

    class Kind(models.TextChoices):
        CHART = "chart", "Chart"
        IMAGE = "image", "Image repository"

    class Via(models.TextChoices):
        GITOPS = "gitops", "Argo CD / Flux object"
        GATE = "gate", "Gate request"
        IMPORT = "import", "Running image"
        LABEL = "label", "helm.sh/chart label (repository unknown)"

    tool = models.CharField(max_length=64, db_index=True)
    kind = models.CharField(max_length=8, choices=Kind.choices)
    pattern = models.CharField(max_length=512)
    via = models.CharField(max_length=8, choices=Via.choices)
    clusters = models.JSONField(default=list, blank=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()

    class Meta:
        ordering = ["tool", "kind", "pattern"]
        constraints = [
            models.UniqueConstraint(fields=["tool", "kind", "pattern"], name="learned_source_unique"),
        ]

    def __str__(self) -> str:
        return f"{self.tool} {self.kind} {self.pattern}"

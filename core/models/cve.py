"""CVE decision support: advisory records fetched per id, govulncheck results,
and the answers and decisions recorded per unit.

A unit is one vulnerability (all its aliases) in one package, across every
deployed image that has it: `core.cve.units`. Its key is
`"<canonical vuln id>|<package name>"`.

`UnitAnswer` and `UnitDecision` are append-only: a new row replaces an older
one for the same unit (and kind), the old ones stay as history. A person's
answer outranks an agent's; both are kept so the drafts can be compared with
what the person kept.
"""
from __future__ import annotations

from django.db import models


class AdvisoryRecord(models.Model):
    """One advisory as its source published it, fetched on demand by id."""

    class Source(models.TextChoices):
        OSV = "osv", "OSV"
        CVE = "cve", "CVE List (CVE Program, with CISA ADP)"

    class Status(models.TextChoices):
        OK = "ok", "Fetched"
        NOT_FOUND = "not_found", "Not found"
        ERROR = "error", "Error"

    source = models.CharField(max_length=8, choices=Source.choices)
    record_id = models.CharField(max_length=128)
    status = models.CharField(max_length=16, choices=Status.choices)
    data = models.JSONField(default=dict, blank=True)
    error = models.CharField(max_length=256, blank=True)
    fetched_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["source", "record_id"], name="advisory_record_source_id"),
        ]

    def __str__(self) -> str:
        return f"{self.source}:{self.record_id}"


class GovulncheckScan(models.Model):
    """govulncheck (binary mode) on one Go binary of one image.

    `results`: {osv_id: {"aliases": [...], "level": ..., "symbols": [...]}} for every
    vulnerability the Go vulnerability database lists for the binary's modules.
    level `symbol`: the vulnerable functions are in the binary (named in `symbols`);
    `module`: the module is at an affected version, the vulnerable functions are not
    in the binary; `none`: the database lists it, but not for these versions.
    """

    image_digest = models.CharField(max_length=128, db_index=True)
    binary_path = models.CharField(max_length=512)
    results = models.JSONField(default=dict, blank=True)
    error = models.CharField(max_length=512, blank=True)
    tool_version = models.CharField(max_length=64, blank=True)
    ran_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["image_digest", "binary_path"], name="govulncheck_digest_path"),
        ]


class UnitAnswer(models.Model):
    """One judgement about a unit, with its evidence."""

    class Kind(models.TextChoices):
        ATTACK_CONDITION = "attack_condition", "What an attack needs"
        CONDITION_MET_HERE = "condition_met_here", "Is that condition met in our deployment"
        FIX_PATH = "fix_path", "Which release or change removes it"

    unit_key = models.CharField(max_length=420, db_index=True)
    kind = models.CharField(max_length=32, choices=Kind.choices)
    value = models.CharField(
        max_length=64,
        help_text="condition_met_here: yes | no | unknown. fix_path: a version, a tag or none. "
                  "attack_condition: a short tag, the text goes in `text`.",
    )
    text = models.TextField(blank=True)
    evidence = models.JSONField(
        default=list, blank=True,
        help_text="[{kind, ref, quote}]: ref is a URL, repo@commit:path#line, or a KubePosture id.",
    )
    author = models.CharField(max_length=150)
    by_agent = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["unit_key", "kind", "-created_at"]


class UnitDecision(models.Model):
    """A person's decision on a unit, for the repositories in `images`.

    Scoped: the newest approved row per (unit, repository globs) is in effect, so one unit
    can hold several (accepted in one image, not affected in another). A decision
    on an Immediate unit needs a second person (`needs_approval`) before it is in
    effect. `source`: made in KubePosture, imported from an exceptions file, or
    imported from a break-glass period of the pipeline.
    """

    class Status(models.TextChoices):
        UPGRADE = "upgrade", "Fix by upgrade"
        ACCEPTED = "accepted", "Accepted risk"
        NOT_AFFECTED = "not_affected", "Not affected"

    class Source(models.TextChoices):
        KUBEPOSTURE = "kubeposture", "Decided in KubePosture"
        IMPORT = "import", "Imported from an exceptions file"
        BREAK_GLASS = "break_glass", "Imported from a break-glass period"
        GIT = "git", "From the supply-chain policy repository"

    unit_key = models.CharField(max_length=420, db_index=True)
    status = models.CharField(max_length=16, choices=Status.choices)
    expires = models.DateField(null=True, blank=True)
    reason = models.TextField()
    images = models.JSONField(default=list, blank=True, help_text="Repository globs it applies to.")
    purl = models.CharField(max_length=512, blank=True)
    aliases = models.JSONField(default=list, blank=True)
    vuln_class = models.CharField(max_length=16, blank=True, help_text="The suggested class at decision time.")
    decided_by = models.CharField(max_length=150)
    band = models.CharField(max_length=20, blank=True, help_text="The unit's band at decision time.")
    source = models.CharField(max_length=16, choices=Source.choices, default=Source.KUBEPOSTURE)
    needs_approval = models.BooleanField(default=False)
    approved_by = models.CharField(max_length=150, blank=True)
    approved_at = models.DateTimeField(null=True, blank=True)
    source_sha = models.CharField(max_length=64, blank=True, help_text="git: the policy commit it came from.")
    source_path = models.CharField(max_length=256, blank=True, help_text="git: the file and entry, e.g. components/x.yaml: decisions[0].")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["unit_key", "-created_at"]

    @property
    def approved(self) -> bool:
        return not self.needs_approval or bool(self.approved_at)
